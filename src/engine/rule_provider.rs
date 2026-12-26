use super::provider_updater::ProviderClient;
use crate::engine::config::codec;
pub use crate::engine::config::subscriptions::{
    RuleProviderBehavior, RuleProviderConfig, RuleProviderType,
};
use crate::engine::error::{Error, Result};
use crate::engine::geo::ipset::IpRangeSet;
use crate::engine::geoip::{CountryMatcher, GeoIpManager};
use crate::engine::ruleset::MAX_DECODED_BYTES;
use crate::engine::ruleset::succinct::{DomainMatcher, DomainMatcherBuilder, SuccinctSet};
use crate::engine::ruleset::{
    HeadlessRule, MAX_RULE_SET_ENTRIES, MAX_RULE_SET_KEYWORDS, MAX_RULE_SET_REGEXES,
    ObservedProtocol, RuleBudget, Traffic, compile_regex,
};
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod classical;
mod early;
mod observation;
pub(super) use observation::ProviderUsage;
use observation::{Observations, Revision};

#[derive(Debug, Clone)]
pub enum CompiledRuleEntry {
    Domain(String),
    DomainSuffix(String),
    DomainWildcard(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    IpCidr(IpNet),
    IpCidrNoResolve(IpNet),
    IpAsn {
        number: u32,
        no_resolve: bool,
    },
    ClassicalCondition(Box<HeadlessRule>),
    Classical {
        rule_type: ClassicalRuleType,
        pattern: String,
        regex: Option<Regex>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicalRuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    SrcIpCidr,
    ProcessName,
}

/// What a rule set is matched against.
///
/// A struct rather than a parameter list, for the same reason the router uses
/// one: `IP-CIDR` and `SRC-IP-CIDR` are different inputs, and with two adjacent
/// `Option<IpAddr>` parameters a call site cannot tell them apart. That is
/// exactly how `SRC-IP-CIDR` entries came to be matched against the destination
/// address here.
#[derive(Debug, Clone, Copy, Default)]
pub struct RuleMatchInput<'a> {
    /// Destination hostname, when the client supplied one.
    pub domain: Option<&'a str>,
    /// Destination address.
    pub dst_ip: Option<IpAddr>,
    /// Addresses the router resolved for `domain`.
    ///
    /// An `ipcidr`-style set has to see them, for the same reason a `GEOIP`
    /// rule does: a connection that arrives as a domain has no literal
    /// address to match, and a set that exists to describe address ranges
    /// would otherwise never carry the traffic it names.
    pub resolved: &'a [IpAddr],
    /// Whether the rule that carries this input asked for `no-resolve`.
    pub no_resolve: bool,
    /// Address the connection came from.
    pub src_ip: Option<IpAddr>,
    /// Executable name owning the connection.
    pub process_name: Option<&'a str>,
    /// Full executable path, when it is resolvable.
    ///
    /// A `.srs` set may pin a path rather than a name, which the text format
    /// cannot express; the field lives here so both formats are evaluated
    /// against the same input.
    pub process_path: Option<&'a str>,
    /// Transport in use.
    pub network: crate::engine::ruleset::Transport,
    /// Destination port.
    pub dst_port: Option<u16>,
    /// Source port.
    pub src_port: Option<u16>,
}

impl RuleMatchInput<'_> {
    /// A rule may reuse answers obtained earlier in this decision.
    fn dst_candidates(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.resolved.iter().copied()
    }

    /// The same connection, described for a headless rule set.
    ///
    /// One input type instead of two keeps the router from describing a
    /// connection twice and then disagreeing with itself about the port.
    fn ruleset_input(&self) -> crate::engine::ruleset::RuleSetInput<'_> {
        crate::engine::ruleset::RuleSetInput {
            domain: self.domain,
            dst_ip: self.dst_ip,
            resolved: self.resolved,
            no_resolve: self.no_resolve,
            src_ip: self.src_ip,
            dst_port: self.dst_port,
            src_port: self.src_port,
            network: self.network,
            process_name: self.process_name,
            process_path: self.process_path,
        }
    }
}

/// Fold ASCII uppercase to lowercase, borrowing when there is nothing to fold.
///
/// Well-formed clients send lowercase hostnames, so the common path allocates
/// nothing; the fallback keeps matching correct for the ones that do not.
/// Only ASCII is folded, which is what `eq_ignore_ascii_case` means and what DNS
/// itself is case-insensitive about.
fn fold_ascii_lower(value: &str) -> Cow<'_, str> {
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

fn folded_box(mut value: String) -> Box<str> {
    value.make_ascii_lowercase();
    value.into_boxed_str()
}

/// ASCII case-insensitive substring test, without allocating a lowercase copy of
/// either side.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    (0..=haystack.len() - needle.len())
        .any(|start| haystack[start..start + needle.len()].eq_ignore_ascii_case(needle))
}

#[derive(Default)]
struct AsnIndex {
    numbers: std::collections::HashSet<u32>,
    database: Option<Arc<dyn CountryMatcher>>,
}

impl std::fmt::Debug for AsnIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(&self.numbers).finish()
    }
}

impl AsnIndex {
    fn matches(&self, ip: IpAddr) -> bool {
        self.database
            .as_ref()
            .and_then(|db| db.lookup_asn(ip))
            .is_some_and(|asn| self.numbers.contains(&asn))
    }
}

/// A rule set arranged for lookup rather than for storage.
///
/// Text entries are folded directly into the compressed domain builder and
/// merged address intervals. Diagnostic parsing can still return authored entries.
#[derive(Debug, Default)]
struct RuleIndex {
    /// Exact and suffix domains, in one compressed set.
    domains: DomainMatcher,
    domain_wildcards: SuccinctSet,
    /// Substrings, which have no structure a set can exploit and stay a list.
    keywords: Vec<Box<str>>,
    regexes: Vec<Regex>,
    /// Destination addresses, merged into intervals.
    dst: IpRangeSet,
    dst_no_resolve: IpRangeSet,
    asn: AsnIndex,
    /// Source addresses, merged. Kept separate from `dst` because they are
    /// compared against a different address.
    src: IpRangeSet,
    /// Process names, folded.
    process_names: Vec<Box<str>>,
    classical: Vec<HeadlessRule>,
    classical_wants_dst_ip: bool,
    observations: Observations,
    wants_process: bool,
    /// Entries that parsed but could not be indexed, with the reason.
    /// Kept so a bad rule set is a diagnostic rather than a silent no-match.
    rejected: Vec<String>,
}

impl RuleIndex {
    #[cfg(test)]
    fn compile(entries: &[CompiledRuleEntry]) -> Self {
        let mut domains = DomainMatcherBuilder::default();
        let mut wildcards = Vec::new();
        let mut index = Self::default();
        for entry in entries {
            index.add(entry.clone(), &mut domains, &mut wildcards);
        }
        index.finish(domains, wildcards);
        index
    }

    fn finish(&mut self, domains: DomainMatcherBuilder, wildcards: Vec<String>) {
        self.domain_wildcards = SuccinctSet::from_keys(wildcards);
        self.domains = domains.finish();
        self.dst.finish();
        self.dst_no_resolve.finish();
        self.src.finish();
        if !self.domains.is_empty()
            || !self.domain_wildcards.is_empty()
            || !self.keywords.is_empty()
            || !self.regexes.is_empty()
        {
            self.observations.domain();
        }
        self.wants_process = !self.process_names.is_empty()
            || self.classical.iter().any(HeadlessRule::wants_process);
    }

    fn add(
        &mut self,
        entry: CompiledRuleEntry,
        domains: &mut DomainMatcherBuilder,
        wildcards: &mut Vec<String>,
    ) {
        match entry {
            CompiledRuleEntry::Domain(pattern) => domains.add(&pattern, false),
            CompiledRuleEntry::DomainSuffix(pattern) => domains.add(&pattern, true),
            CompiledRuleEntry::DomainWildcard(pattern) => {
                SuccinctSet::add_mihomo_domain(wildcards, &pattern);
            }
            CompiledRuleEntry::DomainKeyword(pattern) => {
                if !pattern.is_empty() {
                    self.keywords.push(folded_box(pattern));
                }
            }
            CompiledRuleEntry::DomainRegex(regex) => self.regexes.push(regex),
            CompiledRuleEntry::IpCidr(network) => self.dst.insert_net(network),
            CompiledRuleEntry::IpCidrNoResolve(network) => self.dst_no_resolve.insert_net(network),
            CompiledRuleEntry::IpAsn { number, no_resolve } => {
                self.asn.numbers.insert(number);
                self.classical_wants_dst_ip |= !no_resolve;
            }
            CompiledRuleEntry::ClassicalCondition(rule) => {
                self.classical_wants_dst_ip |= rule.wants_dst_ip();
                self.observations.include(&rule);
                self.classical.push(*rule);
            }
            CompiledRuleEntry::Classical {
                rule_type,
                pattern,
                regex,
            } => match rule_type {
                ClassicalRuleType::Domain => domains.add(&pattern, false),
                ClassicalRuleType::DomainSuffix => domains.add(&pattern, true),
                ClassicalRuleType::DomainKeyword => {
                    if !pattern.is_empty() {
                        self.keywords.push(folded_box(pattern));
                    }
                }
                ClassicalRuleType::DomainRegex => match regex {
                    Some(regex) => self.regexes.push(regex),
                    None => self
                        .rejected
                        .push(format!("DOMAIN-REGEX '{pattern}' is not a valid regex")),
                },
                ClassicalRuleType::IpCidr => match pattern.trim().parse::<IpNet>() {
                    Ok(network) => self.dst.insert_net(network),
                    Err(error) => self.rejected.push(format!("IP-CIDR '{pattern}': {error}")),
                },
                ClassicalRuleType::SrcIpCidr => match pattern.trim().parse::<IpNet>() {
                    Ok(network) => self.src.insert_net(network),
                    Err(error) => self
                        .rejected
                        .push(format!("SRC-IP-CIDR '{pattern}': {error}")),
                },
                ClassicalRuleType::ProcessName => {
                    if !pattern.is_empty() {
                        self.process_names.push(folded_box(pattern));
                    }
                }
            },
        }
    }

    /// Entries that can actually decide a match.
    fn matchable_count(&self) -> usize {
        self.domains.len()
            + self.domain_wildcards.len()
            + self.keywords.len()
            + self.regexes.len()
            + self.dst.range_count()
            + self.dst_no_resolve.range_count()
            + self.asn.numbers.len()
            + self.src.range_count()
            + self.process_names.len()
            + self.classical.len()
    }

    /// Whether this set holds any address entry a resolved answer could
    /// decide. The router asks before paying for a lookup.
    fn has_dst_ip_entries(&self) -> bool {
        self.classical_wants_dst_ip || !self.dst.is_empty()
    }

    /// A bounded description of what could not be indexed.
    fn rejected_summary(&self) -> String {
        const SHOWN: usize = 3;
        let mut summary = self
            .rejected
            .iter()
            .take(SHOWN)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        if self.rejected.len() > SHOWN {
            summary.push_str(&format!(" (+{} more)", self.rejected.len() - SHOWN));
        }
        summary
    }

    #[cfg(test)]
    fn matches(&self, input: &RuleMatchInput<'_>) -> bool {
        self.evaluate(input, input.ruleset_input().traffic(None)) == Some(true)
    }

    fn evaluate(&self, input: &RuleMatchInput<'_>, traffic: Traffic<'_>) -> Option<bool> {
        if self.matches_indexed(input) {
            return Some(true);
        }
        let query = input.ruleset_input();
        let mut result = Some(false);
        for rule in &self.classical {
            match rule.evaluate(&query, traffic) {
                Some(true) => return Some(true),
                None => result = None,
                Some(false) => (),
            }
        }
        result
    }

    fn matches_indexed(&self, input: &RuleMatchInput<'_>) -> bool {
        if let Some(domain) = input.domain {
            let domain = domain.trim_end_matches('.');
            if self.domains.matches(domain) || self.domain_wildcards.has_wildcards(domain) {
                return true;
            }
            // Keywords and regexes keep their own folded copy: the compressed
            // set folds internally, and a substring test cannot ask it anything.
            let folded = fold_ascii_lower(domain);
            if self
                .keywords
                .iter()
                .any(|keyword| folded.contains(keyword.as_ref()))
                || self.regexes.iter().any(|regex| regex.is_match(&folded))
            {
                return true;
            }
        }

        if input
            .dst_ip
            .into_iter()
            .chain(input.dst_candidates())
            .any(|ip| {
                self.dst.contains(ip) || self.dst_no_resolve.contains(ip) || self.asn.matches(ip)
            })
        {
            return true;
        }

        if let Some(address) = input.src_ip
            && self.src.contains(address)
        {
            return true;
        }

        if let Some(process) = input.process_name {
            let basename = process.rsplit(['/', '\\']).next().unwrap_or(process);
            let basename = fold_ascii_lower(basename);
            let stem = basename.strip_suffix(".exe").unwrap_or(basename.as_ref());
            if self.process_names.iter().any(|pattern| {
                let pattern_stem = pattern.strip_suffix(".exe").unwrap_or(pattern);
                pattern.as_ref() == basename.as_ref() || pattern_stem == stem
            }) {
                return true;
            }
        }

        false
    }
}

/// A provider's payload, compiled for matching.
///
/// Two representations, one owner: a text payload becomes a [`RuleIndex`], a
/// headless JSON or binary payload becomes a [`crate::engine::ruleset::RuleSet`]. Either way,
/// the provider answers through [`CompiledSet::matches`]. Both are kept because
/// they are not interchangeable — the index has no notion of a transport or a
/// port, and the binary form has no notion of a per-behavior text line — and a
/// provider holds exactly one of them.
#[derive(Debug, Default)]
struct CompiledSet {
    index: RuleIndex,
    rules: crate::engine::ruleset::RuleSet,
}

impl CompiledSet {
    /// Whether any entry from either representation matches.
    fn matches(&self, input: &RuleMatchInput<'_>) -> bool {
        self.evaluate(input, input.ruleset_input().traffic(None)) == Some(true)
    }

    fn evaluate(&self, input: &RuleMatchInput<'_>, traffic: Traffic<'_>) -> Option<bool> {
        if self.rules.is_empty() {
            self.index.evaluate(input, traffic)
        } else {
            // Binary sets and sing-box JSON carry no Surge traffic predicates.
            Some(self.rules.matches(&input.ruleset_input()))
        }
    }

    /// Entries that can decide a match.
    fn matchable_count(&self) -> usize {
        self.index.matchable_count() + self.rules.condition_count()
    }

    /// Whether an address the router resolved could decide this set.
    fn has_dst_ip_entries(&self) -> bool {
        self.index.has_dst_ip_entries() || self.rules.wants_dst_ip()
    }
}

pub struct RuleProvider {
    geo: Arc<dyn CountryMatcher>,
    dial: crate::common::socket::DialContext,
    revision: Arc<Revision>,
    pre_matching: bool,
    config: RuleProviderConfig,
    refresh: Mutex<()>,
    set: RwLock<CompiledSet>,
    last_update: RwLock<Option<Instant>>,
}

impl RuleProvider {
    pub fn new(config: RuleProviderConfig) -> Self {
        Self::with_dial(
            config,
            crate::common::socket::DialContext::current(),
            Arc::default(),
            Arc::new(GeoIpManager::new()),
        )
    }

    fn with_dial(
        config: RuleProviderConfig,
        dial: crate::common::socket::DialContext,
        revision: Arc<Revision>,
        geo: Arc<dyn CountryMatcher>,
    ) -> Self {
        Self {
            geo,
            dial,
            revision,
            pre_matching: false,
            config,
            refresh: Mutex::new(()),
            set: RwLock::new(CompiledSet::default()),
            last_update: RwLock::new(None),
        }
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    /// The provider's configuration as loaded.
    pub fn config(&self) -> &RuleProviderConfig {
        &self.config
    }

    pub fn behavior(&self) -> RuleProviderBehavior {
        self.config.behavior
    }

    /// Fetch, parse and index the rule set.
    ///
    /// Two failures are told apart because they need different fixes: a source
    /// that parsed into no entries at all (wrong file), and a source whose
    /// entries were all unusable (wrong format). Entries that parse but cannot
    /// be indexed are reported instead of dropped — a rule that silently never
    /// matches is the hardest kind of routing bug to find.
    pub fn load(&self) -> Result<()> {
        self.dial
            .scope(|| self.load_with(&ProviderClient::default()))
    }

    fn load_with(&self, client: &ProviderClient<'_>) -> Result<()> {
        let _guard = self.refresh.lock();
        let (payload, cache) = match self.config.provider_type {
            RuleProviderType::File => (self.load_from_file()?, None),
            RuleProviderType::Http => self.load_from_http(client)?,
        };

        let set = self.compile_payload(&payload)?;
        if self.pre_matching && !set.supports_pre_matching() {
            return Err(Error::config(format!(
                "Rule provider '{}' contains unsupported pre-matching conditions",
                self.name()
            )));
        }
        let indexed = set.matchable_count();
        if indexed == 0 {
            return Err(Error::config(format!(
                "Rule provider '{}' has entries but none of them can decide a match",
                self.config.name
            )));
        }

        if let Some(path) = cache {
            super::provider_updater::cache_download(&path, &payload);
        }
        let previous = {
            let mut live = self.set.write();
            let previous = std::mem::replace(&mut *live, set);
            self.revision.changed();
            previous
        };
        drop(previous);
        *self.last_update.write() = Some(Instant::now());

        tracing::info!(
            "Rule provider '{}' loaded {} rules",
            self.config.name,
            indexed
        );

        Ok(())
    }

    /// Compile a payload into the representation its format calls for.
    ///
    /// The format is decided from the content, never from a file extension: a
    /// subscription URL's suffix is a suggestion, and a `.mrs` provider that was
    /// parsed as text used to yield a rule set that matched nothing at all. A
    /// payload this build cannot decode is an error naming what it recognised.
    fn compile_payload(&self, payload: &[u8]) -> Result<CompiledSet> {
        use crate::engine::ruleset::Format;

        let detected = crate::engine::ruleset::detect(payload);
        if self
            .config
            .format
            .is_some_and(|expected| expected != detected)
        {
            return Err(Error::config(format!(
                "Rule provider '{}' does not match its declared format",
                self.config.name
            )));
        }
        match detected {
            Format::Text => {
                let content = core::str::from_utf8(payload).map_err(|error| {
                    Error::config(format!(
                        "Rule provider '{}' is text but is not valid UTF-8: {error}",
                        self.config.name
                    ))
                })?;
                let payload = match rule_payload(content)? {
                    RulePayload::Json(nextjson::Value::Object(document))
                        if document.contains_key("rules")
                            || (document.contains_key("version")
                                && !document.contains_key("payload")) =>
                    {
                        let rules = crate::engine::ruleset::source::decode(document)?;
                        return self.compile_decoded(rules);
                    }
                    payload => payload,
                };
                let mut domains = DomainMatcherBuilder::default();
                let mut wildcards = Vec::new();
                let mut index = RuleIndex::default();
                let mut classical_budget = RuleBudget::default();
                let mut count = 0;
                payload.visit_lines(|line| {
                    count += 1;
                    if count > MAX_RULE_SET_ENTRIES {
                        return Err(Error::config(format!(
                            "Rule provider '{}' exceeds the {MAX_RULE_SET_ENTRIES} entry limit",
                            self.config.name,
                        )));
                    }
                    let entry = self.parse_line(line, &mut classical_budget)?;
                    index.add(entry, &mut domains, &mut wildcards);
                    self.check_text_budget(&index)
                })?;
                if count == 0 {
                    return Err(Error::config(format!(
                        "Rule provider '{}' did not contain any supported rules",
                        self.config.name
                    )));
                }
                index.finish(domains, wildcards);
                if !index.asn.numbers.is_empty() {
                    // A refresh must not publish a partial set when ASN data is missing.
                    self.geo.validate_asn()?;
                    index.asn.database = Some(self.geo.clone());
                }
                if index.matchable_count() == 0 {
                    return Err(Error::config(format!(
                        "Rule provider '{}' has {} entries but none are usable: {}",
                        self.config.name,
                        count,
                        index.rejected_summary()
                    )));
                }
                if !index.rejected.is_empty() {
                    tracing::warn!(
                        "Rule provider '{}' indexed {} of {} entries; {} unusable: {}",
                        self.config.name,
                        index.matchable_count(),
                        count,
                        index.rejected.len(),
                        index.rejected_summary()
                    );
                }
                Ok(CompiledSet {
                    index,
                    rules: crate::engine::ruleset::RuleSet::default(),
                })
            }
            format => {
                let rules = crate::engine::ruleset::decode(payload, Some(format))?;
                if rules.is_empty() {
                    return Err(Error::config(format!(
                        "Rule provider '{}' decoded no rules from a {} payload",
                        self.config.name,
                        format.as_str()
                    )));
                }
                self.compile_decoded(rules)
            }
        }
    }

    // RULE-SET with `src` substitutes the source for a destination address.
    // Validate that contract on every refresh, including auto-detected formats,
    // before replacing either the in-memory index or the on-disk cache.
    fn compile_decoded(
        &self,
        rules: Vec<crate::engine::ruleset::HeadlessRule>,
    ) -> Result<CompiledSet> {
        let behavior = self.config.behavior;
        if behavior != RuleProviderBehavior::Classical {
            let mut count = 0usize;
            for rule in &rules {
                let entries = match behavior {
                    RuleProviderBehavior::Domain => rule.domains.as_ref().map(|set| set.len()),
                    RuleProviderBehavior::IpCidr => {
                        rule.ip_cidr.as_ref().map(|set| set.range_count())
                    }
                    RuleProviderBehavior::Classical => unreachable!(),
                };
                count = entries
                    .filter(|n| {
                        *n > 0
                            && !rule.invert
                            && rule.logical.is_none()
                            && rule.condition_count() == 1
                    })
                    .and_then(|n| count.checked_add(n))
                    .filter(|n| *n <= MAX_RULE_SET_ENTRIES)
                    .ok_or_else(|| {
                        Error::config(format!(
                            "Rule provider '{}' exceeds its declared behavior ({}) or entry limit",
                            self.config.name,
                            behavior.as_str()
                        ))
                    })?;
            }
        }
        let mut index = RuleIndex::default();
        for rule in &rules {
            index.observations.include(rule);
        }
        Ok(CompiledSet {
            index,
            rules: crate::engine::ruleset::RuleSet::new(rules),
        })
    }

    fn load_from_file(&self) -> Result<Vec<u8>> {
        let path = self
            .config
            .path
            .as_ref()
            .ok_or_else(|| Error::config("File rule provider requires 'path' field"))?;

        // Bytes, not text: a `.srs` provider is binary from its first byte.
        codec::read_limited(path.as_ref(), MAX_DECODED_BYTES)
    }

    fn load_from_http(&self, client: &ProviderClient<'_>) -> Result<(Vec<u8>, Option<PathBuf>)> {
        let url = self
            .config
            .url
            .as_ref()
            .ok_or_else(|| Error::config("HTTP rule provider requires 'url' field"))?;

        let cache_path = self.http_cache_path();

        let failure = match client.download(url, MAX_DECODED_BYTES) {
            Ok(response) if response.is_success() => {
                return Ok((response.into_bytes(), cache_path));
            }
            Ok(response) => format!("Rule provider returned HTTP {}", response.status()),
            Err(_) => "Failed to fetch rule provider".to_owned(),
        };
        if self.last_update.read().is_none()
            && let Some(path) = cache_path
            && let Ok(content) = codec::read_limited(&path, MAX_DECODED_BYTES)
        {
            tracing::warn!("Rule provider unavailable, validating disk cache");
            return Ok((content, None));
        }
        Err(Error::network(failure))
    }

    fn http_cache_path(&self) -> Option<PathBuf> {
        use crate::crypto::{codec::hex_encode, hash::Sha256};
        let url = self.config.url.as_ref()?;
        let mut key = format!(
            "{}\0{}\0{}",
            self.config.name,
            self.config.behavior.as_str(),
            url
        );
        if let Some(format) = self.config.format {
            key.push('\0');
            key.push_str(format.as_str());
        }
        let id = hex_encode(&Sha256::digest(key.as_bytes()));
        Some(
            std::env::temp_dir()
                .join("corduit")
                .join("rule-providers")
                .join(format!("{id}.rules")),
        )
    }

    pub fn parse_rules(&self, content: &str) -> Result<Vec<CompiledRuleEntry>> {
        let mut rules = Vec::new();
        let mut budget = RuleBudget::default();
        rule_payload(content)?.visit_lines(|line| {
            rules.push(self.parse_line(line, &mut budget)?);
            Ok(())
        })?;
        Ok(rules)
    }

    fn check_text_budget(&self, index: &RuleIndex) -> Result<()> {
        if index.keywords.len() > MAX_RULE_SET_KEYWORDS {
            return Err(Error::config(format!(
                "Rule provider '{}' exceeds the {MAX_RULE_SET_KEYWORDS} domain keyword limit",
                self.config.name,
            )));
        }
        if index.regexes.len() > MAX_RULE_SET_REGEXES {
            return Err(Error::config(format!(
                "Rule provider '{}' exceeds the {MAX_RULE_SET_REGEXES} regular expression limit",
                self.config.name,
            )));
        }
        Ok(())
    }

    fn parse_line(&self, line: &str, budget: &mut RuleBudget) -> Result<CompiledRuleEntry> {
        match self.config.behavior {
            RuleProviderBehavior::Domain => self.parse_domain_entry(line),
            RuleProviderBehavior::IpCidr => line
                .parse::<IpNet>()
                .map(CompiledRuleEntry::IpCidr)
                .map_err(|_| Error::config(format!("Invalid rule CIDR: {line}"))),
            RuleProviderBehavior::Classical if self.pre_matching => {
                classical::parse_with_scope(line, budget, true)
            }
            RuleProviderBehavior::Classical => classical::parse(line, budget),
        }
    }

    fn parse_domain_entry(&self, entry: &str) -> Result<CompiledRuleEntry> {
        if let Some(keyword) = entry
            .strip_prefix("keyword:")
            .filter(|value| !value.is_empty())
        {
            return Ok(CompiledRuleEntry::DomainKeyword(keyword.to_owned()));
        }
        if let Some(pattern) = entry
            .strip_prefix("regexp:")
            .or_else(|| entry.strip_prefix("regex:"))
        {
            return compile_regex(pattern).map(CompiledRuleEntry::DomainRegex);
        }
        let domain = entry.strip_prefix("full:").unwrap_or(entry);
        let labels = domain.strip_prefix('.').unwrap_or(domain);
        if labels.split('.').enumerate().any(|(index, label)| {
            label.is_empty()
                || label
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | ':'))
                || (label.contains('*') && label != "*")
                || (label.contains('+')
                    && !(index == 0 && label == "+" && domain.starts_with("+.")))
        }) {
            return Err(Error::config(format!(
                "Invalid Mihomo domain pattern '{entry}'"
            )));
        }
        if let Some(suffix) = domain.strip_prefix("+.")
            && !suffix.contains('*')
        {
            Ok(CompiledRuleEntry::DomainSuffix(suffix.to_owned()))
        } else if domain.starts_with('.') || domain.contains('*') {
            Ok(CompiledRuleEntry::DomainWildcard(domain.to_owned()))
        } else {
            Ok(CompiledRuleEntry::Domain(domain.to_owned()))
        }
    }

    /// Whether any entry in this set matches.
    ///
    /// Runs against the compiled index: no allocation for a lowercase hostname,
    /// no per-entry lowercasing or `format!`, and no re-parsing of CIDRs.
    pub fn matches(&self, input: &RuleMatchInput<'_>) -> bool {
        self.set.read().matches(input)
    }

    /// Evaluate a provider with observed protocol metadata. An undecided
    /// protocol or destination type remains `None` under negation.
    pub fn evaluate(
        &self,
        input: &RuleMatchInput<'_>,
        protocol: Option<ObservedProtocol>,
    ) -> Option<bool> {
        self.set
            .read()
            .evaluate(input, input.ruleset_input().traffic(protocol))
    }

    /// Whether one specific entry matches, without going through the index.
    ///
    /// For diagnostics, and for tests that assert what a parsed entry *means*.
    /// The hot path is [`RuleProvider::matches`]; this exists so the meaning of
    /// a single entry can be checked directly instead of inferred from a set.
    pub fn matches_entry(&self, entry: &CompiledRuleEntry, input: &RuleMatchInput<'_>) -> bool {
        match entry {
            CompiledRuleEntry::Domain(pattern) => input
                .domain
                .is_some_and(|domain| domain.trim_end_matches('.').eq_ignore_ascii_case(pattern)),
            CompiledRuleEntry::DomainSuffix(pattern) => input.domain.is_some_and(|domain| {
                let domain = domain.trim_end_matches('.');
                domain.eq_ignore_ascii_case(pattern)
                    || (domain.len() > pattern.len()
                        && domain.as_bytes()[domain.len() - pattern.len() - 1] == b'.'
                        && domain[domain.len() - pattern.len()..].eq_ignore_ascii_case(pattern))
            }),
            CompiledRuleEntry::DomainWildcard(pattern) => input.domain.is_some_and(|domain| {
                let mut keys = Vec::new();
                SuccinctSet::add_mihomo_domain(&mut keys, pattern);
                SuccinctSet::from_keys(keys).has_wildcards(domain)
            }),
            CompiledRuleEntry::DomainKeyword(pattern) => input
                .domain
                .is_some_and(|domain| contains_ignore_ascii_case(domain, pattern)),
            CompiledRuleEntry::DomainRegex(regex) => {
                input.domain.is_some_and(|domain| regex.is_match(domain))
            }
            CompiledRuleEntry::IpCidr(network) => input
                .dst_ip
                .into_iter()
                .chain(input.dst_candidates())
                .any(|address| network.contains(&address)),
            CompiledRuleEntry::IpCidrNoResolve(network) => input
                .dst_ip
                .into_iter()
                .chain(input.dst_candidates())
                .any(|address| network.contains(&address)),
            CompiledRuleEntry::IpAsn { number, .. } => input
                .dst_ip
                .into_iter()
                .chain(input.dst_candidates())
                .any(|ip| self.geo.lookup_asn(ip) == Some(*number)),
            CompiledRuleEntry::ClassicalCondition(rule) => rule.matches(&input.ruleset_input()),
            CompiledRuleEntry::Classical {
                rule_type,
                pattern,
                regex,
            } => match rule_type {
                ClassicalRuleType::Domain => input.domain.is_some_and(|domain| {
                    domain.trim_end_matches('.').eq_ignore_ascii_case(pattern)
                }),
                ClassicalRuleType::DomainSuffix => input.domain.is_some_and(|domain| {
                    let domain = domain.trim_end_matches('.');
                    domain.eq_ignore_ascii_case(pattern)
                        || (domain.len() > pattern.len()
                            && domain.as_bytes()[domain.len() - pattern.len() - 1] == b'.'
                            && domain[domain.len() - pattern.len()..].eq_ignore_ascii_case(pattern))
                }),
                ClassicalRuleType::DomainKeyword => input
                    .domain
                    .is_some_and(|domain| contains_ignore_ascii_case(domain, pattern)),
                ClassicalRuleType::DomainRegex => match regex {
                    Some(regex) => input.domain.is_some_and(|domain| regex.is_match(domain)),
                    None => false,
                },
                ClassicalRuleType::IpCidr => {
                    pattern.trim().parse::<IpNet>().ok().is_some_and(|network| {
                        input
                            .dst_ip
                            .into_iter()
                            .chain(input.dst_candidates())
                            .any(|address| network.contains(&address))
                    })
                }
                ClassicalRuleType::SrcIpCidr => {
                    pattern.trim().parse::<IpNet>().ok().is_some_and(|network| {
                        input
                            .src_ip
                            .is_some_and(|address| network.contains(&address))
                    })
                }
                ClassicalRuleType::ProcessName => input
                    .process_name
                    .is_some_and(|process| Self::matches_process_name(pattern, process)),
            },
        }
    }

    fn matches_process_name(pattern: &str, process_name: &str) -> bool {
        let process_basename = process_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(process_name);
        if process_basename.eq_ignore_ascii_case(pattern) {
            return true;
        }

        let pattern_stem = pattern.strip_suffix(".exe").unwrap_or(pattern);
        let process_stem = process_basename
            .strip_suffix(".exe")
            .unwrap_or(process_basename);
        pattern_stem.eq_ignore_ascii_case(process_stem)
    }

    pub fn update(&self) -> Result<()> {
        self.load()
    }

    pub fn needs_update(&self) -> bool {
        let last_update = self.last_update.read();
        match *last_update {
            Some(time) => time.elapsed() > Duration::from_secs(self.config.interval),
            None => true,
        }
    }

    pub fn update_if_needed(&self) -> Result<bool> {
        if self.needs_update() {
            self.update()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn provider_type(&self) -> RuleProviderType {
        self.config.provider_type
    }

    pub fn interval(&self) -> u64 {
        self.config.interval
    }

    pub fn rule_count(&self) -> usize {
        self.set.read().matchable_count()
    }

    pub fn last_update_time(&self) -> Option<Instant> {
        *self.last_update.read()
    }

    /// Whether this set carries destination-address entries.
    ///
    /// The router uses it to decide whether a domain-only connection warrants
    /// a resolution before this set is evaluated; a set of domain patterns
    /// must not pay for a lookup it cannot use.
    pub fn has_dst_ip_entries(&self) -> bool {
        self.set.read().has_dst_ip_entries()
    }
}

pub(super) type RuleProviders = HashMap<String, Arc<RuleProvider>>;

#[derive(Default)]
struct ActiveProviders {
    entries: RuleProviders,
    // Removing a provider leaves its rule references in the active table. A
    // later add must still validate that table's early-match requirements.
    early: std::collections::HashSet<String>,
}

#[derive(Clone)]
pub struct RuleProviderManager {
    geo: Arc<dyn CountryMatcher>,
    dial: crate::common::socket::DialContext,
    revision: Arc<Revision>,
    providers: Arc<RwLock<ActiveProviders>>,
}

impl RuleProviderManager {
    pub fn new() -> Self {
        Self::with_dial(
            crate::common::socket::DialContext::current(),
            Arc::new(GeoIpManager::new()),
        )
    }

    pub(super) fn with_dial(
        dial: crate::common::socket::DialContext,
        geo: Arc<dyn CountryMatcher>,
    ) -> Self {
        Self {
            geo,
            dial,
            revision: Arc::default(),
            providers: Arc::default(),
        }
    }

    /// Reuse unchanged indexes without modifying the live set during I/O.
    pub(super) fn prepare(
        &self,
        configs: Vec<RuleProviderConfig>,
        early: &std::collections::HashSet<&str>,
        dns: &super::config::DnsConfig,
        tcp_concurrent: bool,
    ) -> Result<RuleProviders> {
        let client = ProviderClient::staged(dns, tcp_concurrent);
        let mut next = HashMap::with_capacity(configs.len());
        for config in configs {
            let name = config.name.clone();
            let pre_matching = early.contains(name.as_str());
            let provider = match self.get_provider(&name) {
                Some(existing)
                    if existing.config() == &config && existing.pre_matching == pre_matching =>
                {
                    existing
                }
                _ => {
                    let mut provider = RuleProvider::with_dial(
                        config,
                        self.dial.clone(),
                        self.revision.clone(),
                        self.geo.clone(),
                    );
                    provider.pre_matching = pre_matching;
                    provider.load_with(&client).map_err(|error| {
                        Error::config(format!("Failed to load rule provider '{name}': {error}"))
                    })?;
                    Arc::new(provider)
                }
            };
            next.insert(name, provider);
        }
        Ok(next)
    }

    pub(super) fn replace_all(&self, next: RuleProviders) {
        let early = next
            .iter()
            .filter(|(_, p)| p.pre_matching)
            .map(|(name, _)| name.clone())
            .collect();
        let mut providers = self.providers.write();
        let old = std::mem::replace(
            &mut *providers,
            ActiveProviders {
                entries: next,
                early,
            },
        );
        self.revision.changed();
        drop(providers);
        drop(old);
    }

    pub fn add_provider(&self, config: RuleProviderConfig) -> Result<()> {
        let name = config.name.clone();
        let mut provider = RuleProvider::with_dial(
            config,
            self.dial.clone(),
            self.revision.clone(),
            self.geo.clone(),
        );
        let previous = {
            let live = self.providers.read();
            provider.pre_matching = live.early.contains(&name);
            live.entries.get(&name).cloned()
        };
        provider.load()?;

        let mut providers = self.providers.write();
        if providers.early.contains(&name) != provider.pre_matching
            || providers.entries.get(&name).map(Arc::as_ptr) != previous.as_ref().map(Arc::as_ptr)
        {
            return Err(Error::config("Rule provider changed while loading"));
        }
        providers.entries.insert(name, Arc::new(provider));
        self.revision.changed();

        Ok(())
    }

    pub fn remove_provider(&self, name: &str) {
        let mut providers = self.providers.write();
        let removed = providers.entries.remove(name);
        self.revision.changed();
        drop(providers);
        drop(removed);
    }

    pub fn get_provider(&self, name: &str) -> Option<Arc<RuleProvider>> {
        let providers = self.providers.read();
        providers.entries.get(name).cloned()
    }

    pub fn matches(&self, provider_name: &str, input: &RuleMatchInput<'_>) -> bool {
        let providers = self.providers.read();
        if let Some(provider) = providers.entries.get(provider_name) {
            provider.matches(input)
        } else {
            false
        }
    }

    pub(super) fn evaluate(
        &self,
        name: &str,
        mut input: RuleMatchInput<'_>,
        traffic: Traffic<'_>,
        observed: Option<&str>,
    ) -> Option<bool> {
        let providers = self.providers.read();
        let provider = providers.entries.get(name)?;
        let set = provider.set.read();
        let primary = set.evaluate(&input, traffic);
        if primary == Some(true) || observed.is_none() || observed == input.domain {
            return primary;
        }
        // Recheck the observed name against the same snapshot without
        // changing the original destination used by HOSTNAME-TYPE.
        input.no_resolve = true;
        let alternate = RuleMatchInput {
            domain: observed,
            ..input
        };
        match (primary, set.evaluate(&alternate, traffic)) {
            (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        }
    }

    pub(crate) fn matches_domain(&self, names: &[String], domain: &str) -> bool {
        let input = RuleMatchInput {
            domain: Some(domain),
            no_resolve: true,
            ..Default::default()
        };
        let providers = self.providers.read();
        names.iter().any(|name| {
            providers.entries.get(name).is_some_and(|provider| {
                provider.config().behavior == RuleProviderBehavior::Domain
                    && provider.matches(&input)
            })
        })
    }

    /// Whether the named set carries address entries a resolved answer could
    /// decide. Unknown providers answer `false`, the same default that makes
    /// their rules never match.
    pub fn carries_dst_ip_entries(&self, provider_name: &str) -> bool {
        self.get_provider(provider_name)
            .is_some_and(|provider| provider.has_dst_ip_entries())
    }

    pub fn update_all(&self) -> Vec<Result<bool>> {
        self.get_all_providers()
            .into_iter()
            .map(|provider| provider.update_if_needed())
            .collect()
    }

    pub fn reload_provider(&self, name: &str) -> Result<()> {
        if let Some(provider) = self.get_provider(name) {
            provider.load()
        } else {
            Err(Error::config(format!("Rule provider '{}' not found", name)))
        }
    }

    pub fn get_all_providers(&self) -> Vec<Arc<RuleProvider>> {
        let providers = self.providers.read();
        providers.entries.values().cloned().collect()
    }

    pub fn provider_count(&self) -> usize {
        self.providers.read().entries.len()
    }

    pub fn get_provider_names(&self) -> Vec<String> {
        let providers = self.providers.read();
        providers.entries.keys().cloned().collect()
    }
}

impl Default for RuleProviderManager {
    fn default() -> Self {
        Self::new()
    }
}

enum RulePayload<'a> {
    Text(&'a str),
    Json(nextjson::Value),
    Yaml(nextjson::Value),
}

impl RulePayload<'_> {
    fn visit_lines(self, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
        let document = match self {
            Self::Text(content) => {
                return content
                    .lines()
                    .map(str::trim)
                    .filter(|line| {
                        !line.is_empty() && !line.starts_with('#') && !line.starts_with("//")
                    })
                    .try_for_each(visit);
            }
            Self::Json(document) | Self::Yaml(document) => document,
        };
        let nextjson::Value::Object(mut object) = document else {
            return Err(Error::config("Rule document must contain a payload array"));
        };
        let Some(nextjson::Value::Array(payload)) = object.remove("payload") else {
            return Err(Error::config("Rule document must contain a payload array"));
        };
        if !object.is_empty() {
            return Err(Error::config("Unexpected fields alongside rule payload"));
        }
        payload.into_iter().try_for_each(|entry| match entry {
            nextjson::Value::String(value) if !value.trim().is_empty() => visit(value.trim()),
            _ => Err(Error::config(
                "Every rule payload entry must be a non-empty string",
            )),
        })
    }
}

/// Detect structured documents before interpreting anything as a text rule.
fn rule_payload(content: &str) -> Result<RulePayload<'_>> {
    const MAX_BYTES: usize = 32 * 1024 * 1024;
    if content.len() > MAX_BYTES {
        return Err(Error::config("Rule provider exceeds the 32 MiB limit"));
    }
    let content = content.trim_start_matches('\u{feff}').trim();
    let first = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or("");
    let structured = first.starts_with('{')
        || first.starts_with('[')
        || first == "---"
        || content
            .lines()
            .any(|line| line.trim_start().starts_with("payload:"));
    if !structured {
        return Ok(RulePayload::Text(content));
    }
    if codec::is_json(content) {
        return nextjson::from_str::<crate::common::json_map::CheckedValue>(content)
            .map(|value| RulePayload::Json(value.0))
            .map_err(|_| {
                Error::config("Invalid rule payload: invalid JSON or duplicate object key")
            });
    }
    codec::rule_yaml(content).map(RulePayload::Yaml)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ruleset::Transport;

    #[test]
    fn duplicate_yaml_payload_is_rejected_before_indexing() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        assert!(
            provider
                .compile_payload(b"payload: [first.test]\n'payload': [second.test]")
                .is_err()
        );
    }

    fn test_provider(behavior: RuleProviderBehavior) -> RuleProvider {
        RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        })
    }

    /// A provider whose index was built from `entries`.
    fn provider_with_entries(entries: Vec<CompiledRuleEntry>) -> RuleProvider {
        let provider = test_provider(RuleProviderBehavior::Classical);
        *provider.set.write() = CompiledSet {
            index: RuleIndex::compile(&entries),
            rules: crate::engine::ruleset::RuleSet::default(),
        };
        provider
    }

    /// A match input carrying only a domain.
    fn domain_input(domain: &str) -> RuleMatchInput<'_> {
        RuleMatchInput {
            domain: Some(domain),
            ..RuleMatchInput::default()
        }
    }

    /// A match input carrying only a destination address.
    fn dst_input(address: &str) -> RuleMatchInput<'static> {
        RuleMatchInput {
            dst_ip: Some(address.parse::<IpAddr>().expect("valid address")),
            ..RuleMatchInput::default()
        }
    }

    /// A match input carrying only a source address.
    fn src_input(address: &str) -> RuleMatchInput<'static> {
        RuleMatchInput {
            src_ip: Some(address.parse::<IpAddr>().expect("valid address")),
            ..RuleMatchInput::default()
        }
    }

    /// A match input carrying only a process name.
    fn process_input(process: &str) -> RuleMatchInput<'_> {
        RuleMatchInput {
            process_name: Some(process),
            ..RuleMatchInput::default()
        }
    }

    #[test]
    fn pre_matching_reload_wins_over_an_in_flight_ordinary_provider_download() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("checked.txt");
        std::fs::write(&path, "DOMAIN,blocked.example").unwrap();
        let mut checked = test_provider(RuleProviderBehavior::Classical).config;
        checked.path = Some(path.to_string_lossy().into_owned());
        let manager = RuleProviderManager::new();
        manager.add_provider(checked.clone()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut remote = checked.clone();
        remote.provider_type = RuleProviderType::Http;
        remote.url = Some(format!(
            "http://{}/rules/{}",
            listener.local_addr().unwrap(),
            getrandom::u64().unwrap()
        ));
        remote.path = None;
        let disk = RuleProvider::new(remote.clone()).http_cache_path().unwrap();
        let worker = manager.clone();
        let download = std::thread::spawn(move || worker.add_provider(remote));
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = BufReader::new(&socket);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(request.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        let scope = std::collections::HashSet::from(["test"]);
        let next = manager
            .prepare(vec![checked], &scope, &Default::default(), false)
            .unwrap();
        manager.replace_all(next);
        let body = "PROCESS-NAME,app";
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        drop(socket);
        let failure = download.join().unwrap().unwrap_err();
        assert!(failure.to_string().contains("changed while loading"));
        assert_eq!(
            manager.pre_matches("test", &domain_input("blocked.example")),
            Some(true)
        );
        let mut usage = ProviderUsage::default();
        usage.names.insert("test".into());
        assert!(!usage.observations(&manager).process());
        if disk.exists() {
            std::fs::remove_file(disk).unwrap();
        }
    }

    #[test]
    fn rejected_json_downloads_do_not_replace_subscription_caches() {
        use crate::engine::proxy_provider::{ProxyProvider, ProxyProviderConfig};
        use courierust::courierust_body::Body;
        use courierust::courierust_http::{Response, StatusCode};
        use courierust::courierust_server::{ServerConfig, serve_connection};
        use std::net::TcpListener;

        fn serve(replies: &'static [(StatusCode, &str)]) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let config = ServerConfig {
                    read_timeout: Some(Duration::from_secs(5)),
                    ..ServerConfig::default()
                };
                for &(status, body) in replies {
                    let (stream, _) = listener.accept().unwrap();
                    let _ = serve_connection(
                        stream,
                        &move |_| {
                            let mut response = Response::with_status(status);
                            response.body = Body::from(body.as_bytes().to_vec());
                            response
                        },
                        &config,
                    );
                }
            });
            format!("http://{address}/?token=sensitive")
        }

        let name = format!("corduit-test-{}", getrandom::u64().unwrap());
        let mut config = test_provider(RuleProviderBehavior::Domain).config;
        config.name = name.clone();
        config.provider_type = RuleProviderType::Http;
        const GOOD: &str = r#"{"payload":["example.org"]}"#;
        config.url = Some(serve(&[
            (StatusCode::OK, GOOD),
            (
                StatusCode::OK,
                r#"{"payload":["a.test"],"payload":["b.test"]}"#,
            ),
            (StatusCode::SERVICE_UNAVAILABLE, ""),
            (StatusCode::SERVICE_UNAVAILABLE, ""),
        ]));
        let rules = RuleProvider::new(config.clone());
        let cache = rules.http_cache_path().unwrap();
        rules.load().unwrap();
        let updated = rules.last_update_time();
        assert!(rules.update().is_err());
        assert!(
            !rules
                .update()
                .unwrap_err()
                .to_string()
                .contains("sensitive")
        );
        assert_eq!(updated, rules.last_update_time());
        assert!(rules.matches(&domain_input("example.org")));
        let restored = RuleProvider::new(config.clone());
        restored.load().unwrap();
        assert!(restored.matches(&domain_input("example.org")));
        config.behavior = RuleProviderBehavior::Classical;
        assert_ne!(
            RuleProvider::new(config.clone()).http_cache_path().unwrap(),
            cache
        );
        config.behavior = RuleProviderBehavior::Domain;
        config.url = Some("https://other.invalid/".into());
        assert_ne!(RuleProvider::new(config).http_cache_path().unwrap(), cache);
        let cached = std::fs::read_to_string(&cache).unwrap();
        std::fs::remove_file(cache).unwrap();

        let path = std::env::temp_dir().join(format!("{name}.json"));
        let mut nodes: ProxyProviderConfig =
            nextjson::from_str(r#"{"name":"nodes","type":"http"}"#).unwrap();
        nodes.path = Some(path.to_str().unwrap().to_owned());
        nodes.url = Some(serve(&[(
            StatusCode::OK,
            r#"[{"type":"direct","tag":"a","t\u0061g":"b"}]"#,
        )]));
        let invalid_nodes = ProxyProvider::new(nodes).load();
        let wrote_invalid_nodes = path.exists();
        if wrote_invalid_nodes {
            std::fs::remove_file(path).unwrap();
        }
        assert!(invalid_nodes.is_err());
        assert_eq!(cached, GOOD);
        assert!(!wrote_invalid_nodes);
    }

    #[test]
    fn structured_rule_payloads_are_typed_and_never_fall_back_to_lines() {
        let cidr = test_provider(RuleProviderBehavior::IpCidr);
        assert_eq!(
            cidr.parse_rules("payload:\n  - '10.0.0.0/8'\n  - '2001:db8::/32'\n")
                .unwrap()
                .len(),
            2
        );
        let classical = test_provider(RuleProviderBehavior::Classical);
        assert_eq!(
            classical
                .parse_rules(
                    r#"{"payload":["DOMAIN-SUFFIX,bilibili.com","IP-CIDR,10.0.0.0/8,no-resolve"]}"#
                )
                .unwrap()
                .len(),
            2
        );
        let domain = test_provider(RuleProviderBehavior::Domain);
        for invalid in [
            r#"{"payload":["example.test"],"payload":["other.test"]}"#,
            "payload: [",
            "payload: 42",
            "payload: [example.test]\nunsupported: true",
            r#"{"payload":["example.test"],"custom":[]}"#,
            "payload: [123]",
            "{broken",
            "payload: ['']",
        ] {
            assert!(domain.parse_rules(invalid).is_err(), "{invalid}");
        }
        assert!(cidr.parse_rules("payload: ['not-an-ip']").is_err());
    }

    #[test]
    fn streamed_domain_indexes_match_across_text_json_and_yaml() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        let entries = [
            "full:Edge.TEST",
            "+.CDN.test",
            "*.Zone.test",
            "keyword:StReAm",
            "regexp:^re[0-9]+[.]test$",
        ];
        let text = format!(
            "# header\r\n\r\n // ignored\r\n {} \r\n",
            entries.join(" \r\n ")
        );
        let json = format!(r#"{{"payload":["{}"]}}"#, entries.join(r#"",""#));
        let yaml = format!("payload:\n  - '{}'\n", entries.join("'\n  - '"));
        for payload in [text, json, yaml] {
            let index = provider.compile_payload(payload.as_bytes()).unwrap();
            assert!(!index.has_dst_ip_entries());
            assert_eq!(provider.parse_rules(&payload).unwrap().len(), entries.len());
            for (domain, expected) in [
                ("edge.test", true),
                ("prefix.edge.test", false),
                ("cdn.test", true),
                ("sub.cdn.test", true),
                ("notcdn.test", false),
                ("a.zone.test", true),
                ("zone.test", false),
                ("videoSTREAM.test", true),
                ("re42.test", true),
                ("re42.test.example", false),
            ] {
                assert_eq!(index.matches(&domain_input(domain)), expected, "{domain}");
            }
        }
    }

    /// The domain payload contract community `payload:` rulesets follow.
    #[test]
    fn community_yaml_payload_covers_video_subdomains_without_suffix_confusion() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        let entries = provider
            .parse_rules("payload:\n  - '+.bilibili.com'\n  - '+.bilivideo.com'\n")
            .unwrap();
        let index = RuleIndex::compile(&entries);
        for domain in [
            "bilibili.com",
            "api.bilibili.com",
            "search.bilibili.com",
            "cdn.bilivideo.com",
        ] {
            assert!(index.matches(&domain_input(domain)), "{domain}");
        }
        for domain in ["notbilibili.com", "bilibili.com.attacker.example"] {
            assert!(!index.matches(&domain_input(domain)), "{domain}");
        }
    }

    #[test]
    fn ip_providers_reject_mixed_or_negated_updates_without_losing_the_last_set() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut config = test_provider(RuleProviderBehavior::IpCidr).config;
        config.path = Some(file.path().to_str().unwrap().into());
        let provider = RuleProvider::new(config);
        std::fs::write(
            file.path(),
            br#"{"version":5,"rules":[{"ip_cidr":["192.0.2.0/24","2001:db8::/32"]}]}"#,
        )
        .unwrap();
        provider.load().unwrap();
        for entry in [
            r#"{"domain":"wrong.test"}"#,
            r#"{"ip_cidr":"0.0.0.0/0","network":"tcp"}"#,
            r#"{"ip_cidr":"0.0.0.0/0","port":443}"#,
            r#"{"source_ip_cidr":"192.0.2.0/24"}"#,
            r#"{"ip_cidr":"10.0.0.0/8","invert":true}"#,
            r#"{"type":"logical","mode":"or","rules":[{"ip_cidr":"0.0.0.0/0"}]}"#,
        ] {
            let payload =
                format!(r#"{{"version":5,"rules":[{{"ip_cidr":"10.0.0.0/8"}},{entry}]}}"#);
            std::fs::write(file.path(), payload).unwrap();
            let error = provider.load().unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(RuleProviderBehavior::IpCidr.as_str()),
                "{entry}: {error}"
            );
            for (ip, expected) in [
                ("192.0.2.1", true),
                ("2001:db8::1", true),
                ("10.0.0.1", false),
            ] {
                assert_eq!(
                    provider.matches(&RuleMatchInput {
                        dst_ip: Some(ip.parse().unwrap()),
                        ..Default::default()
                    }),
                    expected
                );
            }
        }
    }

    #[test]
    fn sing_box_source_matches_headless_rules_through_provider_loading() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let payload = br#"{
            "version": 5,
            "rules": [{"type":"logical", "mode":"and", "rules":[
                {"domain":"exact.test", "domain_suffix":[".sub.test"],
                 "domain_keyword":"needle", "domain_regex":"^rx[0-9]+[.]test$",
                 "ip_cidr":["192.0.2.42","2001:db8::/32"],
                 "source_ip_cidr":"198.51.100.2", "source_port_range":"50000:",
                 "port":443, "port_range":[":10","8000:8002"], "network":["tcp","udp"]},
                {"type":"logical", "mode":"or", "invert":true, "rules":[
                    {"process_name":"blocked"}, {"process_path_regex":"^/blocked/"}
                ]}
            ]}]
        }"#;
        let set = provider
            .compile_payload(payload)
            .expect("sing-box source rule set");
        let input = RuleMatchInput {
            src_ip: Some("198.51.100.2".parse().unwrap()),
            src_port: Some(50000),
            dst_port: Some(443),
            ..RuleMatchInput::default()
        };
        assert!(set.has_dst_ip_entries());
        for domain in ["exact.test", "a.sub.test", "a.needle.test", "rx12.test."] {
            assert!(
                set.matches(&RuleMatchInput {
                    domain: Some(domain),
                    ..input
                }),
                "{domain}"
            );
        }
        for domain in ["sub.test", "a.exact.test", "unrelated.test"] {
            assert!(
                !set.matches(&RuleMatchInput {
                    domain: Some(domain),
                    ..input
                }),
                "{domain}"
            );
        }
        assert!(set.matches(&RuleMatchInput {
            resolved: &["192.0.2.42".parse().unwrap()],
            dst_port: Some(10),
            ..input
        }));
        assert!(set.matches(&RuleMatchInput {
            dst_ip: Some("2001:db8::2".parse().unwrap()),
            dst_port: Some(8002),
            network: Transport::Udp,
            ..input
        }));
        assert!(!set.matches(&RuleMatchInput {
            domain: Some("exact.test"),
            dst_port: Some(8003),
            ..input
        }));
        assert!(!set.matches(&RuleMatchInput {
            domain: Some("exact.test"),
            src_ip: None,
            ..input
        }));
        assert!(!set.matches(&RuleMatchInput {
            domain: Some("exact.test"),
            process_name: Some("blocked"),
            ..input
        }));
        assert!(!set.matches(&RuleMatchInput {
            domain: Some("exact.test"),
            process_path: Some("/blocked/app"),
            ..input
        }));
    }

    #[test]
    fn rejects_malformed_sing_box_source_and_unsupported_conditions() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        for (payload, diagnostic) in [
            (r#"{"rules":[{"domain":"example.test"}]}"#, "version"),
            (
                r#"{"version":6,"rules":[{"domain":"example.test"}]}"#,
                "version 6",
            ),
            (
                r#"{"version":2,"rules":[{"domain":"a.test","dom\u0061in":"b.test"}]}"#,
                "duplicate",
            ),
            (
                r#"{"version":3,"rules":[{"domain":"example.test","wifi_ssid":"home"}]}"#,
                "wifi_ssid",
            ),
            (
                r#"{"version":4,"rules":[{"type":"logical","mode":"or","rules":[]}]}"#,
                "no rules",
            ),
            (r#"{"version":5,"rules":[{"port":"443"}]}"#, "port"),
            (
                r#"{"version":5,"rules":[{"domain":[],"invert":true}]}"#,
                "no conditions",
            ),
        ] {
            let error = provider.compile_payload(payload.as_bytes()).unwrap_err();
            assert!(error.to_string().contains(diagnostic), "{payload}: {error}");
        }
        for version in 1..=5 {
            let payload =
                format!(r#"{{"version":{version},"rules":[{{"domain_suffix":"example.test"}}]}}"#);
            let set = provider.compile_payload(payload.as_bytes()).unwrap();
            assert!(set.matches(&domain_input("a.example.test")));
        }
    }

    #[test]
    fn mihomo_domain_payload_aligns_exact_suffix_and_wildcard_patterns() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        let set = provider.compile_payload(b"payload:\n  - 'exact.test'\n  - '.sub.test'\n  - '+.tree.test'\n  - 'api.*.wild.test'\n  - 'api.foo.wild.test.extra'\n  - '*.short.test'\n  - 'a.b.short.test'\n").unwrap();
        for host in [
            "exact.test",
            "a.b.sub.test",
            "tree.test",
            "a.b.tree.test",
            "api.foo.wild.test",
            "a.short.test",
            "b.short.test",
        ] {
            assert!(set.matches(&domain_input(host)), "{host}");
        }
        for host in [
            "a.exact.test",
            "sub.test",
            "nottree.test",
            "api.wild.test",
            "api.a.b.wild.test",
            "x.a.short.test",
        ] {
            assert!(!set.matches(&domain_input(host)), "{host}");
        }
        assert!(provider.compile_payload(b"bad*.test").is_err());
    }

    #[test]
    fn classical_port_lists_share_the_provider_budget_even_in_nested_rules() {
        use crate::engine::ruleset::MAX_RULE_SET_ENTRIES;
        let mut budget = RuleBudget::default();
        budget.spend_entries(MAX_RULE_SET_ENTRIES - 6).unwrap();
        classical::parse("SRC-PORT,53/5000-5010", &mut budget).unwrap();
        classical::parse("AND,((DST-PORT,80/443),(NETWORK,tcp))", &mut budget).unwrap();
        let err = classical::parse("SRC-PORT,123", &mut budget).unwrap_err();
        assert!(err.to_string().contains("entries"));
        for port in ["/80", "80/", "80//443", "8081-8080"] {
            let line = format!("OR,((DST-PORT,{port}),(SRC-PORT,53))");
            assert!(
                classical::parse(&line, &mut RuleBudget::default()).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn classical_asn_preserves_lookup_policy_and_checks_the_database() {
        struct Database(bool);
        impl CountryMatcher for Database {
            fn validate_asn(&self) -> Result<()> {
                self.0
                    .then_some(())
                    .ok_or_else(|| Error::config("missing test ASN database"))
            }
            fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
                (ip == "192.0.2.1".parse::<IpAddr>().unwrap()).then_some(64512)
            }
            fn matches_country(&self, _: &str, _: IpAddr) -> bool {
                false
            }
            fn matches_geosite(&self, _: &str, _: &str) -> bool {
                false
            }
            fn load_database(&self, _: &str) -> Result<()> {
                unreachable!()
            }
            fn load_database_from_bytes(&self, _: Vec<u8>) -> Result<()> {
                unreachable!()
            }
            fn load_geosite_database(&self, _: &str) -> Result<()> {
                unreachable!()
            }
        }
        let mut provider = test_provider(RuleProviderBehavior::Classical);
        let payload = b"DOMAIN,other.test\nIP-ASN,64512,no-resolve";
        provider.geo = Arc::new(Database(false));
        assert!(provider.compile_payload(payload).is_err());
        provider.geo = Arc::new(Database(true));
        let set = provider.compile_payload(payload).unwrap();
        assert!(!set.has_dst_ip_entries());
        assert!(set.matches(&dst_input("192.0.2.1")));
        assert!(!set.matches(&dst_input("192.0.2.2")));
        assert!(set.matches(&RuleMatchInput {
            resolved: &["192.0.2.1".parse().unwrap()],
            ..domain_input("example.test")
        }));
        assert!(
            provider
                .compile_payload(b"IP-ASN,64512")
                .unwrap()
                .has_dst_ip_entries()
        );
        for bad in ["0", "+42", "4294967296", "1,src", "1,no-resolve,no-resolve"] {
            assert!(
                provider
                    .compile_payload(format!("IP-ASN,{bad}").as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn mihomo_classical_cidr_modifiers_and_connection_metadata_match() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let set = provider.compile_payload(b"IP-CIDR,10.0.0.0/8,no-resolve\nIP-CIDR6,2001:db8::/32,src\nDST-PORT,443/8000-8010\nSRC-PORT,53\nPROCESS-PATH,/usr/bin/curl\nPROCESS-PATH-REGEX,^/opt/[a-z]{2,4}/app$\nNETWORK,udp\n").unwrap();
        assert!(!set.has_dst_ip_entries());
        assert!(set.matches(&dst_input("10.20.30.40")));
        assert!(!set.matches(&dst_input("2001:db8::2")));
        assert!(set.matches(&src_input("2001:db8::2")));
        let resolved = RuleMatchInput {
            resolved: &["10.20.30.40".parse().unwrap()],
            ..RuleMatchInput::default()
        };
        assert!(set.matches(&resolved));
        assert!(set.matches(&RuleMatchInput {
            no_resolve: true,
            ..resolved
        }));
        for input in [
            RuleMatchInput {
                dst_port: Some(8010),
                ..RuleMatchInput::default()
            },
            RuleMatchInput {
                src_port: Some(53),
                ..RuleMatchInput::default()
            },
            RuleMatchInput {
                process_path: Some("/usr/bin/curl"),
                ..RuleMatchInput::default()
            },
            RuleMatchInput {
                process_path: Some("/opt/tool/app"),
                ..RuleMatchInput::default()
            },
            RuleMatchInput {
                network: Transport::Udp,
                ..RuleMatchInput::default()
            },
        ] {
            assert!(set.matches(&input), "{input:?}");
        }
        assert!(!set.matches(&RuleMatchInput::default()));
    }

    #[test]
    fn mihomo_classical_nested_rules_match_and_request_dns_for_cidr_children() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let set = provider.compile_payload(br#"payload:
          - 'AND,((OR,((DOMAIN-WILDCARD,api*.test),(IP-CIDR,192.0.2.0/24))), (NOT,((PROCESS-NAME-REGEX,^(curl|tool[0-9]{2,4})[.]exe$))))'
        "#).unwrap();
        assert!(set.has_dst_ip_entries());
        assert!(set.matches(&domain_input("API.deep.test")));
        assert!(!set.matches(&domain_input("other.test")));
        let resolved = RuleMatchInput {
            domain: Some("other.test"),
            resolved: &["192.0.2.42".parse().unwrap()],
            ..RuleMatchInput::default()
        };
        assert!(set.matches(&resolved));
        assert!(set.matches(&RuleMatchInput {
            no_resolve: true,
            ..resolved
        }));
        assert!(!set.matches(&RuleMatchInput {
            process_name: Some(r"C:\Tools\TOOL123.EXE"),
            ..resolved
        }));

        let literal = provider
            .compile_payload(b"OR,((IP-CIDR,192.0.2.0/24,no-resolve),(IP-CIDR6,2001:db8::/32,src))")
            .unwrap();
        assert!(!literal.has_dst_ip_entries());
        assert!(literal.matches(&resolved));
        assert!(literal.matches(&src_input("2001:db8::1")));
        assert!(!literal.matches(&dst_input("2001:db8::1")));
    }

    #[test]
    fn mihomo_classical_domain_glob_matches_whole_hosts_with_byte_wildcards() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let glob = provider
            .compile_payload(b"DOMAIN-WILDCARD,api?.*.test")
            .unwrap();
        for domain in ["API1.a.test", "api1.a.b.test", "api1..test"] {
            assert!(glob.matches(&domain_input(domain)), "{domain}");
        }
        for domain in [
            "api.a.test",
            "api12.a.test",
            "xapi1.a.test",
            "api1.a.test.evil",
            "api\u{fc}.a.test",
        ] {
            assert!(!glob.matches(&domain_input(domain)), "{domain}");
        }
        let glob = provider
            .compile_payload(b"DOMAIN-WILDCARD,api??.[literal].test")
            .unwrap();
        assert!(glob.matches(&domain_input("API\u{dc}.[literal].test")));
        assert!(!glob.matches(&domain_input("api12.l.test")));
    }

    #[test]
    fn mihomo_process_name_regex_matches_the_name_with_regex_commas() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let set = provider
            .compile_payload(br"PROCESS-NAME-REGEX,^(curl|tool[0-9]{2, 4})[.]exe$")
            .unwrap();
        assert!(set.matches(&process_input("TOOL123.EXE")));
        assert!(!set.matches(&process_input("tool1.exe")));
        assert!(!set.matches(&RuleMatchInput {
            process_path: Some(r"C:\Tools\curl.exe"),
            ..RuleMatchInput::default()
        }));
    }

    #[test]
    fn classical_process_wildcards_require_metadata_and_work_in_logical_rules() {
        let set = test_provider(RuleProviderBehavior::Classical)
            .compile_payload(
                br"AND,((PROCESS-NAME-WILDCARD,tool?.exe),(PROCESS-PATH-WILDCARD,C:\Tools\*))",
            )
            .unwrap();
        let input = RuleMatchInput {
            process_name: Some("TOOL4.EXE"),
            process_path: Some(r"c:\tools\tool4.exe"),
            ..RuleMatchInput::default()
        };
        assert!(set.matches(&input));
        for mismatch in [
            RuleMatchInput {
                process_path: None,
                ..input
            },
            RuleMatchInput {
                process_name: Some("tool24.exe"),
                ..input
            },
            RuleMatchInput {
                process_path: Some(r"c:\opt\tool4.exe"),
                ..input
            },
        ] {
            assert!(!set.matches(&mismatch));
        }
        let all_names = test_provider(RuleProviderBehavior::Classical)
            .compile_payload(b"PROCESS-NAME-WILDCARD,*")
            .unwrap();
        assert!(!all_names.matches(&RuleMatchInput::default()));
    }

    #[test]
    fn test_parse_bare_domain_entry_is_exact() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        });

        let entry = provider.parse_domain_entry("google.com").unwrap();
        assert!(matches!(entry, CompiledRuleEntry::Domain(_)));
    }

    #[test]
    fn test_parse_domain_entry_full() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        });

        let entry = provider.parse_domain_entry("full:www.google.com").unwrap();
        assert!(matches!(entry, CompiledRuleEntry::Domain(_)));
    }

    #[test]
    fn test_parse_domain_entry_keyword() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        });

        let entry = provider.parse_domain_entry("keyword:google").unwrap();
        assert!(matches!(entry, CompiledRuleEntry::DomainKeyword(_)));
    }

    #[test]
    fn test_matches_domain_suffix() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Domain,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        });

        let entry = CompiledRuleEntry::DomainSuffix("google.com".to_string());
        assert!(provider.matches_entry(&entry, &domain_input("www.google.com")));
        assert!(provider.matches_entry(&entry, &domain_input("google.com")));
        assert!(!provider.matches_entry(&entry, &domain_input("notgoogle.com")));
    }

    #[test]
    fn test_matches_ip_cidr() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "test".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::IpCidr,
            url: None,
            path: Some("test.txt".to_string()),
            interval: 86400,
        });

        let network: IpNet = "192.168.0.0/16".parse().unwrap();
        let entry = CompiledRuleEntry::IpCidr(network);

        assert!(provider.matches_entry(&entry, &dst_input("192.168.1.1")));
        assert!(!provider.matches_entry(&entry, &dst_input("10.0.0.1")));
    }

    #[test]
    fn test_classical_process_name_matches_reference_rules() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "applications".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Classical,
            url: None,
            path: Some("applications.txt".to_string()),
            interval: 86400,
        });

        let entry = classical::parse("PROCESS-NAME,qBittorrent.exe", &mut RuleBudget::default())
            .expect("PROCESS-NAME should be supported");

        assert!(provider.matches_entry(
            &entry,
            &process_input(r"C:\Program Files\qBittorrent\qbittorrent.exe")
        ));
        assert!(!provider.matches_entry(&entry, &process_input("firefox.exe")));
    }

    #[test]
    fn classical_no_resolve_still_matches_a_literal_ip() {
        let provider = RuleProvider::new(RuleProviderConfig {
            name: "networks".to_string(),
            provider_type: RuleProviderType::File,
            format: None,
            behavior: RuleProviderBehavior::Classical,
            url: None,
            path: Some("networks.txt".to_string()),
            interval: 86400,
        });

        let entry = classical::parse("IP-CIDR,10.0.0.0/8,no-resolve", &mut RuleBudget::default())
            .expect("IP-CIDR should be supported");

        assert!(provider.matches_entry(&entry, &dst_input("10.20.30.40")));
    }

    /// The binary path end to end: a `.srs` payload is detected, decoded, and
    /// answers matches through the provider — the same entry point a text
    /// provider uses.
    #[test]
    fn a_sing_box_binary_payload_is_detected_and_matched() {
        use crate::engine::ruleset::succinct::DomainMatcher;
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let matcher =
            DomainMatcher::build(std::iter::empty::<String>(), ["example.com".to_string()]);
        let mut set_bytes = Vec::new();
        matcher.write_for_test(&mut set_bytes);

        let mut body = Vec::new();
        body.push(1); // one rule
        body.push(0); // default rule
        body.push(2); // domain item
        body.extend_from_slice(&set_bytes);
        body.push(0xFF); // final
        body.push(0); // not inverted

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&body).expect("compress");
        let mut payload = Vec::new();
        payload.extend_from_slice(b"SRS");
        payload.push(5);
        payload.extend_from_slice(&encoder.finish().expect("finish"));

        let provider = test_provider(RuleProviderBehavior::Classical);
        let set = provider
            .compile_payload(&payload)
            .expect("a binary payload compiles");
        assert_eq!(set.matchable_count(), 1);
        assert!(set.matches(&domain_input("www.example.com")));
        assert!(set.matches(&domain_input("example.com")));
        assert!(!set.matches(&domain_input("example.org")));
        // A binary set of domains must never trigger a DNS lookup.
        assert!(!set.has_dst_ip_entries());

        let mut config = test_provider(RuleProviderBehavior::Domain).config;
        assert!(
            test_provider(RuleProviderBehavior::IpCidr)
                .compile_payload(&payload)
                .is_err()
        );
        config.format = Some(crate::engine::ruleset::Format::Srs);
        let file = tempfile::NamedTempFile::new().unwrap();
        config.path = Some(file.path().to_str().unwrap().into());
        std::fs::write(file.path(), &payload).unwrap();
        let provider = RuleProvider::new(config.clone());
        provider.load().unwrap();
        config.behavior = RuleProviderBehavior::IpCidr;
        assert!(RuleProvider::new(config).load().is_err());
        for invalid in [&payload[..payload.len() - 2], b"bad.example.org".as_slice()] {
            std::fs::write(file.path(), invalid).unwrap();
            assert!(provider.load().is_err());
            assert!(provider.matches(&domain_input("www.example.com")));
            assert!(!provider.matches(&domain_input("bad.example.org")));
        }
    }

    /// Stop at the first excess keyword, before parsing even one more rule.
    #[test]
    fn a_payload_past_the_keyword_ceiling_is_refused() {
        let provider = test_provider(RuleProviderBehavior::Classical);
        let mut payload = String::new();
        for index in 0..=crate::engine::ruleset::MAX_RULE_SET_KEYWORDS {
            payload.push_str(&format!("DOMAIN-KEYWORD,word{index}\n"));
        }
        payload.push_str("UNKNOWN-RULE,unreachable\n");
        let error = provider
            .compile_payload(payload.as_bytes())
            .expect_err("the ceiling must be enforced");
        assert!(error.to_string().contains("keyword"), "{error}");
    }

    #[test]
    fn domain_regex_budget_stops_before_a_malformed_tail() {
        let provider = test_provider(RuleProviderBehavior::Domain);
        let mut payload = "regexp:^test$\n".repeat(MAX_RULE_SET_REGEXES + 1);
        payload.push_str("invalid/pattern\n");
        let error = provider.compile_payload(payload.as_bytes()).unwrap_err();
        assert!(
            error.to_string().contains("regular expression limit"),
            "{error}"
        );
    }

    /// The same ceiling applies to the binary container, read from its own count.
    #[test]
    fn a_binary_payload_past_the_entry_ceiling_is_refused() {
        use crate::engine::ruleset::mrs;

        let body = {
            let set = crate::engine::ruleset::succinct::SuccinctSet::from_keys(vec![
                "moc.elpmaxe".to_string(),
            ]);
            let mut body = Vec::new();
            set.write_wire_v1(&mut body);
            body
        };
        let payload = mrs::encode_for_test(
            0,
            &body,
            crate::engine::ruleset::MAX_RULE_SET_ENTRIES + 1,
            &[],
        );
        let provider = test_provider(RuleProviderBehavior::Domain);
        let error = provider
            .compile_payload(&payload)
            .expect_err("the ceiling must be enforced");
        assert!(error.to_string().contains("ceiling"), "{error}");
    }

    /// The `.mrs` container end to end: detected by its zstd frame, decompressed,
    /// decoded, and matched through the provider's normal entry point.
    #[test]
    fn a_binary_mrs_payload_is_detected_and_matched() {
        use crate::engine::ruleset::mrs;
        use crate::engine::ruleset::succinct::SuccinctSet;

        // An exact key: `example.com` and nothing below it.
        let set = SuccinctSet::from_keys(vec!["moc.elpmaxe".to_string()]);
        let mut body = Vec::new();
        set.write_wire_v1(&mut body);
        let payload = mrs::encode_for_test(0, &body, 1, &[]);

        let provider = test_provider(RuleProviderBehavior::Domain);
        let compiled = provider
            .compile_payload(&payload)
            .expect("a binary payload compiles");
        assert_eq!(compiled.matchable_count(), 1);
        assert!(compiled.matches(&domain_input("example.com")));
        assert!(!compiled.matches(&domain_input("www.example.com")));
        assert!(!compiled.has_dst_ip_entries());
        // A skippable frame may precede the zstd frame carrying MRS data.
        let mut with_prefix = vec![0x5f, 0x2a, 0x4d, 0x18, 1, 0, 0, 0, 0xab];
        with_prefix.extend_from_slice(&payload);
        assert!(
            test_provider(RuleProviderBehavior::IpCidr)
                .compile_payload(&with_prefix)
                .is_err()
        );
        let compiled = provider.compile_payload(&with_prefix).unwrap();
        assert!(compiled.matches(&domain_input("example.com")));
    }

    /// An address set, which is the other behavior the container defines.
    #[test]
    fn a_binary_mrs_address_set_matches_by_destination() {
        use crate::engine::ruleset::mrs;

        let mut body = Vec::new();
        body.push(1);
        body.extend_from_slice(&1i64.to_be_bytes());
        for address in ["10.0.0.0", "10.255.255.255"] {
            let ipv4: std::net::Ipv4Addr = address.parse().expect("address");
            body.extend_from_slice(&ipv4.to_ipv6_mapped().octets());
        }
        let payload = mrs::encode_for_test(1, &body, 1, &[]);

        let provider = test_provider(RuleProviderBehavior::IpCidr);
        let compiled = provider
            .compile_payload(&payload)
            .expect("a binary payload compiles");
        assert!(compiled.has_dst_ip_entries());
        assert!(compiled.matches(&RuleMatchInput {
            dst_ip: Some("10.9.8.7".parse().expect("ip")),
            ..RuleMatchInput::default()
        }));
        assert!(!compiled.matches(&RuleMatchInput {
            dst_ip: Some("11.0.0.1".parse().expect("ip")),
            ..RuleMatchInput::default()
        }));
    }

    /// The index and the single-entry path must agree on every input. They use
    /// different mechanisms — hash sets and label walking against a direct scan
    /// — so this is what keeps the two from drifting apart.
    #[test]
    fn the_index_agrees_with_the_single_entry_path() {
        let entries = vec![
            CompiledRuleEntry::Domain("exact.example.com".to_string()),
            CompiledRuleEntry::DomainSuffix("suffix.example.com".to_string()),
            CompiledRuleEntry::DomainKeyword("keyword".to_string()),
            CompiledRuleEntry::DomainRegex(Regex::new(r"^re\..*\.net$").expect("valid regex")),
            CompiledRuleEntry::IpCidr("10.0.0.0/8".parse().expect("valid cidr")),
            CompiledRuleEntry::Classical {
                rule_type: ClassicalRuleType::SrcIpCidr,
                pattern: "192.168.0.0/16".to_string(),
                regex: None,
            },
            CompiledRuleEntry::Classical {
                rule_type: ClassicalRuleType::ProcessName,
                pattern: "qbittorrent.exe".to_string(),
                regex: None,
            },
        ];
        let provider = provider_with_entries(entries.clone());
        let index = RuleIndex::compile(&entries);

        let cases = [
            domain_input("exact.example.com"),
            domain_input("EXACT.EXAMPLE.COM"),
            domain_input("a.suffix.example.com"),
            domain_input("suffix.example.com"),
            domain_input("notsuffix.example.com"),
            domain_input("www.keyword.net"),
            domain_input("re.foo.net"),
            domain_input("re.foo.org"),
            dst_input("10.1.2.3"),
            dst_input("11.1.2.3"),
            src_input("192.168.5.5"),
            src_input("10.1.2.3"),
            process_input(r"C:\Program Files\qBittorrent\qbittorrent.exe"),
            process_input("firefox.exe"),
            RuleMatchInput {
                domain: Some("www.google.com"),
                dst_ip: Some("10.0.0.1".parse().expect("valid")),
                src_ip: Some("192.168.1.1".parse().expect("valid")),
                process_name: Some("chrome"),
                ..RuleMatchInput::default()
            },
        ];

        for case in cases {
            let expected = entries
                .iter()
                .any(|entry| provider.matches_entry(entry, &case));
            assert_eq!(
                index.matches(&case),
                expected,
                "index and direct path disagree on {case:?}"
            );
        }
    }

    /// `SRC-IP-CIDR` compares the source address and `IP-CIDR` the destination.
    /// They used to share one branch that read the destination for both, so a
    /// source rule could never fire.
    #[test]
    fn source_and_destination_cidrs_use_different_addresses() {
        let index = RuleIndex::compile(&[
            CompiledRuleEntry::Classical {
                rule_type: ClassicalRuleType::SrcIpCidr,
                pattern: "192.168.0.0/16".to_string(),
                regex: None,
            },
            CompiledRuleEntry::Classical {
                rule_type: ClassicalRuleType::IpCidr,
                pattern: "10.0.0.0/8".to_string(),
                regex: None,
            },
        ]);

        let case = |src: &str, dst: &str| RuleMatchInput {
            src_ip: Some(src.parse().expect("valid")),
            dst_ip: Some(dst.parse().expect("valid")),
            ..RuleMatchInput::default()
        };

        assert!(index.matches(&case("192.168.1.1", "203.0.113.1")));
        assert!(index.matches(&case("203.0.113.1", "10.1.1.1")));
        assert!(!index.matches(&case("203.0.113.1", "203.0.113.2")));
        // A source address must not satisfy a destination rule.
        assert!(!index.matches(&src_input("10.1.1.1")));
    }

    /// A suffix is a label boundary, not a string tail.
    #[test]
    fn suffix_matching_respects_the_label_boundary() {
        let index =
            RuleIndex::compile(&[CompiledRuleEntry::DomainSuffix("example.com".to_string())]);
        assert!(index.matches(&domain_input("example.com")));
        assert!(index.matches(&domain_input("a.example.com")));
        assert!(index.matches(&domain_input("EXAMPLE.COM")));
        assert!(!index.matches(&domain_input("notexample.com")));
        assert!(!index.matches(&domain_input("example.com.evil.net")));
    }

    /// Unusable entries are reported rather than dropped: a rule that never
    /// matches is invisible otherwise.
    #[test]
    fn unusable_entries_are_reported() {
        let index = RuleIndex::compile(&[
            CompiledRuleEntry::IpCidr("10.0.0.0/8".parse().expect("valid")),
            CompiledRuleEntry::Classical {
                rule_type: ClassicalRuleType::IpCidr,
                pattern: "not-a-cidr".to_string(),
                regex: None,
            },
        ]);
        assert_eq!(index.matchable_count(), 1);
        assert_eq!(index.rejected.len(), 1);
        assert!(index.rejected[0].contains("not-a-cidr"));
    }

    /// Folding must borrow when the hostname is already lowercase, which is what
    /// every well-formed client sends.
    #[test]
    fn folding_borrows_when_there_is_nothing_to_fold() {
        assert!(matches!(fold_ascii_lower("example.com"), Cow::Borrowed(_)));
        assert!(matches!(fold_ascii_lower("Example.com"), Cow::Owned(_)));
    }
}
