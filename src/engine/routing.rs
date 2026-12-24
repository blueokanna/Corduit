use crate::common::bogon::{BogonType, classify_bogon};
use crate::common::domain::is_local_hostname;
use crate::common::socket::DialContext;
#[cfg(test)]
use crate::engine::config::RuleConfig;
use crate::engine::config::rule_compiler::{self, CompiledRule, MAX_RULE_DEPTH, Matcher};
use crate::engine::config::{Config, Mode, RuleType};
use crate::engine::error::{Error, Result};
use crate::engine::geoip::{CountryMatcher, GeoIpManager, is_non_routable};
use crate::engine::network::InstanceNetwork;
use crate::engine::predicate as wasm;
use crate::engine::rule_provider::{RuleProviderConfig, RuleProviderManager, RuleProviders};
use crate::engine::ruleset::lowercase_mihomo_hostname;
use ipnet::IpNet;
use parking_lot::RwLock;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, binary_heap::PeekMut};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

mod subrules;
mod wasm_input;

static RUNTIME_PROXY_MODE: AtomicI32 = AtomicI32::new(0);
static RUNTIME_RULE_PROVIDERS: std::sync::LazyLock<StdRwLock<Vec<RuleProviderConfig>>> =
    std::sync::LazyLock::new(|| StdRwLock::new(Vec::new()));
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

fn is_local_address(ip: IpAddr) -> bool {
    matches!(
        classify_bogon(ip),
        BogonType::Private | BogonType::Loopback | BogonType::LinkLocal
    )
}

/// Runtime proxy mode values.
///
/// Kept as `i32` because they cross the C ABI (see `corduit-lib`); the names
/// below are the single source of truth so the engine never spells magic
/// numbers.
pub mod proxy_mode {
    /// Follow the configured `general.mode`.
    pub const CONFIG: i32 = 0;
    /// Route everything through the proxy group.
    pub const GLOBAL: i32 = 1;
    /// Route everything directly.
    pub const DIRECT: i32 = 2;
    /// Use rule matching.
    pub const RULE: i32 = 3;
}

/// Override routing for the default singleton and legacy routers.
pub fn set_runtime_proxy_mode(mode: i32) {
    store_proxy_mode(&RUNTIME_PROXY_MODE, mode);
}

fn store_proxy_mode(slot: &AtomicI32, mode: i32) {
    let normalized = match mode {
        proxy_mode::CONFIG | proxy_mode::GLOBAL | proxy_mode::DIRECT | proxy_mode::RULE => mode,
        // Unknown values fall back to the configured mode instead of
        // poisoning the engine with an unhandled state.
        _ => proxy_mode::CONFIG,
    };
    tracing::info!("Setting runtime proxy mode to {}", normalized);
    slot.store(normalized, Ordering::SeqCst);
}

pub fn get_runtime_proxy_mode() -> i32 {
    RUNTIME_PROXY_MODE.load(Ordering::SeqCst)
}

pub fn set_runtime_rule_providers(providers: Vec<RuleProviderConfig>) {
    match RUNTIME_RULE_PROVIDERS.write() {
        Ok(mut configured) => *configured = providers,
        Err(poisoned) => *poisoned.into_inner() = providers,
    }
}

pub(crate) fn runtime_rule_providers() -> Vec<RuleProviderConfig> {
    match RUNTIME_RULE_PROVIDERS.read() {
        Ok(configured) => configured.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

struct LocalRouting {
    mode: AtomicI32,
    dial: DialContext,
}

pub struct Router {
    /// Only compatibility constructors follow the singleton's live overrides.
    local: Option<LocalRouting>,
    config: Arc<RwLock<Config>>,
    rules: RwLock<RuleTable>,
    /// Pre-resolved default outbound tags — no per-request scan of `outbounds`.
    defaults: RwLock<DefaultOutbounds>,
    geoip_manager: Arc<dyn CountryMatcher>,
    /// Arc so the background provider updater can share the same manager.
    rule_provider_manager: Arc<RuleProviderManager>,
}

pub(super) struct PreparedRoutes {
    rules: RuleTable,
    defaults: DefaultOutbounds,
    providers: RuleProviders,
}

/// Fallback outbound tags resolved once per configuration, not per request.
#[derive(Debug, Clone)]
struct DefaultOutbounds {
    direct: String,
    global: Option<String>,
    default: String,
    direct_or_reject: HashSet<String>,
}

/// Transport a connection uses.
///
/// Spelled `tcp` / `udp` in a `network` rule payload, matching the vocabulary
/// the profiles this engine consumes are written in. It is the same type a
/// binary rule set constrains, so a `NETWORK,tcp` rule and a `.srs` `network`
/// condition can never drift apart.
pub use crate::engine::ruleset::Transport as Network;

/// Which inbound a connection arrived on.
///
/// The vocabulary matches the profiles this engine consumes: `in-type` sees
/// the protocol as the client spoke it (`HTTP` or `SOCKS5`), `in-name` the
/// inbound it landed on (`http`, `socks`, `mixed`), `in-user` the username
/// the inbound authenticated, and `in-port` the port the inbound listens on.
///
/// A connection the engine dials for itself — a health probe, a rule-set
/// fetch — carries no inbound at all, so inbound rules cannot match it. That
/// is deliberate: those connections were not sent to an inbound by anybody.
#[derive(Debug, Clone, Copy, Default)]
pub struct InboundContext<'a> {
    /// Inbound name as configured (`http`, `socks`, `mixed`).
    pub name: Option<&'a str>,
    /// Protocol the client used (`HTTP`, `SOCKS5`).
    pub inbound_type: Option<&'a str>,
    /// Username the inbound authenticated, when it required one.
    pub user: Option<&'a str>,
    /// Port the inbound listens on.
    pub port: Option<u16>,
}

/// Visible request metadata. A CONNECT tunnel has no visible inner URL.
#[derive(Clone, Copy)]
pub struct HttpContext<'a> {
    pub method: &'a str,
    pub url: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

/// Everything a rule may inspect about one connection attempt.
///
/// A struct rather than a parameter list on purpose. While the inputs were
/// positional `Option`s a call site could not tell a source port from a
/// destination port, and `src-port` and `dst-port` were both fed the
/// destination port as a result.
#[derive(Debug, Clone, Copy, Default)]
pub struct RouteRequest<'a> {
    /// Destination hostname, when the client supplied one.
    pub domain: Option<&'a str>,
    /// Destination address, when the client already knows it.
    pub dst_ip: Option<IpAddr>,
    /// Destination port.
    pub dst_port: Option<u16>,
    /// Address the connection originates from.
    pub src_ip: Option<IpAddr>,
    /// Port the connection originates from.
    pub src_port: Option<u16>,
    /// Transport in use.
    pub network: Network,
    /// Executable name owning the connection, when it is resolvable.
    pub process_name: Option<&'a str>,
    /// Full executable path, when it is resolvable.
    pub process_path: Option<&'a str>,
    /// OS owner supplied by a trusted local flow source. UID zero is valid.
    pub uid: Option<u32>,
    /// Six-bit differentiated services code point, without the ECN bits.
    pub dscp: Option<u8>,
    /// Previous routing stage supplied by the embedding host.
    pub rematch_name: Option<&'a str>,
    /// Which inbound the connection arrived on.
    pub inbound: InboundContext<'a>,
}

/// What one routing decision decided, and how long it took.
#[derive(Debug, Clone)]
pub struct RouteDecision {
    /// Outbound tag the request was routed to.
    pub outbound: String,
    /// Position in the configured rule list of the rule that decided it.
    /// `None` when a routing mode short-circuited the list, or when no rule
    /// matched and the default outbound was used.
    pub rule_index: Option<usize>,
    /// Type of the rule that decided it, when a rule did.
    pub rule_type: Option<RuleType>,
    /// Wall-clock time the decision took.
    pub elapsed: Duration,
}

/// Rules and their index swap together under one lock on profile reload.
/// Keep original positions: a suffix rule must never leapfrog an earlier
/// regex, IP or process rule just because it can be indexed.
struct RuleTable {
    rules: Vec<CompiledRule>,
    named: HashMap<String, RuleTable>,
    rematches: HashMap<String, subrules::Rematch>,
    exact: HashMap<String, Vec<usize>>,
    suffix: HashMap<String, Vec<usize>>,
    known_networks: Vec<(IpNet, usize)>,
    prefix_lengths: [Vec<u8>; 2],
    residual: Vec<usize>,
    uses_domain: bool,
    uses_uid: bool,
    uses_process: bool,
    uses_sets: bool,
}

impl From<Vec<CompiledRule>> for RuleTable {
    fn from(rules: Vec<CompiledRule>) -> Self {
        let mut table = Self {
            uses_domain: rules.iter().any(CompiledRule::uses_domain),
            uses_uid: rules.iter().any(|r| r.contains(RuleType::Uid)),
            uses_process: rules.iter().any(CompiledRule::uses_process),
            uses_sets: rules.iter().any(|r| r.contains(RuleType::RuleSet)),
            rules,
            named: HashMap::new(),
            rematches: HashMap::new(),
            exact: HashMap::new(),
            suffix: HashMap::new(),
            known_networks: Vec::new(),
            prefix_lengths: Default::default(),
            residual: Vec::new(),
        };
        for (position, rule) in table.rules.iter().enumerate() {
            match rule.rule_type {
                RuleType::Domain => table
                    .exact
                    .entry(rule.pattern.clone())
                    .or_default()
                    .push(position),
                RuleType::DomainSuffix => table
                    .suffix
                    .entry(rule.pattern.trim_start_matches('.').to_string())
                    .or_default()
                    .push(position),
                // Retain duplicate positions. A DNS lookup between two equal
                // prefixes can change the result of the later one.
                RuleType::IpCidr if rule.no_resolve => {
                    if let Matcher::Ip(network) = rule.matcher {
                        let lengths =
                            &mut table.prefix_lengths[usize::from(network.addr().is_ipv6())];
                        if !lengths.contains(&network.prefix_len()) {
                            lengths.push(network.prefix_len());
                        }
                        table.known_networks.push((network.trunc(), position));
                    }
                }
                _ => {
                    table.residual.push(position);
                }
            }
        }
        table.known_networks.sort_unstable();
        table
    }
}

impl std::ops::Deref for RuleTable {
    type Target = Vec<CompiledRule>;
    fn deref(&self) -> &Self::Target {
        &self.rules
    }
}

impl RuleTable {
    fn first_network(&self, ip: IpAddr, start: usize) -> Option<usize> {
        self.prefix_lengths[usize::from(ip.is_ipv6())]
            .iter()
            .filter_map(|&length| {
                let key = IpNet::new(ip, length).ok()?.trunc();
                let pos = self
                    .known_networks
                    .partition_point(|entry| *entry < (key, start));
                let &(network, index) = self.known_networks.get(pos)?;
                (network == key).then_some(index)
            })
            .min()
    }

    // The context can gain addresses during a logical condition or a call
    // into another table. Merge the next matching prefix at that point only.
    fn cursor(
        &self,
        context: &MatchContext<'_>,
    ) -> impl FnMut(&MatchContext<'_>) -> Option<usize> + '_ {
        let mut order = self.candidates(context.domain).peekable();
        let mut checked = self.known_networks.is_empty();
        let mut pending = None;
        let mut start = 0;
        move |context| {
            if !checked && (context.dst_ip.is_some() || context.resolved.is_some()) {
                checked = true;
                pending = context
                    .dst_candidates()
                    .filter_map(|ip| self.first_network(ip, start))
                    .min();
            }
            let index = if pending.is_some_and(|p| order.peek().is_none_or(|&next| p < next)) {
                // An ineligible UDP outbound can skip this matching prefix.
                // Look up its successor only if the caller asks for more.
                checked = false;
                pending.take()?
            } else {
                order.next()?
            };
            start = index + 1;
            Some(index)
        }
    }

    fn candidates(&self, domain: Option<&str>) -> impl Iterator<Item = usize> + '_ {
        let mut first: &[usize] = &[];
        let mut remaining = BinaryHeap::new();
        let mut add = |positions| {
            if first.is_empty() {
                first = positions;
            } else {
                remaining.push(Reverse(positions));
            }
        };
        if let Some(domain) = domain.filter(|_| !self.exact.is_empty() || !self.suffix.is_empty()) {
            let domain = domain.trim_end_matches('.');
            let lowercase;
            let normalized = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
                lowercase = domain.to_ascii_lowercase();
                lowercase.as_str()
            } else {
                domain
            };
            if let Some(exact) = self.exact.get(normalized) {
                add(exact.as_slice());
            }
            let mut tail = normalized;
            loop {
                if let Some(suffix) = self.suffix.get(tail) {
                    add(suffix.as_slice());
                }
                let Some((_, rest)) = tail.split_once('.') else {
                    break;
                };
                tail = rest;
            }
        }
        // Each slice is already in profile order. Keep the common single
        // lookup inline and advance only the slice that supplies the next rule.
        let mut residual = self.residual.as_slice();
        std::iter::from_fn(move || {
            let inline = match (first.first(), residual.first()) {
                (Some(a), Some(b)) if a < b => &mut first,
                (_, Some(_)) => &mut residual,
                _ => &mut first,
            };
            if let Some(mut next) = remaining.peek_mut()
                && inline.first().is_none_or(|&index| next.0[0] < index)
            {
                let index = next.0[0];
                let tail = &next.0[1..];
                if tail.is_empty() {
                    PeekMut::pop(next);
                } else {
                    next.0 = tail;
                }
                return Some(index);
            }
            let (&index, tail) = inline.split_first()?;
            *inline = tail;
            Some(index)
        })
    }
}

impl CompiledRule {
    fn children(&self) -> &[Self] {
        match &self.matcher {
            Matcher::Children(children) => children,
            _ => &[],
        }
    }

    fn contains(&self, kind: RuleType) -> bool {
        self.rule_type == kind || self.children().iter().any(|r| r.contains(kind))
    }

    fn uses_process(&self) -> bool {
        self.uses_json()
            || matches!(
                self.rule_type,
                RuleType::ProcessName
                    | RuleType::ProcessNameRegex
                    | RuleType::ProcessNameWildcard
                    | RuleType::ProcessPath
                    | RuleType::ProcessPathRegex
                    | RuleType::ProcessPathWildcard
            )
            || self.children().iter().any(Self::uses_process)
    }

    fn uses_json(&self) -> bool {
        matches!(&self.matcher, Matcher::Wasm(p) if matches!(p.as_ref(), wasm::Program::Json(_)))
    }

    fn uses_domain(&self) -> bool {
        match self.rule_type {
            RuleType::Wasm | RuleType::Script => self.uses_json(),
            RuleType::Domain
            | RuleType::DomainSuffix
            | RuleType::DomainKeyword
            | RuleType::DomainRegex
            | RuleType::DomainWildcard
            | RuleType::Geosite
            | RuleType::RuleSet => true,
            RuleType::And | RuleType::Or | RuleType::Not | RuleType::SubRule => {
                self.children().iter().any(Self::uses_domain)
            }
            _ => false,
        }
    }

    fn matches_number(&self, n: u32) -> bool {
        matches!(&self.matcher, Matcher::Numbers(ranges) if ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&n)))
    }

    fn matches_text(&self, text: &str) -> bool {
        match &self.matcher {
            Matcher::Glob(regex) => regex.is_match(lowercase_mihomo_hostname(text).as_bytes()),
            Matcher::Regex(regex) => regex.is_match(text),
            _ => false,
        }
    }

    fn matches_ip(&self, address: IpAddr) -> bool {
        let Matcher::Ip(network) = self.matcher else {
            return false;
        };
        if matches!(self.rule_type, RuleType::IpCidr | RuleType::SrcIpCidr) {
            return network.contains(&address);
        }
        // A suffix counts low-order bits. Keep the untruncated address, and
        // use trailing_zeros so /0 and full-width masks need no special shifts.
        let equal_bits = match (network.addr(), address) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (a.to_bits() ^ b.to_bits()).trailing_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (a.to_bits() ^ b.to_bits()).trailing_zeros(),
            _ => return false,
        };
        equal_bits >= u32::from(network.prefix_len())
    }

    fn matches_port(&self, port: u16) -> bool {
        matches!(&self.matcher, Matcher::Ports(ranges) if crate::engine::ruleset::port_in(ranges, port))
    }

    /// A rule with every optional field empty, for tests that only care about
    /// the type and the pattern.
    #[cfg(test)]
    fn blank() -> Self {
        Self {
            rule_type: RuleType::Match,
            pattern: String::new(),
            outbound: String::new(),
            matcher: Matcher::Text,
            no_resolve: false,
            hits: AtomicU64::new(0),
        }
    }
}

/// The inputs a compiled rule is evaluated against.
struct MatchContext<'a> {
    /// The routing mode this request is being decided under.
    mode: Mode,
    domain: Option<&'a str>,
    dst_ip: Option<IpAddr>,
    resolved: Option<Vec<IpAddr>>,
    dst_port: Option<u16>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    network: Network,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    uid: Option<u32>,
    dscp: Option<u8>,
    rematch_name: Option<&'a str>,
    inbound: InboundContext<'a>,
    http: Option<HttpContext<'a>>,
}

impl MatchContext<'_> {
    /// The subset of this context that a rule set matches against.
    ///
    /// The flag controls whether this rule can initiate a lookup.
    fn rule_input(&self, no_resolve: bool) -> crate::engine::rule_provider::RuleMatchInput<'_> {
        crate::engine::rule_provider::RuleMatchInput {
            domain: self.domain,
            dst_ip: self.dst_ip,
            resolved: self.resolved.as_deref().unwrap_or_default(),
            no_resolve,
            src_ip: self.src_ip,
            process_name: self.process_name,
            process_path: self.process_path,
            network: self.network,
            dst_port: self.dst_port,
            src_port: self.src_port,
        }
    }

    /// Addresses an `ip-cidr` / `geoip` rule may compare against.
    ///
    /// Once known, addresses are available to all subsequent conditions.
    fn dst_candidates(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let resolved = self.resolved.as_deref().unwrap_or_default();
        self.dst_ip.into_iter().chain(resolved.iter().copied())
    }
}

impl Router {
    /// Ask only at the leaf reached by short-circuit evaluation. Looking ahead
    /// through an AND/OR would disclose names for branches we never evaluate.
    fn wants_dst_ip(&self, rule: &CompiledRule) -> bool {
        if rule.no_resolve {
            return false;
        }
        match rule.rule_type {
            RuleType::IpCidr | RuleType::IpSuffix | RuleType::IpAsn | RuleType::Geoip => true,
            RuleType::RuleSet => self
                .rule_provider_manager
                .carries_dst_ip_entries(&rule.pattern),
            _ => false,
        }
    }

    pub fn new(config: Arc<RwLock<Config>>) -> Result<Self> {
        Self::new_with_providers(config, runtime_rule_providers())
    }

    pub(crate) fn new_with_providers(
        config: Arc<RwLock<Config>>,
        provider_configs: Vec<RuleProviderConfig>,
    ) -> Result<Self> {
        Self::build(config, provider_configs, None)
    }

    pub(super) fn new_isolated(
        config: Arc<RwLock<Config>>,
        provider_configs: Vec<RuleProviderConfig>,
        network: InstanceNetwork,
    ) -> Result<Self> {
        Self::build(
            config,
            provider_configs,
            Some(LocalRouting {
                mode: AtomicI32::new(proxy_mode::CONFIG),
                dial: network.dial_context(),
            }),
        )
    }

    fn build(
        config: Arc<RwLock<Config>>,
        provider_configs: Vec<RuleProviderConfig>,
        local: Option<LocalRouting>,
    ) -> Result<Self> {
        let (rules, defaults) = Self::compile_config(&config.read(), &provider_configs)?;
        let geoip_manager: Arc<dyn CountryMatcher> = Arc::new(GeoIpManager::with_lazy_discovery());
        let dial = local
            .as_ref()
            .map_or_else(DialContext::process_default, |routing| routing.dial.clone());
        let rule_provider_manager = Arc::new(RuleProviderManager::with_dial(dial));
        let (dns, tcp_concurrent) = {
            let profile = config.read();
            (profile.dns.clone(), profile.general.tcp_concurrent)
        };
        rule_provider_manager.replace_all(rule_provider_manager.prepare(
            provider_configs,
            &dns,
            tcp_concurrent,
        )?);
        Ok(Self {
            local,
            config,
            rules: RwLock::new(rules),
            defaults: RwLock::new(defaults),
            geoip_manager,
            rule_provider_manager,
        })
    }

    fn compile_config(
        config: &Config,
        providers: &[RuleProviderConfig],
    ) -> Result<(RuleTable, DefaultOutbounds)> {
        rule_compiler::validate_sub_rules(config)?;
        let mut budget = wasm::Budget::with_scripts(&config.wasm_scripts)?;
        let mut rules = RuleTable::from(rule_compiler::compile_table(&config.rules, &mut budget)?);
        for node in &config.outbounds {
            if node.outbound_type == crate::engine::config::OutboundType::Rematch {
                let (name, table) = node.rematch_targets()?;
                rules.rematches.insert(
                    node.tag.clone(),
                    subrules::Rematch {
                        name: name.map(Into::into),
                        table: table.map(Into::into),
                    },
                );
            }
        }
        let mut configured_names = HashMap::new();
        for provider in providers {
            if configured_names
                .insert(provider.name.as_str(), provider.behavior)
                .is_some()
            {
                return Err(Error::config(format!(
                    "Duplicate rule provider name '{}'",
                    provider.name
                )));
            }
        }
        Self::validate_provider_references(&rules, &configured_names)?;
        super::config::validator::ConfigValidator::validate_dns_providers(
            &config.dns,
            &configured_names,
        )?;
        for (name, table) in &config.sub_rules {
            let table = RuleTable::from(rule_compiler::compile_table(table, &mut budget)?);
            Self::validate_provider_references(&table, &configured_names)?;
            rules.uses_domain |= table.uses_domain;
            rules.uses_uid |= table.uses_uid;
            rules.uses_process |= table.uses_process;
            rules.uses_sets |= table.uses_sets;
            rules.named.insert(name.clone(), table);
        }
        Ok((rules, Self::resolve_default_outbounds(config)))
    }

    pub(crate) fn validate_resources(&self) -> Result<()> {
        self.check_dns_categories(&self.config.read())?;
        self.check_tables(&self.rules.read())
    }

    fn check_dns_categories(&self, config: &Config) -> Result<()> {
        use crate::common::domain::DomainSelector;
        for entry in config.dns.policy_selectors() {
            if let Some(DomainSelector::GeoSite(name)) =
                DomainSelector::parse(entry).map_err(Error::config)?
            {
                self.geoip_manager.validate_geosite(name)?;
            }
        }
        Ok(())
    }

    /// Bind to this profile's indexes. In-place provider refreshes remain visible,
    /// while a replaced profile cannot reinterpret the same provider name. Weak
    /// handles avoid a resolver -> provider -> dial context -> resolver cycle.
    pub(super) fn dns_lookup(
        &self,
        config: &Config,
        staged: Option<&PreparedRoutes>,
    ) -> Option<crate::dns::engine_resolver::PolicyLookup> {
        use crate::common::domain::DomainSelector;
        let mut providers = HashMap::new();
        let mut active = false;
        for entry in config.dns.policy_selectors() {
            if let Ok(Some(selector)) = DomainSelector::parse(entry) {
                active = true;
                if let DomainSelector::RuleSet(name) = selector {
                    let provider = match staged {
                        Some(routes) => routes.providers.get(name).cloned(),
                        None => self.rule_provider_manager.get_provider(name),
                    };
                    if let Some(provider) = provider {
                        providers.insert(name.to_owned(), Arc::downgrade(&provider));
                    }
                }
            }
        }
        if !active {
            return None;
        }
        let geo = Arc::clone(&self.geoip_manager);
        Some(Arc::new(move |selector, domain| match selector {
            DomainSelector::RuleSet(name) => Some(providers.get(name)?.upgrade()?.matches(
                &crate::engine::rule_provider::RuleMatchInput {
                    domain: Some(domain),
                    no_resolve: true,
                    ..Default::default()
                },
            )),
            DomainSelector::GeoSite(name) => {
                geo.validate_geosite(name).ok()?;
                Some(geo.matches_geosite(name, domain))
            }
        }))
    }

    fn check_tables(&self, root: &RuleTable) -> Result<()> {
        self.check_categories(root)?;
        for child in root.named.values() {
            self.check_categories(child)?;
        }
        Ok(())
    }

    fn check_categories(&self, rules: &[CompiledRule]) -> Result<()> {
        // Only the top-level list can be empty. Without explicit rules the
        // automatic country bypass still requires a ready database.
        if rules.is_empty() {
            self.geoip_manager.prepare_fallback();
        }
        for rule in rules {
            match rule.rule_type {
                RuleType::Geosite => self.geoip_manager.validate_geosite(&rule.pattern)?,
                RuleType::Geoip | RuleType::SrcGeoip => {
                    self.geoip_manager.validate_geoip(&rule.pattern)?
                }
                RuleType::IpAsn | RuleType::SrcIpAsn => self.geoip_manager.validate_asn()?,
                _ => (),
            }
            if !rule.children().is_empty() {
                self.check_categories(rule.children())?;
            }
        }
        Ok(())
    }

    fn validate_provider_references(
        rules: &[CompiledRule],
        names: &HashMap<&str, crate::engine::config::subscriptions::RuleProviderBehavior>,
    ) -> Result<()> {
        use crate::engine::config::subscriptions::RuleProviderBehavior;
        for rule in rules {
            if matches!(rule.rule_type, RuleType::RuleSet | RuleType::SrcRuleSet)
                && !names.contains_key(rule.pattern.as_str())
            {
                return Err(Error::config(format!(
                    "Rule references missing provider '{}'",
                    rule.pattern
                )));
            }
            if rule.rule_type == RuleType::SrcRuleSet
                && names.get(rule.pattern.as_str()) != Some(&RuleProviderBehavior::IpCidr)
            {
                return Err(Error::config(
                    "RULE-SET with src requires an ipcidr provider",
                ));
            }
            Self::validate_provider_references(rule.children(), names)?;
        }
        Ok(())
    }

    /// Install a Geo database file, deciding its kind from its content.
    ///
    /// `Country.mmdb`, `geoip.dat` and `geosite.dat` are all accepted through
    /// this one call; see [`crate::engine::geo`].
    pub fn load_geoip_database(&self, path: &str) -> Result<()> {
        self.geoip_manager.load_database(path)
    }

    /// Install a Geo database payload, deciding its kind from its content.
    pub fn load_geoip_database_from_bytes(&self, data: Vec<u8>) -> Result<()> {
        self.geoip_manager.load_database_from_bytes(data)
    }

    /// Install a `geosite.dat`, failing when the file is not one.
    ///
    /// Separate from [`Router::load_geoip_database`] so that a mislabelled file
    /// fails at the call site that asked for categories rather than quietly
    /// replacing the address database.
    pub fn load_geosite_database(&self, path: &str) -> Result<()> {
        self.geoip_manager.load_geosite_database(path)
    }

    pub fn rule_provider_manager(&self) -> &RuleProviderManager {
        &self.rule_provider_manager
    }

    /// Shared handle to the rule provider manager (used by the background
    /// provider updater for interval refreshes).
    pub fn rule_provider_manager_arc(&self) -> Arc<RuleProviderManager> {
        Arc::clone(&self.rule_provider_manager)
    }

    pub(crate) fn fake_ip_matcher(
        &self,
        filters: &[String],
    ) -> Result<Option<crate::tun_config::FakeIpMatcher>> {
        use crate::common::domain::DomainSelector;

        let mut providers = Vec::new();
        let mut categories = Vec::new();
        for entry in filters {
            match DomainSelector::parse(entry).map_err(Error::config)? {
                Some(DomainSelector::RuleSet(name)) => providers.push(name.to_owned()),
                Some(DomainSelector::GeoSite(name)) => categories.push(name.to_owned()),
                None => (),
            }
        }
        if providers.is_empty() && categories.is_empty() {
            return Ok(None);
        }
        providers.sort_unstable();
        providers.dedup();
        categories.sort_unstable();
        categories.dedup();
        for category in &categories {
            self.geoip_manager.validate_geosite(category)?;
        }

        let manager = self.rule_provider_manager_arc();
        let geodata = Arc::clone(&self.geoip_manager);
        Ok(Some(Box::new(move |domain| {
            (!providers.is_empty() && manager.matches_domain(&providers, domain))
                || categories
                    .iter()
                    .any(|category| geodata.matches_geosite(category, domain))
        })))
    }

    /// Decide which outbound serves one connection attempt.
    pub fn route(&self, request: &RouteRequest<'_>) -> RouteDecision {
        self.route_with_hint(request, None)
    }

    pub(crate) fn should_sniff(&self, ip: IpAddr) -> bool {
        !is_local_address(ip)
            && self.effective_mode() == Mode::Rule
            && self.rules.read().uses_domain
    }

    pub(super) fn flow_identity(
        &self,
        flow: Option<crate::flow::tun_bridge::Flow>,
        network: Network,
    ) -> crate::engine::process::Identity {
        let Some(flow) = flow else {
            return Default::default();
        };
        if self.effective_mode() != Mode::Rule {
            return Default::default();
        }
        let (uid, process, sets) = {
            let rules = self.rules.read();
            (rules.uses_uid, rules.uses_process, rules.uses_sets)
        };
        let process = process || (sets && self.rule_provider_manager.wants_process());
        if !process && !uid {
            return Default::default();
        }
        crate::engine::process::lookup(flow.src, Some(flow.dst), network == Network::Udp, process)
    }

    /// A hostname observed on a literal-address flow can inform domain rules.
    /// Address rules and automatic bypass still use the actual destination.
    pub(crate) fn route_with_hint(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
    ) -> RouteDecision {
        self.route_filtered(request, hint, None, &mut |_| true)
    }

    /// Evaluate one request, even when the client connection is reused.
    pub fn route_http(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
        http: HttpContext<'_>,
    ) -> RouteDecision {
        self.route_filtered(request, hint, Some(http), &mut |_| true)
    }

    /// Route against the active outbound registry. UDP skips targets that
    /// cannot carry the supplied destination. Explicit denials and missing
    /// targets remain terminal. No retry occurs after submission.
    pub fn route_with_outbounds(
        &self,
        request: &RouteRequest<'_>,
        outbounds: &crate::engine::outbound::OutboundManager,
    ) -> RouteDecision {
        self.route_for_delivery(request, outbounds, false)
    }

    pub(super) fn route_for_delivery(
        &self,
        request: &RouteRequest<'_>,
        outbounds: &crate::engine::outbound::OutboundManager,
        require_ip_reply: bool,
    ) -> RouteDecision {
        let domain = request.domain.is_some() && request.dst_ip.is_none();
        let mut walk = crate::engine::outbound::UdpEligibility::for_destination(
            domain.then_some(require_ip_reply),
        );
        self.route_filtered(request, None, None, &mut |tag| {
            request.network != Network::Udp
                || outbounds
                    .get_proxy(tag)
                    .is_none_or(|proxy| walk.accepts(&proxy))
        })
    }

    fn route_filtered(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
        http: Option<HttpContext<'_>>,
        accepts: &mut dyn FnMut(&str) -> bool,
    ) -> RouteDecision {
        let started = Instant::now();
        let (outbound, rule_index, rule_type) = self.decide(request, hint, http, accepts);
        RouteDecision {
            outbound,
            rule_index,
            rule_type,
            elapsed: started.elapsed(),
        }
    }

    /// Decide the outbound tag for one connection attempt.
    ///
    /// Convenience wrapper over [`Router::route`] for callers that only know a
    /// destination. It carries no source address, no transport and no process
    /// information, so rules that need those cannot match.
    pub fn match_outbound(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        process_name: Option<&str>,
    ) -> String {
        self.route(&RouteRequest {
            domain,
            dst_ip: ip,
            dst_port: port,
            process_name,
            ..RouteRequest::default()
        })
        .outbound
    }

    /// Hit counts per configured rule, in configuration order.
    ///
    /// Read-only view for diagnostics: it answers "is this rule ever reached,
    /// and which rules carry the traffic" without re-reading the config.
    pub fn rule_hits(&self) -> Vec<u64> {
        self.rules
            .read()
            .iter()
            .map(|rule| rule.hits.load(Ordering::Relaxed))
            .collect()
    }

    pub(super) fn is_isolated(&self) -> bool {
        self.local.is_some()
    }

    fn mode_slot(&self) -> &AtomicI32 {
        self.local
            .as_ref()
            .map_or(&RUNTIME_PROXY_MODE, |local| &local.mode)
    }

    /// Override this router's mode until changed, including across reloads.
    pub fn set_runtime_proxy_mode(&self, mode: i32) {
        store_proxy_mode(self.mode_slot(), mode);
    }

    /// Return the runtime override, or `proxy_mode::CONFIG` to follow the profile.
    pub fn get_runtime_proxy_mode(&self) -> i32 {
        self.mode_slot().load(Ordering::SeqCst)
    }

    fn effective_mode(&self) -> Mode {
        match self.get_runtime_proxy_mode() {
            proxy_mode::GLOBAL => Mode::Global,
            proxy_mode::DIRECT => Mode::Direct,
            proxy_mode::RULE => Mode::Rule,
            _ => self.config.read().general.mode,
        }
    }

    /// Only direct mode has an unconditional target without evaluating a request.
    pub(super) fn direct_mode_target<T>(
        &self,
        lookup: impl FnOnce(&str) -> Option<T>,
    ) -> Option<T> {
        if !matches!(self.effective_mode(), Mode::Direct) {
            return None;
        }
        lookup(&self.defaults.read().direct)
    }

    fn decide(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
        http: Option<HttpContext<'_>>,
        accepts: &mut dyn FnMut(&str) -> bool,
    ) -> (String, Option<usize>, Option<RuleType>) {
        let effective_mode = self.effective_mode();
        let local = match request.dst_ip {
            Some(ip) => is_local_address(ip),
            None => request.domain.is_some_and(|domain| {
                domain
                    .parse::<IpAddr>()
                    .map_or_else(|_| is_local_hostname(domain), is_local_address)
            }),
        };
        let domain = request.domain.or_else(|| {
            request.dst_ip?;
            hint.filter(|name| !is_local_hostname(name))
        });

        tracing::debug!(
            "Routing request: domain={:?}, dst={:?}:{:?}, src={:?}:{:?}, network={:?}, mode={:?}",
            domain,
            request.dst_ip,
            request.dst_port,
            request.src_ip,
            request.src_port,
            request.network,
            effective_mode
        );

        if matches!(effective_mode, Mode::Global) {
            // Global mode fails closed for remote destinations without a proxy.
            let defaults = self.defaults.read();
            let outbound = if local {
                &defaults.direct
            } else {
                defaults.global.as_deref().unwrap_or("REJECT")
            };
            tracing::debug!(outbound, "Global route");
            return (outbound.to_owned(), None, None);
        }

        if matches!(effective_mode, Mode::Direct) {
            let direct_outbound = self.defaults.read().direct.clone();
            tracing::debug!("Direct mode: routing to '{}'", direct_outbound);
            return (direct_outbound, None, None);
        }

        let rules = self.rules.read();
        if rules.is_empty() {
            if local {
                return (self.defaults.read().direct.clone(), None, None);
            }
            if Self::is_mainland_china_domain(request.domain) {
                let direct_outbound = self.defaults.read().direct.clone();
                tracing::info!(
                    "Mainland China domain identified: domain={:?} -> '{}'",
                    request.domain,
                    direct_outbound
                );
                return (direct_outbound, None, None);
            }

            let resolved;
            let addresses = if request.dst_ip.is_some() {
                request.dst_ip.as_slice()
            } else {
                resolved = self.resolve_destination_ips(request.domain);
                &resolved
            };
            if self.is_mainland_china_ip(addresses) {
                let direct_outbound = self.defaults.read().direct.clone();
                tracing::info!(
                    "Mainland China destination identified: domain={:?}, ips={:?} -> '{}'",
                    request.domain,
                    addresses,
                    direct_outbound
                );
                return (direct_outbound, None, None);
            }
        }

        let mut context = MatchContext {
            mode: effective_mode,
            domain,
            dst_ip: request.dst_ip,
            resolved: None,
            dst_port: request.dst_port,
            src_ip: request.src_ip,
            src_port: request.src_port,
            network: request.network,
            process_name: request.process_name,
            process_path: request.process_path,
            uid: request.uid,
            dscp: request.dscp,
            rematch_name: request.rematch_name,
            inbound: request.inbound,
            http,
        };
        if let Some(decision) = self.follow_rules(&rules, &mut context, accepts, local) {
            return decision;
        }
        let defaults = self.defaults.read();
        let default_outbound = if local {
            defaults.direct.clone()
        } else {
            defaults.default.clone()
        };
        tracing::debug!(
            "No rule matched, using default outbound: {}",
            default_outbound
        );
        (default_outbound, None, None)
    }

    fn is_mainland_china_domain(domain: Option<&str>) -> bool {
        let Some(domain) = domain else {
            return false;
        };
        let normalized = domain.trim().trim_end_matches('.');
        normalized.eq_ignore_ascii_case("cn")
            || normalized
                .get(normalized.len().saturating_sub(3)..)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".cn"))
    }

    fn is_mainland_china_ip(&self, addresses: &[IpAddr]) -> bool {
        for address in addresses {
            if is_non_routable(*address) || self.geoip_manager.matches_country("CN", *address) {
                return true;
            }
        }
        false
    }

    fn resolve_destination_ips(&self, domain: Option<&str>) -> Vec<IpAddr> {
        let Some(domain) = domain else {
            return Vec::new();
        };
        let normalized = domain
            .trim()
            .trim_end_matches('.')
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return Vec::new();
        }
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return vec![ip];
        }

        // Only the selected resolver knows the answer TTL and the active network.
        let result = match &self.local {
            Some(local) => local.dial.resolve_host_all(&normalized, DNS_LOOKUP_TIMEOUT),
            None => {
                DialContext::process_default().resolve_host_all(&normalized, DNS_LOOKUP_TIMEOUT)
            }
        };
        result.unwrap_or_else(|error| {
            tracing::debug!(%error, "DNS lookup failed during routing");
            Vec::new()
        })
    }

    pub(super) fn installed_provider_configs(&self) -> Vec<RuleProviderConfig> {
        self.rule_provider_manager
            .get_all_providers()
            .into_iter()
            .map(|provider| provider.config().clone())
            .collect()
    }

    pub fn reload(&self) -> Result<()> {
        let config = self.config.read().clone();
        let providers = if self.is_isolated() {
            self.installed_provider_configs()
        } else {
            runtime_rule_providers()
        };
        let routes = self.prepare_reload(&config, providers)?;
        self.install_rules(routes);
        Ok(())
    }

    pub(super) fn prepare_reload(
        &self,
        config: &Config,
        providers: Vec<RuleProviderConfig>,
    ) -> Result<PreparedRoutes> {
        let (rules, defaults) = Self::compile_config(config, &providers)?;
        self.check_dns_categories(config)?;
        self.check_tables(&rules)?;
        let providers = self.rule_provider_manager.prepare(
            providers,
            &config.dns,
            config.general.tcp_concurrent,
        )?;
        Ok(PreparedRoutes {
            rules,
            defaults,
            providers,
        })
    }

    pub(super) fn install_rules(&self, routes: PreparedRoutes) {
        // Route matching reads providers and defaults under the rule table lock.
        let mut rules = self.rules.write();
        self.rule_provider_manager.replace_all(routes.providers);
        *self.defaults.write() = routes.defaults;
        *rules = routes.rules;
    }

    /// Compute the fallback outbound tags for a given configuration.
    fn resolve_default_outbounds(config: &Config) -> DefaultOutbounds {
        use crate::engine::config::OutboundType;
        let direct = config
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_type == crate::engine::config::OutboundType::Direct)
            .map(|outbound| outbound.tag.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        let global = config
            .outbounds
            .iter()
            .find(|outbound| {
                outbound.tag == "GLOBAL" && outbound.outbound_type != OutboundType::Rematch
            })
            .or_else(|| {
                config.outbounds.iter().find(|outbound| {
                    matches!(
                        outbound.outbound_type,
                        crate::engine::config::OutboundType::Selector
                            | crate::engine::config::OutboundType::Urltest
                            | crate::engine::config::OutboundType::Fallback
                            | crate::engine::config::OutboundType::Loadbalance
                    )
                })
            })
            .or_else(|| {
                config.outbounds.iter().find(|outbound| {
                    !matches!(
                        outbound.outbound_type,
                        crate::engine::config::OutboundType::Direct
                            | crate::engine::config::OutboundType::Reject
                            | OutboundType::Rematch
                    )
                })
            })
            .map(|outbound| outbound.tag.clone());
        let default = config
            .outbounds
            .iter()
            .find(|o| o.outbound_type != OutboundType::Rematch)
            .map(|outbound| outbound.tag.clone())
            .unwrap_or_else(|| direct.clone());
        let direct_or_reject = config
            .outbounds
            .iter()
            .filter(|outbound| {
                matches!(
                    outbound.outbound_type,
                    crate::engine::config::OutboundType::Direct
                        | crate::engine::config::OutboundType::Reject
                )
            })
            .map(|outbound| outbound.tag.clone())
            .collect();
        DefaultOutbounds {
            direct,
            global,
            default,
            direct_or_reject,
        }
    }

    /// Compile the configured rules into the form the hot path matches against.
    ///
    /// Everything decidable from the payload alone is decided here — regexes,
    /// CIDRs, port ranges, transports — and every nesting level is walked, so an
    /// unusable rule fails at load time instead of on the first connection that
    /// happens to reach it.
    #[cfg(test)]
    fn compile_rules(rules: &[RuleConfig]) -> Result<Vec<CompiledRule>> {
        rule_compiler::compile_table(rules, &mut wasm::Budget::default())
    }

    fn matches_rule_with(
        &self,
        rule: &CompiledRule,
        context: &mut MatchContext<'_>,
        fuel: &mut u64,
    ) -> Option<bool> {
        if context.dst_ip.is_none() && context.resolved.is_none() && self.wants_dst_ip(rule) {
            context.resolved = Some(self.resolve_destination_ips(context.domain));
        }
        Some(match rule.rule_type {
            RuleType::UrlRegex => context.http.and_then(|h| h.url).is_some_and(|url| rule.matches_text(url)),
            RuleType::UserAgent => context.http.and_then(|h| h.user_agent).is_some_and(|agent| {
                matches!(&rule.matcher, Matcher::Glob(regex) if regex.is_match(agent.as_bytes()))
            }),
            RuleType::HttpMethod => context.http.is_some_and(|h| rule.pattern.split('/').any(|m| m == h.method)),
            RuleType::Wasm | RuleType::Script => {
                let Matcher::Wasm(program) = &rule.matcher else {
                    return None;
                };
                return program.matches(wasm_input::parameters(context), || wasm_input::json(context), fuel);
            }
            RuleType::Domain => context
                .domain
                .is_some_and(|d| d.trim_end_matches('.').eq_ignore_ascii_case(&rule.pattern)),
            RuleType::DomainSuffix => context
                .domain
                .is_some_and(|d| Self::matches_domain_suffix(d, &rule.pattern)),
            RuleType::DomainKeyword => context
                .domain
                .is_some_and(|d| contains_ignore_case(d, &rule.pattern)),
            RuleType::DomainRegex | RuleType::DomainWildcard => {
                context.domain.is_some_and(|d| rule.matches_text(d))
            }
            RuleType::IpCidr | RuleType::IpSuffix => {
                context.dst_candidates().any(|ip| rule.matches_ip(ip))
            }
            RuleType::IpAsn => context.dst_candidates().any(|ip| {
                self.geoip_manager
                    .lookup_asn(ip)
                    .is_some_and(|n| rule.matches_number(n))
            }),
            RuleType::SrcIpAsn => context
                .src_ip
                .and_then(|ip| self.geoip_manager.lookup_asn(ip))
                .is_some_and(|n| rule.matches_number(n)),
            RuleType::Geoip => context
                .dst_candidates()
                .any(|address| self.geoip_manager.matches_country(&rule.pattern, address)),
            RuleType::SrcGeoip => context
                .src_ip
                .is_some_and(|address| self.geoip_manager.matches_country(&rule.pattern, address)),
            RuleType::SrcIpCidr | RuleType::SrcIpSuffix => {
                context.src_ip.is_some_and(|ip| rule.matches_ip(ip))
            }
            RuleType::Uid => context.uid.is_some_and(|uid| rule.matches_number(uid)),
            RuleType::Dscp => context
                .dscp
                .is_some_and(|dscp| rule.matches_number(dscp.into())),
            RuleType::RematchName => context.rematch_name == Some(rule.pattern.as_str()),
            RuleType::DstPort => context.dst_port.is_some_and(|port| rule.matches_port(port)),
            RuleType::SrcPort => context.src_port.is_some_and(|port| rule.matches_port(port)),
            RuleType::InPort => context
                .inbound
                .port
                .is_some_and(|port| rule.matches_port(port)),
            RuleType::InType => context.inbound.inbound_type.is_some_and(|value| {
                rule.pattern.split('/').map(str::trim).any(|kind| {
                    value.eq_ignore_ascii_case(kind)
                        || (kind == "socks" && value.eq_ignore_ascii_case("SOCKS5"))
                })
            }),
            RuleType::InUser => context.inbound.user.is_some_and(|value| {
                rule.pattern
                    .split('/')
                    .any(|user| value.eq_ignore_ascii_case(user.trim()))
            }),
            RuleType::InName => context
                .inbound
                .name
                .is_some_and(|value| value.eq_ignore_ascii_case(&rule.pattern)),
            RuleType::ProcessName => context
                .process_name
                .is_some_and(|process| Self::matches_process_name(&rule.pattern, process)),
            RuleType::ProcessPath => context
                .process_path
                .is_some_and(|path| Self::matches_process_path(&rule.pattern, path)),
            RuleType::ProcessNameRegex | RuleType::ProcessNameWildcard => context
                .process_name
                .is_some_and(|name| rule.matches_text(name)),
            RuleType::ProcessPathRegex | RuleType::ProcessPathWildcard => context
                .process_path
                .is_some_and(|path| rule.matches_text(path)),
            RuleType::Network => {
                matches!(rule.matcher, Matcher::Network(network) if network == context.network)
            }
            RuleType::RuleSet => self
                .rule_provider_manager
                .matches(&rule.pattern, &context.rule_input(rule.no_resolve)),
            RuleType::SrcRuleSet => context.src_ip.is_some_and(|source| {
                self.rule_provider_manager.matches(
                    &rule.pattern,
                    &crate::engine::rule_provider::RuleMatchInput {
                        dst_ip: Some(source),
                        no_resolve: true,
                        ..Default::default()
                    },
                )
            }),
            RuleType::Geosite => context
                .domain
                .is_some_and(|domain| self.geoip_manager.matches_geosite(&rule.pattern, domain)),
            RuleType::ProxyMode => context.mode.as_str().eq_ignore_ascii_case(&rule.pattern),
            RuleType::And | RuleType::Or => {
                let all = rule.rule_type == RuleType::And;
                for child in rule.children() {
                    if self.matches_rule_with(child, context, fuel)? != all {
                        return Some(!all);
                    }
                }
                all
            }
            RuleType::Not => !self.matches_rule_with(rule.children().first()?, context, fuel)?,
            RuleType::SubRule => self.matches_rule_with(rule.children().first()?, context, fuel)?,
            RuleType::Match => true,
        })
    }

    /// Positional adapter for the table and property tests.
    ///
    /// Production callers go through [`Router::route`], which builds a full
    /// [`MatchContext`]. This keeps those tests readable without giving the hot
    /// path a second signature it does not need.
    #[cfg(test)]
    fn matches_rule(
        &self,
        rule: &CompiledRule,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        process_name: Option<&str>,
    ) -> bool {
        self.matches_rule_with(
            rule,
            &mut MatchContext {
                domain,
                dst_ip: ip,
                resolved: Some(Vec::new()),
                uid: None,
                dscp: None,
                rematch_name: None,
                dst_port: port,
                src_ip: None,
                src_port: None,
                network: Network::Tcp,
                mode: Mode::Rule,
                process_name,
                process_path: None,
                inbound: InboundContext::default(),
                http: None,
            },
            &mut { wasm::ROUTE_FUEL },
        )
        .unwrap()
    }

    /// Match a domain against a lowercased suffix pattern (`example.com`),
    /// honoring the dotted boundary so `notexample.com` does not match.
    fn matches_domain_suffix(domain: &str, pattern: &str) -> bool {
        let domain = domain.trim_end_matches('.');
        if domain.eq_ignore_ascii_case(pattern) {
            return true;
        }
        let suffix_len = pattern.len();
        if domain.len() <= suffix_len {
            return false;
        }
        let start = domain.len() - suffix_len;
        domain.as_bytes()[start - 1] == b'.' && domain[start..].eq_ignore_ascii_case(pattern)
    }

    /// Match a process name against a lowercased pattern.
    ///
    /// Nothing here allocates, and nothing lowercases the process name. The
    /// pattern was lowercased when the rule was compiled, so every comparison is
    /// an ASCII-case-insensitive one against it — the same answer
    /// `process_name.to_ascii_lowercase() == pattern` gives, without building
    /// that string once per process rule per request.
    fn matches_process_name(pattern: &str, process_name: &str) -> bool {
        if process_name.eq_ignore_ascii_case(pattern) {
            return true;
        }

        // A rule means the executable, not the path it was launched from.
        let basename = basename_of(process_name);
        if basename.eq_ignore_ascii_case(pattern) {
            return true;
        }
        if let Some(without_ext) = strip_suffix_ignore_case(pattern, ".exe")
            && (process_name.eq_ignore_ascii_case(without_ext)
                || basename.eq_ignore_ascii_case(without_ext))
        {
            return true;
        }
        if let Some(without_ext) = strip_suffix_ignore_case(process_name, ".exe")
            && without_ext.eq_ignore_ascii_case(pattern)
        {
            return true;
        }

        false
    }

    /// Match a process path against a lowercased pattern.
    ///
    /// A `process-path` rule pins the executable itself rather than its file
    /// name, so the comparison is an exact, ASCII-case-insensitive match on the
    /// whole path — the same meaning sing-box gives `process_path`.
    fn matches_process_path(pattern: &str, process_path: &str) -> bool {
        let path = process_path.trim();
        !path.is_empty() && !pattern.is_empty() && path.eq_ignore_ascii_case(pattern)
    }

    #[cfg(test)]
    fn matches_cidr(cidr_str: &str, ip: IpAddr) -> bool {
        match cidr_str.parse::<IpNet>() {
            Ok(network) => network.contains(&ip),
            Err(_) => false,
        }
    }

    #[cfg(test)]
    fn matches_port_range(pattern: &str, port: u16) -> bool {
        for part in pattern.split(',') {
            let part = part.trim();
            if part.contains('-') {
                if let Some((start, end)) = part.split_once('-')
                    && let (Ok(start), Ok(end)) =
                        (start.trim().parse::<u16>(), end.trim().parse::<u16>())
                    && port >= start
                    && port <= end
                {
                    return true;
                }
            } else if let Ok(single_port) = part.parse::<u16>()
                && port == single_port
            {
                return true;
            }
        }
        false
    }
}

/// Case-insensitive substring search without allocation.
fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    (0..=limit).any(|i| haystack[i..i + needle.len()].eq_ignore_ascii_case(needle))
}

/// The part of a path after its last separator.
///
/// A path with no separator is its own basename, which is what a bare process
/// name is.
fn basename_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `text` without a trailing `suffix`, compared without case.
///
/// `None` when it does not end that way — and the byte check is also what keeps
/// the slice on a character boundary, since a non-ASCII tail cannot compare
/// equal to an ASCII suffix anyway.
fn strip_suffix_ignore_case<'a>(text: &'a str, suffix: &str) -> Option<&'a str> {
    let cut = text.len().checked_sub(suffix.len())?;
    if text.is_char_boundary(cut) && text[cut..].eq_ignore_ascii_case(suffix) {
        Some(&text[..cut])
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::engine::config::{OutboundConfig, OutboundType};

    /// Serialize tests that mutate the singleton mode or use a legacy router.
    pub(crate) static MODE_LOCK: std::sync::LazyLock<parking_lot::Mutex<()>> =
        std::sync::LazyLock::new(|| parking_lot::Mutex::new(()));

    /// Pins the runtime proxy mode for as long as the guard lives.
    ///
    /// Resetting on `Drop` also restores the singleton after a failing assertion.
    pub(in crate::engine) struct ModeGuard {
        /// Held for the guard's lifetime: the mode must not change under it.
        _lock: parking_lot::MutexGuard<'static, ()>,
    }

    impl ModeGuard {
        /// Take the mode lock and set `mode` under it.
        pub(in crate::engine) fn pin(mode: i32) -> Self {
            let lock = MODE_LOCK.lock();
            set_runtime_proxy_mode(mode);
            Self { _lock: lock }
        }

        /// Switch to another mode mid-test, still under the lock.
        pub(super) fn set(&self, mode: i32) {
            set_runtime_proxy_mode(mode);
        }
    }

    impl Drop for ModeGuard {
        fn drop(&mut self) {
            set_runtime_proxy_mode(proxy_mode::CONFIG);
        }
    }

    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Deterministic matcher that mimics a real GeoIP database for a small set
    /// of well-known test IPs, so routing tests are independent of any
    /// on-disk `Country.mmdb`.
    struct StubCountryMatcher;

    #[test]
    fn fake_ip_filter_uses_the_live_domain_index() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("hosts.txt");
        std::fs::write(&path, "+.old.test\n").unwrap();
        let path_json = nextjson::to_string(&path.to_string_lossy().as_ref()).unwrap();
        let profile = Config::import_json(&format!(
            r#"{{"dns":{{"fake-ip-filter":["rule-set:hosts","geosite:netflix"]}},
                "rule-providers":{{"hosts":{{"type":"file","format":"text","behavior":"domain","path":{path_json}}}}},
                "rules":["MATCH,DIRECT"]}}"#
        )).unwrap();
        let filters = profile.config.dns.fake_ip_filter.clone();
        let router = Router::new_with_providers(
            Arc::new(RwLock::new(profile.config)),
            profile.rule_providers,
        )
        .unwrap();
        router
            .load_geoip_database_from_bytes(
                b"\x0a\x1a\x0a\x07netflix\x12\x0f\x08\x02\x12\x0bnetflix.com".to_vec(),
            )
            .unwrap();
        let matches = router.fake_ip_matcher(&filters).unwrap().unwrap();
        assert!(matches("one.old.test"));
        assert!(!matches("notold.test"));
        assert!(matches("video.Netflix.com."));

        let mut config = router.config.read().clone();
        config
            .dns
            .nameserver_policy
            .insert("geosite:netflix".into(), vec!["127.0.0.1:53".into()]);
        let resolver = crate::dns::engine_resolver::EngineResolver::from_settings(
            config.dns.resolver_settings(),
        )
        .unwrap();
        resolver.bind_policy(router.dns_lookup(&config, None).unwrap());
        assert!(resolver.uses_policy("video.Netflix.com."));
        assert!(!resolver.uses_policy("notnetflix.com"));
        config
            .dns
            .nameserver_policy
            .insert("geosite:absent".into(), vec!["127.0.0.1:53".into()]);
        assert!(router.check_dns_categories(&config).is_err());

        std::fs::write(&path, "+.new.test\n").unwrap();
        router
            .rule_provider_manager()
            .reload_provider("hosts")
            .unwrap();
        assert!(!matches("one.old.test"));
        assert!(matches("one.new.test"));
        assert!(matches("video.Netflix.com."));
    }

    impl CountryMatcher for StubCountryMatcher {
        fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
            (ip == IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).then_some(13335)
        }

        fn matches_country(&self, country_code: &str, ip: IpAddr) -> bool {
            let is_cn = matches!(ip, IpAddr::V4(ipv4) if {
                let octets = ipv4.octets();
                octets == [114, 114, 114, 114] || octets == [1, 2, 4, 8]
            });
            is_cn && country_code.eq_ignore_ascii_case("cn")
        }

        /// Two categories, so a `GEOSITE` rule can be shown to route and a
        /// mistyped category can be shown not to.
        fn matches_geosite(&self, tag: &str, domain: &str) -> bool {
            let in_suffix = |pattern: &str| {
                let domain = domain.trim_end_matches('.');
                domain.eq_ignore_ascii_case(pattern)
                    || (domain.len() > pattern.len()
                        && domain.as_bytes()[domain.len() - pattern.len() - 1] == b'.'
                        && domain[domain.len() - pattern.len()..].eq_ignore_ascii_case(pattern))
            };
            match tag.to_ascii_lowercase().as_str() {
                "netflix" => in_suffix("netflix.com"),
                "category-ads-all" => in_suffix("doubleclick.net"),
                _ => false,
            }
        }

        fn load_database(&self, _path: &str) -> Result<()> {
            Ok(())
        }

        fn load_database_from_bytes(&self, _data: Vec<u8>) -> Result<()> {
            Ok(())
        }

        fn load_geosite_database(&self, _path: &str) -> Result<()> {
            Ok(())
        }
    }

    fn mainland_routing_test_router() -> Router {
        let config = Config {
            outbounds: vec![
                OutboundConfig {
                    outbound_type: OutboundType::Direct,
                    tag: "bypass".to_string(),
                    server: None,
                    port: None,
                    options: Default::default(),
                },
                OutboundConfig {
                    outbound_type: OutboundType::Socks5,
                    tag: "proxy".to_string(),
                    server: Some("127.0.0.1".to_string()),
                    port: Some(1080),
                    options: Default::default(),
                },
            ],
            rules: vec![RuleConfig {
                rule_type: RuleType::Match,
                payload: String::new(),
                outbound: "proxy".to_string(),
                process_name: None,
                ..RuleConfig::default()
            }],
            ..Config::default()
        };
        let rules = Router::compile_rules(&config.rules).unwrap();

        Router {
            config: Arc::new(RwLock::new(config)),
            rules: RwLock::new(rules.into()),
            defaults: RwLock::new(DefaultOutbounds {
                direct: "bypass".to_string(),
                global: Some("proxy".to_string()),
                default: "proxy".to_string(),
                direct_or_reject: HashSet::from(["bypass".to_string()]),
            }),
            geoip_manager: Arc::new(StubCountryMatcher),
            local: None,
            rule_provider_manager: Arc::new(RuleProviderManager::new()),
        }
    }

    /// Same topology as `mainland_routing_test_router` but with an empty rule
    /// list, so the no-rule auto-direct fallback can be exercised.
    fn mainland_routing_test_router_no_rules() -> Router {
        let mut router = mainland_routing_test_router();
        router.rules = RwLock::new(Vec::new().into());
        router
    }

    #[test]
    fn geo_indexes_are_prepared_only_for_referenced_categories_or_implicit_bypass() {
        use crate::engine::geoip::tests::{geoip_fixture, geosite_fixture};

        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let mut router = mainland_routing_test_router();
        let geo = Arc::new(GeoIpManager::new());
        router.geoip_manager = geo.clone();
        router.validate_resources().unwrap();
        let config = |rules: &str| {
            Config::import_yaml(&format!("mixed-port: 17890\nrules:\n{rules}\n"))
                .unwrap()
                .config
        };
        let local = config("  - GEOIP,LAN,DIRECT,no-resolve\n  - MATCH,REJECT");
        router.install_rules(router.prepare_reload(&local, vec![]).unwrap());
        let route =
            |addr: &str| router.match_outbound(None, Some(addr.parse().unwrap()), Some(443), None);
        assert_eq!(route("192.168.1.1"), "DIRECT");
        assert_eq!(route("36.1.2.3"), "REJECT");
        assert!(!geo.initialized());

        let nested = config("  - AND,((GEOIP,CN),(NETWORK,tcp)),DIRECT\n  - MATCH,REJECT");
        assert!(router.prepare_reload(&nested, vec![]).is_err());
        assert!(geo.initialized());
        assert_eq!(route("36.1.2.3"), "REJECT");
        router
            .load_geoip_database_from_bytes(geoip_fixture())
            .unwrap();
        router.install_rules(router.prepare_reload(&nested, vec![]).unwrap());
        assert_eq!(route("36.1.2.3"), "DIRECT");
        assert_eq!(route("8.8.8.8"), "REJECT");

        let sites = config("  - OR,((GEOSITE,netflix),(GEOIP,CN)),DIRECT\n  - MATCH,REJECT");
        assert!(router.prepare_reload(&sites, vec![]).is_err());
        assert_eq!(route("36.1.2.3"), "DIRECT");
        router
            .load_geoip_database_from_bytes(geosite_fixture())
            .unwrap();
        router.install_rules(router.prepare_reload(&sites, vec![]).unwrap());
        assert_eq!(
            router.match_outbound(Some("www.netflix.com"), None, Some(443), None),
            "DIRECT"
        );
        assert_eq!(route("36.1.2.3"), "DIRECT");
        assert_eq!(route("8.8.8.8"), "REJECT");

        let geo = Arc::new(GeoIpManager::new());
        router.geoip_manager = geo.clone();
        let mut empty = local;
        empty.rules.clear();
        router.prepare_reload(&empty, vec![]).unwrap();
        assert!(geo.initialized());
    }

    #[test]
    fn named_rules_share_guards_fall_through_and_keep_root_accounting() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let source = r#"mixed-port: 17890
sub-rules:
  web:
    - 'SUB-RULE,(DST-PORT,80/443/8000-8080),apps'
    - 'DOMAIN-WILDCARD,ads.*.test,REJECT'
  apps:
    - 'AND,((PROCESS-NAME-WILDCARD,brow?er*),(PROCESS-PATH-WILDCARD,/opt/*/app)),REJECT'
rules:
  - 'SUB-RULE,(AND,((NETWORK,tcp),(IN-TYPE,HTTP/SOCKS),(IN-USER,alice/bob))),web'
  - 'MATCH,DIRECT'"#;
        let profile = Config::import_yaml(source).unwrap();
        let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
        let config = Config::import_binary(&profile.to_binary().unwrap())
            .unwrap()
            .config;
        let router = mainland_routing_test_router();
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        let request = RouteRequest {
            domain: Some("news.example.test"),
            dst_port: Some(443),
            process_name: Some("BROWSER.exe"),
            process_path: Some("/opt/build/app"),
            inbound: InboundContext {
                inbound_type: Some("SOCKS5"),
                user: Some("bob"),
                ..Default::default()
            },
            ..Default::default()
        };
        let first = router.route(&request);
        assert_eq!(first.rule_index, Some(0));
        assert_eq!(first.rule_type, Some(RuleType::And));
        assert_eq!(first.outbound, "REJECT");
        let absent = RouteRequest {
            process_name: None,
            ..request
        };
        assert_eq!(router.route(&absent).outbound, "DIRECT");
        assert_eq!(
            router
                .route(&RouteRequest {
                    domain: Some("ADS.a.b.test"),
                    ..absent
                })
                .outbound,
            "REJECT"
        );
        assert_eq!(
            router
                .route(&RouteRequest {
                    network: Network::Udp,
                    ..request
                })
                .outbound,
            "DIRECT"
        );
        assert_eq!(router.rule_hits(), [2, 2]);
        for bad in [
            source.replace(",apps'", ",missing'"),
            source.replace(",apps'", ",web'"),
            source.replace("DOMAIN-WILDCARD,ads.*.test,REJECT", "SUB-RULE,(MATCH),web"),
            source.replace(
                "DOMAIN-WILDCARD,ads.*.test,REJECT",
                "DOMAIN,host.test,unknown",
            ),
            source.replace("(DST-PORT,80/443/8000-8080)", "(RULE-SET,missing)"),
        ] {
            assert!(Config::import_yaml(&bad).is_err(), "{bad}");
        }
        let mut cyclic = config;
        cyclic.sub_rules.get_mut("web").unwrap()[0].outbound = "web".into();
        assert!(router.prepare_reload(&cyclic, vec![]).is_err());
        assert_eq!(router.route(&request).outbound, "REJECT");
    }

    #[test]
    fn numeric_metadata_and_ip_suffixes_keep_source_and_destination_distinct() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router(
            [
                "AND,((UID,0/1000-1009),(DSCP,0/46),(REMATCH-NAME,pass2)),metadata",
                "IP-SUFFIX,8.8.8.8/24,ipv4,no-resolve",
                "IP-SUFFIX,2001:db8::1ff/9,ipv6,no-resolve",
                "IP-SUFFIX,0.0.0.7/8,source,src",
                "IP-ASN,13335,dst-asn,no-resolve",
                "SRC-IP-ASN,13335,src-asn",
                "SRC-GEOIP,CN,src-country",
                "MATCH,other",
            ]
            .map(|line| parse_clash_rule(line).unwrap())
            .into(),
        );
        let request = RouteRequest {
            uid: Some(0),
            dscp: Some(0),
            rematch_name: Some("pass2"),
            ..Default::default()
        };
        assert_eq!(router.route(&request).outbound, "metadata");
        assert_eq!(
            router
                .route(&RouteRequest {
                    uid: Some(1009),
                    dscp: Some(46),
                    ..request
                })
                .outbound,
            "metadata"
        );
        for missing in [
            RouteRequest {
                uid: None,
                ..request
            },
            RouteRequest {
                dscp: None,
                ..request
            },
            RouteRequest {
                rematch_name: None,
                ..request
            },
        ] {
            assert_eq!(router.route(&missing).outbound, "other");
        }
        for (dst, src, expected) in [
            ("9.8.8.8", "1.1.1.1", "ipv4"),
            ("8.8.8.9", "203.0.113.7", "source"),
            ("2001:db8::3ff", "1.1.1.1", "ipv6"),
            ("2001:db8::ff", "1.1.1.1", "src-asn"),
            ("1.1.1.1", "1.1.1.1", "dst-asn"),
            ("9.9.9.9", "114.114.114.114", "src-country"),
        ] {
            let req = RouteRequest {
                dst_ip: Some(dst.parse().unwrap()),
                src_ip: Some(src.parse().unwrap()),
                ..Default::default()
            };
            assert_eq!(router.route(&req).outbound, expected);
        }
        assert!(std::mem::size_of::<CompiledRule>() <= 96);
    }

    #[test]
    fn short_circuited_address_conditions_do_not_trigger_a_lookup() {
        use crate::common::socket::HostResolver;
        use crate::engine::config::parse_clash_rule;
        struct Count(AtomicU64);
        impl HostResolver for Count {
            fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(vec![
                    "[2001:db8::7]:0".parse().unwrap(),
                    "192.0.2.1:0".parse().unwrap(),
                ])
            }
        }
        let count = Arc::new(Count(AtomicU64::new(0)));
        let mut router = rule_table_router(
            [
                "AND,((NETWORK,udp),(IP-CIDR,203.0.113.0/24)),wrong",
                "OR,((DOMAIN,private.test),(IP-SUFFIX,0.0.0.2/8)),first",
                "IP-CIDR,192.0.2.0/24,already-known,no-resolve",
                "IP-SUFFIX,0.0.0.1/8,last",
            ]
            .map(|line| parse_clash_rule(line).unwrap())
            .into(),
        );
        router.local = Some(LocalRouting {
            mode: AtomicI32::new(proxy_mode::RULE),
            dial: DialContext::new(Some(count.clone()), false),
        });
        assert_eq!(
            router.match_outbound(Some("private.test"), None, None, None),
            "first"
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        assert_eq!(
            router.match_outbound(Some("other.test"), None, None, None),
            "already-known"
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        let cfg = Config::import_yaml(
            r#"sub-rules:
  local: ['IP-CIDR,192.0.2.0/24,REJECT,no-resolve']
rules:
  - 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve'
  - 'SUB-RULE,(NETWORK,tcp),local'
  - 'IP-CIDR,198.51.100.0/24,DIRECT'
  - 'SUB-RULE,(NETWORK,tcp),local'
  - 'IP-CIDR,192.0.2.0/24,DIRECT,no-resolve'
  - 'MATCH,DIRECT'"#,
        )
        .unwrap()
        .config;
        router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
        let request = RouteRequest {
            domain: Some("other.test"),
            network: Network::Tcp,
            ..Default::default()
        };
        assert_eq!(router.route(&request).rule_index, Some(3));
        assert_eq!(
            router
                .route(&RouteRequest {
                    network: Network::Udp,
                    ..request
                })
                .rule_index,
            Some(4)
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 3);
        let cfg = Config::import_yaml(
            r#"rules:
  - 'IP-CIDR,198.51.100.0/24,REJECT'
  - 'IP-CIDR,192.0.2.0/24,REJECT,no-resolve'
  - 'IP-CIDR6,2001:db8::/32,DIRECT,no-resolve'"#,
        )
        .unwrap()
        .config;
        router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
        assert_eq!(router.route(&request).rule_index, Some(1));
        assert_eq!(
            router
                .route_filtered(&request, None, None, &mut |tag| tag != "REJECT")
                .rule_index,
            Some(2)
        );
        assert_eq!(count.0.load(Ordering::Relaxed), 5);
        let cfg = Config::import_yaml(
            r#"proxies:
  - {name: label, type: rematch, target-rematch-name: checked}
rules:
  - 'AND,((REMATCH-NAME,checked),(IP-CIDR,192.0.2.0/24,no-resolve)),DIRECT'
  - 'IP-CIDR,198.51.100.0/24,REJECT'
  - 'MATCH,label'"#,
        )
        .unwrap()
        .config;
        router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
        assert_eq!(router.route(&request).outbound, "DIRECT");
        assert_eq!(count.0.load(Ordering::Relaxed), 6);
    }

    #[test]
    fn rematch_preserves_flow_metadata_and_jumps_before_outbound_selection() {
        use crate::engine::outbound::OutboundManager;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let yaml = r#"proxies:
  - {name: label, type: rematch, target-rematch-name: checked, target-sub-rule: missing}
  - {name: jump, type: rematch, target-sub-rule: service}
  - {name: reset, type: rematch, target-sub-rule: '', target-rematch-name: ready}
  - {name: stream, type: http, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: pool, type: select, proxies: [DIRECT]}
sub-rules:
  gate: ['REMATCH-NAME,checked,jump']
  service: ['AND,((REMATCH-NAME,checked),(DSCP,12),(SRC-PORT,5353)),reset']
rules:
  - 'SUB-RULE,(MATCH),gate'
  - 'REMATCH-NAME,ready,stream'
  - 'REMATCH-NAME,ready,pool'
  - 'DOMAIN-SUFFIX,example.test,label'
  - 'MATCH,REJECT'"#;
        let profile = Config::import_yaml(yaml).unwrap();
        let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
        let cfg = Config::import_binary(&profile.to_binary().unwrap())
            .unwrap()
            .config;
        let config = Arc::new(RwLock::new(cfg));
        let manager = OutboundManager::new_isolated(
            config.clone(),
            vec![],
            Arc::new(crate::engine::connection_tracker::ConnectionTracker::new()),
            DialContext::process_default(),
        )
        .unwrap();
        let router = Router::new_with_providers(config, vec![]).unwrap();
        let req = RouteRequest {
            domain: Some("a.example.test"),
            dscp: Some(12),
            src_port: Some(5353),
            network: Network::Udp,
            ..Default::default()
        };
        let decision = router.route_with_outbounds(&req, &manager);
        assert_eq!(decision.outbound, "pool");
        assert_eq!(decision.rule_index, Some(3));
        assert_eq!(decision.rule_type, Some(RuleType::RematchName));
        assert_eq!(
            router
                .route(&RouteRequest {
                    network: Network::Tcp,
                    ..req
                })
                .outbound,
            "stream"
        );
        assert_eq!(router.rule_hits(), vec![0, 0, 0, 2, 0]);
        // Entering a named table with no terminal match must fail closed.
        assert_eq!(
            router.route(&RouteRequest { dscp: None, ..req }).outbound,
            "REJECT"
        );
        for bad in [
            yaml.replace(", target-sub-rule: service", ""),
            yaml.replace("target-sub-rule: service", "target-sub-rule: 1"),
            yaml.replace(
                "target-sub-rule: service",
                "target-sub-rule: service, server: host",
            ),
            yaml.replace("proxies: [DIRECT]", "proxies: [jump]"),
        ] {
            assert!(Config::import_yaml(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rematch_loops_and_long_chains_cannot_reach_a_fallback() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        for (hops, repeated, expected) in [
            (2, true, "REJECT"),
            (8, false, "DIRECT"),
            (9, false, "REJECT"),
        ] {
            let mut yaml = String::from("proxies:\n");
            for i in 0..hops {
                let name = if repeated { 0 } else { i };
                yaml.push_str(&format!(
                    "  - {{name: hop{i}, type: rematch, target-rematch-name: step{name}}}\n"
                ));
            }
            yaml.push_str("rules:\n");
            for i in 1..hops {
                yaml.push_str(&format!("  - 'REMATCH-NAME,step{},hop{i}'\n", i - 1));
            }
            yaml.push_str(&format!(
                "  - 'REMATCH-NAME,step{},DIRECT'\n  - MATCH,hop0\n  - MATCH,DIRECT",
                hops - 1
            ));
            let cfg = Config::import_yaml(&yaml).unwrap().config;
            router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
            assert_eq!(router.route(&RouteRequest::default()).outbound, expected);
        }
    }

    #[test]
    fn udp_skips_ineligible_members_but_never_skips_a_denial() {
        use crate::engine::outbound::OutboundManager;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let yaml = r#"proxies: [{name: stream, type: socks5, server: 127.0.0.1, port: 1080, udp: false}]
proxy-groups:
  - {name: manual, type: select, proxies: [stream, REJECT, DIRECT]}
  - {name: nested, type: select, proxies: [manual]}
  - {name: disabled, type: select, proxies: [DIRECT], disable-udp: true}
sub-rules:
  nested-table: ['IP-CIDR,192.0.2.0/24,nested,no-resolve', 'IP-CIDR,192.0.2.0/24,disabled,no-resolve', 'IP-CIDR,192.0.0.0/16,REJECT,no-resolve']
rules: ['SUB-RULE,(DST-PORT,443),nested-table','MATCH,DIRECT']"#;
        let config = Arc::new(RwLock::new(Config::import_yaml(yaml).unwrap().config));
        let manager = OutboundManager::new_isolated(
            config.clone(),
            vec![],
            Arc::new(crate::engine::connection_tracker::ConnectionTracker::new()),
            DialContext::process_default(),
        )
        .unwrap();
        let router = Router::new_with_providers(config, vec![]).unwrap();
        let req = RouteRequest {
            dst_ip: Some("192.0.2.12".parse().unwrap()),
            dst_port: Some(443),
            network: Network::Udp,
            ..Default::default()
        };
        let route = |r: &RouteRequest<'_>| router.route_with_outbounds(r, &manager).outbound;
        assert_eq!(route(&req), "REJECT");
        assert_eq!(
            route(&RouteRequest {
                network: Network::Tcp,
                ..req
            }),
            "nested"
        );
        manager.set_selector_proxy("manual", "REJECT").unwrap();
        assert_eq!(route(&req), "nested");
        assert!(!manager.get_proxy("nested").unwrap().supports_udp());
        manager.set_selector_proxy("manual", "DIRECT").unwrap();
        assert_eq!(route(&req), "nested");
        assert_eq!(router.rule_hits(), [4, 0]);
        let cfg = Config::import_yaml(&yaml.replace(
            "'SUB-RULE,(DST-PORT,443),nested-table','MATCH,DIRECT'",
            "'MATCH,disabled'",
        ))
        .unwrap()
        .config;
        router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
        assert_eq!(route(&req), "REJECT");
        assert_eq!(router.rule_hits(), [0]);
    }

    #[test]
    fn udp_routes_check_the_wire_destination_and_reply_before_counting_a_match() {
        use crate::engine::outbound::OutboundManager;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let yaml = r#"proxies:
  - {name: packet, type: vless, server: 127.0.0.1, port: 1080, uuid: 00112233-4455-6677-8899-aabbccddeeff, udp: true, packet-encoding: packetaddr}
  - {name: plain, type: vless, server: 127.0.0.1, port: 1081, uuid: 00112233-4455-6677-8899-aabbccddeeff, udp: true, packet-encoding: plain}
  - {name: relay, type: vless, server: 127.0.0.1, port: 1082, uuid: 00112233-4455-6677-8899-aabbccddeeff, udp: true, packet-encoding: xudp}
proxy-groups:
  - {name: manual, type: select, proxies: [plain, REJECT, relay]}
  - {name: nested, type: fallback, proxies: [packet, manual]}
sub-rules:
  first: ['MATCH,packet', 'MATCH,nested']
rules: ['SUB-RULE,(MATCH),first','MATCH,relay','MATCH,DIRECT']"#;
        let config = Arc::new(RwLock::new(Config::import_yaml(yaml).unwrap().config));
        let manager = OutboundManager::new_isolated(
            config.clone(),
            vec![],
            Default::default(),
            DialContext::process_default(),
        )
        .unwrap();
        let router = Router::new_with_providers(config, vec![]).unwrap();
        let name = RouteRequest {
            domain: Some("remote.invalid"),
            dst_port: Some(53),
            network: Network::Udp,
            ..Default::default()
        };
        let strict =
            |req: &RouteRequest<'_>| router.route_for_delivery(req, &manager, true).outbound;
        assert_eq!(
            router.route_with_outbounds(&name, &manager).outbound,
            "nested"
        );
        assert_eq!(strict(&name), "relay");
        assert_eq!(
            strict(&RouteRequest {
                domain: None,
                dst_ip: Some("2001:db8::1".parse().unwrap()),
                ..name
            }),
            "packet"
        );
        assert_eq!(
            strict(&RouteRequest {
                network: Network::Tcp,
                ..name
            }),
            "packet"
        );
        manager.set_selector_proxy("manual", "REJECT").unwrap();
        assert_eq!(strict(&name), "nested");
        assert_eq!(router.rule_hits(), [4, 1, 0]);
        let cfg = Config::import_yaml(&yaml.replace(",'MATCH,relay','MATCH,DIRECT'", ""))
            .unwrap()
            .config;
        router.install_rules(router.prepare_reload(&cfg, vec![]).unwrap());
        manager.set_selector_proxy("manual", "plain").unwrap();
        assert_eq!(strict(&name), "REJECT");
        assert_eq!(router.rule_hits(), [0]);
    }

    #[test]
    fn nested_modifiers_apply_to_their_own_leaf() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let rule = parse_clash_rule(
            "AND,((IP-CIDR,10.0.0.0/8,src),(IP-SUFFIX,0.0.0.1/8,no-resolve)),both",
        )
        .unwrap();
        let router = rule_table_router(vec![rule]);
        let request = RouteRequest {
            src_ip: Some("10.0.0.1".parse().unwrap()),
            dst_ip: Some("192.0.2.1".parse().unwrap()),
            ..Default::default()
        };
        assert_eq!(router.route(&request).outbound, "both");
        assert_eq!(
            router
                .route(&RouteRequest {
                    src_ip: None,
                    ..request
                })
                .outbound,
            "DIRECT"
        );
        assert_eq!(
            parse_clash_rule("RULE-SET,office,DIRECT,src")
                .unwrap()
                .rule_type,
            RuleType::SrcRuleSet
        );
        assert_eq!(
            parse_clash_rule("DOMAIN,example.test,src")
                .unwrap()
                .outbound,
            "src"
        );
        for modifiers in ["src,no-resolve", "no-resolve,src", "SRC, no-resolve"] {
            let parsed = parse_clash_rule(&format!("GEOIP,CN,src,{modifiers}")).unwrap();
            assert_eq!(parsed.outbound, "src");
            assert_eq!(parsed.rule_type, RuleType::SrcGeoip);
            assert!(!parsed.no_resolve);
            let parsed =
                parse_clash_rule(&format!("AND,((IP-CIDR,10.0.0.0/8,{modifiers})),both")).unwrap();
            assert_eq!(
                rule_table_router(vec![parsed]).route(&request).outbound,
                "both"
            );
        }
        for invalid in [
            "NOT,((DOMAIN,a,src)),DIRECT",
            "OR,((IP-CIDR,10.0.0.0/8,typo)),DIRECT",
            "AND,((GEOIP,CN,src,no-resolve,src)),DIRECT",
        ] {
            assert!(parse_clash_rule(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn http_predicates_require_visible_metadata_and_preserve_case() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let rule = parse_clash_rule(r#"AND,((URL-REGEX,"^https://example\.test/(A|B),x\?k=1$"),(USER-AGENT,"Demo?, (*"),(HTTP-METHOD,GET/HEAD)),REJECT"#).unwrap();
        let router = rule_table_router(vec![rule, parse_clash_rule("MATCH,DIRECT").unwrap()]);
        let req = RouteRequest::default();
        let http = HttpContext {
            method: "HEAD",
            user_agent: Some("Demo2, (X"),
            url: Some("https://example.test/A,x?k=1"),
        };
        assert_eq!(router.route_http(&req, None, http).outbound, "REJECT");
        assert_eq!(router.route(&req).outbound, "DIRECT");
        for other in [
            HttpContext {
                method: "head",
                ..http
            },
            HttpContext {
                url: Some("https://example.test/a,x?k=1"),
                ..http
            },
            HttpContext {
                user_agent: Some("demo2, (X"),
                ..http
            },
            HttpContext {
                user_agent: None,
                ..http
            },
            HttpContext { url: None, ..http },
        ] {
            assert_eq!(router.route_http(&req, None, other).outbound, "DIRECT");
        }
        for bad in [
            "HTTP-METHOD,GET//HEAD,DIRECT",
            "HTTP-METHOD,H EAD,DIRECT",
            "URL-REGEX,[,DIRECT",
            "USER-AGENT,\"x,DIRECT",
            "USER-AGENT,\"x\",extra,DIRECT",
            "USER-AGENT,x,y,DIRECT",
        ] {
            assert!(parse_clash_rule(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn named_scripts_share_code_and_receive_fresh_bounded_json() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        // alloc returns 16. matches_json scans the supplied bytes for '@'.
        let prefix = "0061736d01000000010c0260017f017f60027f7f017f03030200010503010001072103066d656d6f7279020005616c6c6f6300000c6d6174636865735f6a736f6e0001";
        let body =
            "00024003402001450d01200141016b2101200020016a2d000041c00046044041010f0b0c000b0b41000b";
        let size = body.len() / 2;
        let module = format!("{prefix}0a{:02x}02040041100b{size:02x}{body}", size + 7);
        let yaml = format!(
            "mixed-port: 17890\nwasm-scripts: {{check: '{module}'}}\nrules: ['SUB-RULE,(MATCH),web','MATCH,REJECT']\nsub-rules: {{web: ['NOT,((SCRIPT,check)),DIRECT']}}\n"
        );
        let imported = Config::import_yaml(&yaml).unwrap();
        let mut config = Config::import_binary(&imported.to_binary().unwrap())
            .unwrap()
            .config;
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        let req = RouteRequest::default();
        assert_eq!(router.route(&req).outbound, "DIRECT");
        let http = HttpContext {
            method: "GET",
            url: None,
            user_agent: Some("demo@edge"),
        };
        assert_eq!(router.route_http(&req, None, http).outbound, "REJECT");
        assert_eq!(router.route(&req).outbound, "DIRECT");
        let oversized = "x".repeat(65537);
        let failed = router.route(&RouteRequest {
            process_path: Some(&oversized),
            ..req
        });
        assert_eq!(failed.outbound, "REJECT");
        assert_eq!(failed.rule_type, Some(RuleType::Wasm));
        config.rules = vec![config.sub_rules["web"][0].clone(); 100];
        config.validate().unwrap();
        config.wasm_scripts.clear();
        assert!(router.prepare_reload(&config, vec![]).is_err());
        assert!(Config::import_yaml(&yaml.replace("check:", "unknown:")).is_err());
        assert!(Config::import_yaml(&yaml.replace("check:", "bad: '00', check:")).is_err());
        let bad_alloc = yaml.replace("02040041100b", "020400417f0b");
        let config = Config::import_yaml(&bad_alloc).unwrap().config;
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        assert_eq!(router.route(&req).outbound, "REJECT");
    }

    #[test]
    fn rematch_does_not_replenish_the_wasm_budget() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        // Four 64-page initializations exceed the per-decision fuel limit.
        let module = "0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f030201000503010040070b01076d61746368657300000a0601040041000b";
        let yaml = format!(
            r#"proxies:
  - {{name: first, type: rematch, target-rematch-name: one}}
  - {{name: second, type: rematch, target-rematch-name: two}}
  - {{name: third, type: rematch, target-rematch-name: three}}
rules:
  - 'WASM,{module},DIRECT'
  - 'REMATCH-NAME,three,DIRECT'
  - 'REMATCH-NAME,two,third'
  - 'REMATCH-NAME,one,second'
  - 'MATCH,first'"#
        );
        let config = Config::import_yaml(&yaml).unwrap().config;
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        let denied = router.route(&RouteRequest::default());
        assert_eq!(denied.outbound, "REJECT");
        assert_eq!(denied.rule_type, Some(RuleType::Wasm));
        assert_eq!(denied.rule_index, Some(4));
        let allowed = router.route(&RouteRequest {
            rematch_name: Some("one"),
            ..Default::default()
        });
        assert_eq!(allowed.outbound, "DIRECT");
    }

    #[test]
    fn wasm_memory_and_traps_in_logical_rules() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        let request = RouteRequest {
            dst_port: Some(443),
            ..Default::default()
        };
        // A guest that writes and reads the destination port in its own memory.
        let prefix = "0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f030201000503010001070b01076d6174636865730000";
        for (body, expected) in [
            ("0041002001360200410028020041bb03460b", "DIRECT"),
            ("0041000b", "REJECT"),
            ("00000b", "REJECT"),
            ("0003400c000b41000b", "REJECT"),
        ] {
            let len = body.len() / 2;
            let module = format!("{prefix}0a{:02x}01{len:02x}{body}", len + 2);
            let yaml = format!(
                "mixed-port: 17890\nrules: ['NOT,((WASM,{module})),REJECT','MATCH,DIRECT']"
            );
            let config = Config::import_yaml(&yaml).unwrap().config;
            router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
            assert_eq!(router.route(&request).outbound, expected);
        }
    }

    #[test]
    fn process_regexes_are_validated_and_match_only_present_metadata() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        let yaml = r#"mixed-port: 17890
rules:
  - 'AND,((PROCESS-NAME-REGEX,^app[0-9]{1,3}$),(PROCESS-PATH-REGEX,^/opt/)),REJECT'
  - MATCH,DIRECT"#;
        let config = Config::import_yaml(yaml).unwrap().config;
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        let req = RouteRequest {
            process_name: Some("APP12"),
            process_path: Some("/opt/app12"),
            ..Default::default()
        };
        assert_eq!(router.route(&req).outbound, "REJECT");
        assert_eq!(
            router
                .route(&RouteRequest {
                    process_path: None,
                    ..req
                })
                .outbound,
            "DIRECT"
        );
        assert!(Config::import_yaml("rules: ['PROCESS-NAME-REGEX,[,DIRECT']").is_err());
    }

    #[test]
    fn wasm_actions_round_trip_and_failed_reloads_preserve_the_active_table() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        let module = "0061736d01000000011301600e7f7f7f7f7f7f7f7f7f7f7f7f7f7f017f03020100070b01076d61746368657300000a0a010800200141bb03460b";
        let yaml = format!(
            "mixed-port: 17890\nrules:\n  - {{match: 'AND,((WASM,{module}),(NETWORK,tcp))', action: reject}}\n  - MATCH,DIRECT\n"
        );
        let imported = Config::import_yaml(&yaml).unwrap();
        let mut config = Config::import_binary(&imported.to_binary().unwrap())
            .unwrap()
            .config;
        let request = RouteRequest {
            dst_port: Some(443),
            network: Network::Tcp,
            ..Default::default()
        };
        router.install_rules(router.prepare_reload(&config, vec![]).unwrap());
        assert_eq!(router.route(&request).outbound, "REJECT");
        assert_eq!(
            router
                .route(&RouteRequest {
                    network: Network::Udp,
                    ..request
                })
                .outbound,
            "DIRECT"
        );
        assert_eq!(
            router
                .route(&RouteRequest {
                    dst_port: Some(53),
                    ..request
                })
                .outbound,
            "DIRECT"
        );
        for bad in [
            module.replace("200141bb0346", "200141bb0310"),
            module.replace("03020100", "02070101610162000003020100"),
            module.replace("6d617463686573", "6d617463686574"),
            module.replace("03020100", "0302010003020100"),
            module.replace("017f0302", "017e0302"),
            format!("{module}050100"),
            "00".repeat(4097),
        ] {
            assert!(Config::import_yaml(&yaml.replace(module, &bad)).is_err());
            assert!(
                crate::engine::config::parse_clash_rule(&format!("WASM,{bad},DIRECT")).is_err()
            );
        }
        for n in 0..module.len() {
            assert!(wasm::Program::compile(&module[..n], &mut wasm::Budget::default()).is_err());
        }
        config.rules = vec![config.rules[0].clone(); 65];
        assert!(config.validate().is_err());
        assert!(router.prepare_reload(&config, vec![]).is_err());
        assert_eq!(router.route(&request).outbound, "REJECT");
        assert_eq!(router.rule_hits(), vec![2, 2]);
        let reversed = Config::import_yaml(&yaml.replace("03460b", "03470b")).unwrap();
        router.install_rules(router.prepare_reload(&reversed.config, vec![]).unwrap());
        assert_eq!(router.route(&request).outbound, "DIRECT");
        assert_eq!(router.rule_hits(), vec![0, 1]);
    }

    #[test]
    fn genuine_local_destinations_use_the_direct_outbound_in_rule_and_global_modes() {
        let mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();
        for routing_mode in [proxy_mode::RULE, proxy_mode::GLOBAL] {
            mode.set(routing_mode);
            for ip in [
                "127.0.0.1",
                "192.168.1.2",
                "169.254.1.2",
                "fd00::1",
                "fe80::1",
                "::ffff:10.0.0.1",
            ] {
                let request = RouteRequest {
                    dst_ip: Some(ip.parse().unwrap()),
                    ..RouteRequest::default()
                };
                assert_eq!(
                    router
                        .route_with_hint(&request, Some("public.example"))
                        .outbound,
                    "bypass",
                    "{ip}"
                );
            }
            for name in ["LOCALHOST.", "router", "Printer.LAN.", "device.home.arpa"] {
                assert_eq!(
                    router.match_outbound(Some(name), None, Some(80), None),
                    "bypass",
                    "{name}"
                );
            }
            for name in [
                "external.example",
                "router.local.example",
                "notlocaldomain.example",
                "134744072",
                "0x08080808",
            ] {
                assert_eq!(
                    router.match_outbound(Some(name), None, Some(80), None),
                    "proxy",
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn local_fallback_preserves_explicit_deny_and_direct_rule_metadata() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let config = Config {
            outbounds: [
                (OutboundType::Direct, "default-direct"),
                (OutboundType::Direct, "alternate-direct"),
                (OutboundType::Reject, "denied"),
                (OutboundType::Socks5, "proxy"),
            ]
            .map(|(outbound_type, tag)| OutboundConfig {
                outbound_type,
                tag: tag.into(),
                server: None,
                port: None,
                options: Default::default(),
            })
            .into(),
            rules: vec![
                rule(RuleType::Domain, "blocked.lan", "denied"),
                rule(RuleType::IpCidr, "127.0.0.42/32", "denied"),
                rule(RuleType::IpCidr, "192.168.1.4/32", "alternate-direct"),
                rule(RuleType::Match, "", "proxy"),
            ],
            ..Config::default()
        };
        let router = Router::new_with_providers(Arc::new(RwLock::new(config)), Vec::new()).unwrap();
        let denied_name = router.route(&RouteRequest {
            domain: Some("blocked.lan"),
            ..RouteRequest::default()
        });
        assert_eq!(denied_name.outbound, "denied");
        assert_eq!(denied_name.rule_index, Some(0));
        assert_eq!(denied_name.rule_type, Some(RuleType::Domain));
        for (address, outbound, rule_index) in [
            ("127.0.0.42", "denied", Some(1)),
            ("192.168.1.4", "alternate-direct", Some(2)),
            ("192.168.1.5", "default-direct", None),
        ] {
            let decision = router.route(&RouteRequest {
                dst_ip: Some(address.parse().unwrap()),
                ..RouteRequest::default()
            });
            assert_eq!(decision.outbound, outbound);
            assert_eq!(decision.rule_index, rule_index);
            assert_eq!(decision.rule_type, rule_index.map(|_| RuleType::IpCidr));
        }
        assert_eq!(router.rule_hits(), vec![1, 1, 1, 0]);
    }

    #[test]
    fn tcp_name_hints_match_domain_rules_without_becoming_a_destination() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let mut router = mainland_routing_test_router();
        let config_rules = [
            (RuleType::IpCidr, "8.8.4.4/32", "bypass"),
            (RuleType::IpCidr, "127.0.0.0/8", "bypass"),
            (RuleType::DomainSuffix, "lan", "bypass"),
            (RuleType::DomainSuffix, "domain-hint.example", "named-proxy"),
            (RuleType::Match, "", "proxy"),
        ];
        router.rules = RwLock::new(
            Router::compile_rules(
                &config_rules.map(|(rule_type, payload, outbound)| RuleConfig {
                    rule_type,
                    payload: payload.into(),
                    outbound: outbound.into(),
                    ..RuleConfig::default()
                }),
            )
            .unwrap()
            .into(),
        );
        let mut request = RouteRequest {
            dst_ip: Some("8.8.8.8".parse().unwrap()),
            ..RouteRequest::default()
        };
        let hint = "www.domain-hint.example";
        assert_eq!(
            router.route_with_hint(&request, Some(hint)).outbound,
            "named-proxy"
        );
        for local_hint in ["localhost", "host.lan", "device.home.arpa"] {
            assert_eq!(
                router.route_with_hint(&request, Some(local_hint)).outbound,
                "proxy"
            );
        }
        request.dst_ip = Some("8.8.4.4".parse().unwrap());
        assert_eq!(
            router.route_with_hint(&request, Some(hint)).outbound,
            "bypass"
        );

        let router = mainland_routing_test_router_no_rules();
        request.dst_ip = Some("8.8.8.8".parse().unwrap());
        assert_eq!(
            router
                .route_with_hint(&request, Some("forged.example.cn"))
                .outbound,
            "proxy"
        );
    }

    #[test]
    fn mainland_cn_domain_follows_rule_when_configured() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();

        let outbound = router.match_outbound(Some("WWW.EXAMPLE.CN."), None, Some(443), None);

        assert_eq!(outbound, "proxy");
    }

    #[test]
    fn mainland_cn_ip_follows_rule_when_configured() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();

        let outbound = router.match_outbound(
            None,
            Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))),
            Some(53),
            None,
        );

        assert_eq!(outbound, "proxy");
    }

    #[test]
    fn mainland_cn_domain_auto_direct_without_rules() {
        // No rules configured: the auto-direct fallback still applies.
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router_no_rules();

        let outbound = router.match_outbound(Some("www.example.cn"), None, Some(443), None);

        assert_eq!(outbound, "bypass");
    }

    #[test]
    fn mainland_cn_ip_auto_direct_without_rules() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router_no_rules();

        let outbound = router.match_outbound(
            None,
            Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))),
            Some(53),
            None,
        );

        assert_eq!(outbound, "bypass");
    }

    #[test]
    fn foreign_ip_still_uses_configured_proxy_rule() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = mainland_routing_test_router();

        let outbound = router.match_outbound(
            None,
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            Some(53),
            None,
        );

        assert_eq!(outbound, "proxy");
    }

    /// DIRECT + SOCKS5 + a selector group over both. `resolve_default_outbounds`
    /// picks the selector group as the global outbound, so GLOBAL mode must
    /// send every connection through it.
    fn grouped_routing_test_router() -> Router {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "outbounds".to_string(),
            nextjson::Value::Array(vec![
                nextjson::Value::String("DIRECT".to_string()),
                nextjson::Value::String("socks-node".to_string()),
            ]),
        );

        let config = Config {
            general: crate::engine::config::GeneralConfig {
                mode: Mode::Rule,
                ..crate::engine::config::GeneralConfig::default()
            },
            inbounds: vec![crate::engine::config::InboundConfig {
                inbound_type: crate::engine::config::InboundType::Mixed,
                tag: "mixed-in".to_string(),
                listen: "127.0.0.1".to_string(),
                port: 17896,
                options: Default::default(),
            }],
            outbounds: vec![
                OutboundConfig {
                    outbound_type: OutboundType::Direct,
                    tag: "DIRECT".to_string(),
                    server: None,
                    port: None,
                    options: Default::default(),
                },
                OutboundConfig {
                    outbound_type: OutboundType::Socks5,
                    tag: "socks-node".to_string(),
                    server: Some("127.0.0.1".to_string()),
                    port: Some(1080),
                    options: Default::default(),
                },
                OutboundConfig {
                    outbound_type: OutboundType::Selector,
                    tag: "PROXY".to_string(),
                    server: None,
                    port: None,
                    options,
                },
            ],
            rules: vec![RuleConfig {
                rule_type: RuleType::Match,
                payload: String::new(),
                outbound: "DIRECT".to_string(),
                process_name: None,
                ..RuleConfig::default()
            }],
            ..Config::default()
        };
        let rules = Router::compile_rules(&config.rules).unwrap();

        Router {
            config: Arc::new(RwLock::new(config)),
            rules: RwLock::new(rules.into()),
            defaults: RwLock::new(DefaultOutbounds {
                direct: "DIRECT".to_string(),
                global: Some("PROXY".to_string()),
                default: "DIRECT".to_string(),
                direct_or_reject: HashSet::from(["DIRECT".to_string()]),
            }),
            geoip_manager: Arc::new(StubCountryMatcher),
            local: None,
            rule_provider_manager: Arc::new(RuleProviderManager::new()),
        }
    }

    #[test]
    fn global_mode_routes_all_traffic_through_proxy_group() {
        let _mode = ModeGuard::pin(proxy_mode::GLOBAL);
        let router = grouped_routing_test_router();

        for (domain, ip) in [
            (Some("example.com"), None),
            (None, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))),
            (Some("www.example.cn"), None),
            (None, Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))),
            (None, None),
        ] {
            let outbound = router.match_outbound(domain, ip, Some(443), None);
            assert_eq!(
                outbound, "PROXY",
                "GLOBAL must route domain={:?} ip={:?} through the proxy group",
                domain, ip
            );
        }
    }

    #[test]
    fn global_mode_uses_first_proxy_when_no_group() {
        let _mode = ModeGuard::pin(proxy_mode::GLOBAL);
        let router = mainland_routing_test_router();

        let outbound = router.match_outbound(Some("example.com"), None, Some(443), None);
        assert_eq!(outbound, "proxy");
    }

    #[test]
    fn direct_mode_routes_all_traffic_to_direct() {
        // DIRECT must route everything (even domains matched by rules) to the
        // direct outbound.
        let _mode = ModeGuard::pin(proxy_mode::DIRECT);
        let router = grouped_routing_test_router();

        for (domain, ip) in [
            (Some("example.com"), None),
            (None, Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))),
        ] {
            let outbound = router.match_outbound(domain, ip, Some(443), None);
            assert_eq!(outbound, "DIRECT");
        }
    }

    #[test]
    fn config_mode_follows_general_mode() {
        // Runtime mode 0 (CONFIG) falls back to `general.mode`; here it is
        // Rule, so the rule table decides.
        let _mode = ModeGuard::pin(proxy_mode::CONFIG);
        let router = grouped_routing_test_router();

        let outbound = router.match_outbound(Some("example.com"), None, Some(443), None);
        assert_eq!(outbound, "DIRECT");
    }

    #[test]
    fn test_matches_cidr_ipv4() {
        assert!(Router::matches_cidr(
            "192.168.0.0/16",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        ));
        assert!(Router::matches_cidr(
            "192.168.0.0/16",
            IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255))
        ));
        assert!(!Router::matches_cidr(
            "192.168.0.0/16",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        ));
    }

    #[test]
    fn test_matches_cidr_ipv6() {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert!(Router::matches_cidr("2001:db8::/32", ip));

        let ip2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb9, 0, 0, 0, 0, 0, 1));
        assert!(!Router::matches_cidr("2001:db8::/32", ip2));
    }

    #[test]
    fn test_matches_port_range_single() {
        assert!(Router::matches_port_range("80", 80));
        assert!(!Router::matches_port_range("80", 443));
    }

    #[test]
    fn test_matches_port_range_range() {
        assert!(Router::matches_port_range("80-443", 80));
        assert!(Router::matches_port_range("80-443", 200));
        assert!(Router::matches_port_range("80-443", 443));
        assert!(!Router::matches_port_range("80-443", 79));
        assert!(!Router::matches_port_range("80-443", 444));
    }

    #[test]
    fn test_matches_port_range_multiple() {
        assert!(Router::matches_port_range("80,443,8080", 80));
        assert!(Router::matches_port_range("80,443,8080", 443));
        assert!(Router::matches_port_range("80,443,8080", 8080));
        assert!(!Router::matches_port_range("80,443,8080", 8081));
    }

    #[test]
    fn test_matches_port_range_mixed() {
        assert!(Router::matches_port_range("80,443-445,8080", 80));
        assert!(Router::matches_port_range("80,443-445,8080", 444));
        assert!(Router::matches_port_range("80,443-445,8080", 8080));
        assert!(!Router::matches_port_range("80,443-445,8080", 446));
    }

    #[test]
    fn test_matches_process_name_exact() {
        assert!(Router::matches_process_name("chrome", "chrome"));
        assert!(Router::matches_process_name("Chrome", "chrome"));
    }

    #[test]
    fn test_matches_process_name_with_path() {
        assert!(Router::matches_process_name("chrome", "/usr/bin/chrome"));
        assert!(Router::matches_process_name(
            "chrome",
            "C:\\Program Files\\chrome"
        ));
    }

    #[test]
    fn test_matches_process_name_with_exe() {
        assert!(Router::matches_process_name("chrome.exe", "chrome"));
        assert!(Router::matches_process_name("chrome", "chrome.exe"));
    }

    /// The allocation-free comparison must answer exactly what lowering the
    /// process name answered.
    ///
    /// A differential test against the implementation it replaced, because "the
    /// same answer without the allocation" is a claim about *all* inputs and
    /// hand-picked examples only check the ones someone thought of. The pairs
    /// below include the non-ASCII ones, where `to_ascii_lowercase` leaves the
    /// bytes alone and a comparison that folds more than ASCII would quietly
    /// diverge.
    #[test]
    fn process_name_matching_agrees_with_lowercasing() {
        const NAMES: &[&str] = &[
            "",
            "chrome",
            "Chrome",
            "CHROME",
            "chrome.exe",
            "CHROME.EXE",
            "Chrome.Exe",
            "/usr/bin/chrome",
            "/USR/BIN/Chrome",
            "C:\\Program Files\\Chrome.EXE",
            "C:\\Program Files\\chrome",
            "chrome.pif",
            "café",
            "CAFÉ",
            "CAFÉ.EXE",
            "a/b/c",
            "///",
        ];

        // The rule the old body implemented, written out verbatim.
        fn by_lowercasing(pattern: &str, name: &str) -> bool {
            let process_lower = name.to_ascii_lowercase();
            if process_lower == pattern {
                return true;
            }
            if let Some(base) = name.rsplit(['/', '\\']).next()
                && base.eq_ignore_ascii_case(pattern)
            {
                return true;
            }
            if let Some(without_ext) = pattern.strip_suffix(".exe") {
                if process_lower == without_ext {
                    return true;
                }
                if let Some(base) = name.rsplit(['/', '\\']).next()
                    && base.eq_ignore_ascii_case(without_ext)
                {
                    return true;
                }
            }
            if let Some(without_ext) = process_lower.strip_suffix(".exe")
                && without_ext == pattern
            {
                return true;
            }
            false
        }

        for raw_pattern in NAMES {
            // Rules are lowercased when they are compiled, so that is the
            // pattern the matcher actually receives.
            let pattern = raw_pattern.to_ascii_lowercase();
            for name in NAMES {
                assert_eq!(
                    Router::matches_process_name(&pattern, name),
                    by_lowercasing(&pattern, name),
                    "pattern {raw_pattern:?} (as {pattern:?}) against {name:?}"
                );
            }
        }
    }

    /// `domain-regex` is case-insensitive, like every other domain rule.
    ///
    /// A DNS name is case-insensitive (RFC 1035 §2.3.3), so a rule that matched
    /// `ad.example.com` but not `AD.example.com` was the one kind of domain rule
    /// that silently does nothing when the client spells the same name
    /// differently.
    #[test]
    fn domain_regex_matches_regardless_of_case() {
        fn compile(payload: &str) -> CompiledRule {
            let config = Config {
                rules: vec![RuleConfig {
                    rule_type: RuleType::DomainRegex,
                    payload: payload.to_string(),
                    outbound: "proxy".to_string(),
                    process_name: None,
                    ..RuleConfig::default()
                }],
                ..Config::default()
            };
            Router::compile_rules(&config.rules)
                .expect("a valid regex rule")
                .into_iter()
                .next()
                .expect("one compiled rule")
        }

        let rule = compile(r"^ad\.");
        let Matcher::Regex(regex) = &rule.matcher else {
            panic!("expected a compiled regex")
        };
        assert!(regex.is_match("ad.example.com"));
        assert!(regex.is_match("AD.example.com"));
        assert!(regex.is_match("Ad.Example.COM"));
        // The pattern still decides what matches; only its case is relaxed.
        assert!(!regex.is_match("ads.example.com"));

        // A pattern that genuinely needs case sensitivity can ask for it.
        let strict = compile(r"(?-i)^AD\.");
        let Matcher::Regex(strict) = &strict.matcher else {
            panic!("expected a compiled regex")
        };
        assert!(strict.is_match("AD.example.com"));
        assert!(!strict.is_match("ad.example.com"));
    }

    /// One configured rule, with the boilerplate fields filled in.
    fn rule(rule_type: RuleType, payload: &str, outbound: &str) -> RuleConfig {
        RuleConfig {
            rule_type,
            payload: payload.to_string(),
            outbound: outbound.to_string(),
            process_name: None,
            ..RuleConfig::default()
        }
    }

    /// A router whose table is the test's and whose defaults are fixed: the
    /// answer of [`Router::route`] is then the rule that matched, or `DIRECT`
    /// when none did.
    fn rule_table_router(rules: Vec<RuleConfig>) -> Router {
        let config = Config {
            general: crate::engine::config::GeneralConfig {
                mode: Mode::Rule,
                ..crate::engine::config::GeneralConfig::default()
            },
            rules,
            ..Config::default()
        };
        let rules = Router::compile_rules(&config.rules).expect("the table compiles");
        Router {
            config: Arc::new(RwLock::new(config)),
            rules: RwLock::new(rules.into()),
            defaults: RwLock::new(DefaultOutbounds {
                direct: "DIRECT".to_string(),
                global: None,
                default: "DIRECT".to_string(),
                direct_or_reject: HashSet::from(["DIRECT".to_string()]),
            }),
            geoip_manager: Arc::new(StubCountryMatcher),
            local: None,
            rule_provider_manager: Arc::new(RuleProviderManager::new()),
        }
    }

    /// `proxy-mode` names the routing mode a rule belongs to.
    ///
    /// A profile written for an engine without a native direct mode expresses it
    /// as a rule instead: `{"proxy_mode": "direct", "outbound": "DIRECT"}`. This
    /// engine does have one, so in direct mode the rule table is never consulted.
    /// Both routes end up doing the same thing, and recognising the condition is
    /// what lets such a profile load.
    #[test]
    fn proxy_mode_rules_follow_the_effective_mode() {
        let _mode = ModeGuard::pin(proxy_mode::CONFIG);

        let router = rule_table_router(vec![
            rule(RuleType::ProxyMode, "global", "GLOBAL-ONLY"),
            rule(RuleType::ProxyMode, "rule", "RULE-ONLY"),
            rule(RuleType::Match, "", "FALLBACK"),
        ]);

        // The configured mode is `rule`, so the `rule` branch decides and the
        // `global` branch cannot.
        assert_eq!(
            router.match_outbound(Some("example.com"), None, Some(443), None),
            "RULE-ONLY"
        );

        // Forcing global mode short-circuits the table entirely: there is no
        // group configured, so the mode fails closed rather than leaking to
        // DIRECT.
        _mode.set(proxy_mode::GLOBAL);
        assert_eq!(
            router.match_outbound(Some("example.com"), None, Some(443), None),
            "REJECT"
        );
        // Back to the configured mode; the guard resets it on drop as well, so
        // a failure above cannot leave `GLOBAL` behind.
        _mode.set(proxy_mode::CONFIG);
    }

    /// A `proxy-mode` payload outside the mode vocabulary is a config error, not a
    /// rule that silently never fires.
    #[test]
    fn a_proxy_mode_rule_with_an_unknown_mode_is_refused() {
        let config = Config {
            rules: vec![rule(RuleType::ProxyMode, "tunnel", "PROXY")],
            ..Config::default()
        };
        let error = Router::compile_rules(&config.rules).expect_err("must refuse");
        assert!(error.to_string().contains("proxy-mode"), "{error}");
    }

    /// The inbound rules read where a connection arrived: the protocol it
    /// spoke, the inbound it landed on, the port that inbound listens on, and
    /// the user it authenticated as.
    #[test]
    fn inbound_rules_read_the_arrival_point() {
        let _mode = ModeGuard::pin(proxy_mode::CONFIG);

        let router = rule_table_router(vec![
            rule(RuleType::InType, "socks5", "socks-relay"),
            rule(RuleType::InName, "mixed", "mixed-relay"),
            rule(RuleType::InPort, "17897", "lan-relay"),
            rule(RuleType::InUser, "alice", "alice-rule"),
            rule(RuleType::Match, "", "fallback"),
        ]);

        let decide = |inbound: InboundContext<'_>| {
            router
                .route(&RouteRequest {
                    domain: Some("example.com"),
                    dst_port: Some(443),
                    inbound,
                    ..RouteRequest::default()
                })
                .outbound
        };

        // A SOCKS5 client on the socks inbound: the first rule matches.
        assert_eq!(
            decide(InboundContext {
                name: Some("socks"),
                inbound_type: Some("SOCKS5"),
                user: None,
                port: Some(1080),
            }),
            "socks-relay"
        );

        // An HTTP client on the mixed inbound falls through to the name rule.
        assert_eq!(
            decide(InboundContext {
                name: Some("mixed"),
                inbound_type: Some("HTTP"),
                user: None,
                port: Some(7897),
            }),
            "mixed-relay"
        );

        // A dedicated inbound port decides a connection from an http inbound
        // whose name is not in the table.
        assert_eq!(
            decide(InboundContext {
                name: Some("http"),
                inbound_type: Some("HTTP"),
                user: None,
                port: Some(17897),
            }),
            "lan-relay"
        );

        // An authenticated user is visible even on a port the table does not
        // name anywhere else.
        assert_eq!(
            decide(InboundContext {
                name: Some("http"),
                inbound_type: Some("HTTP"),
                user: Some("Alice"),
                port: Some(1234),
            }),
            "alice-rule"
        );

        // Engine-initiated dials carry no inbound; nothing above matches and
        // the table falls through to its catch-all.
        assert_eq!(decide(InboundContext::default()), "fallback");
    }

    /// An inbound payload that can never match is a configuration mistake and
    /// is refused when the table is compiled, not when a connection arrives.
    #[test]
    fn unusable_inbound_payloads_are_refused() {
        assert!(Router::compile_rules(&[rule(RuleType::InPort, "not-a-port", "x")]).is_err());
        assert!(Router::compile_rules(&[rule(RuleType::InPort, "70000", "x")]).is_err());
        assert!(Router::compile_rules(&[rule(RuleType::InType, "   ", "x")]).is_err());

        // A range is accepted for `in-port`: the parser is the port parser the
        // source/destination rules already use, and a superset of the single
        // port form the community profiles write.
        let ranges = rule_compiler::compile_port_ranges("1000-2000,53").expect("parses");
        assert_eq!(ranges, vec![(1000, 2000), (53, 53)]);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn arb_ipv4() -> impl Strategy<Value = Ipv4Addr> {
        (any::<u8>(), any::<u8>(), any::<u8>(), any::<u8>())
            .prop_map(|(a, b, c, d)| Ipv4Addr::new(a, b, c, d))
    }

    #[allow(dead_code)]
    fn arb_ipv6() -> impl Strategy<Value = Ipv6Addr> {
        (
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
            any::<u16>(),
        )
            .prop_map(|(a, b, c, d, e, f, g, h)| Ipv6Addr::new(a, b, c, d, e, f, g, h))
    }

    fn arb_domain() -> impl Strategy<Value = String> {
        "[a-z]{1,10}(\\.[a-z]{2,5}){1,3}"
    }

    fn arb_port() -> impl Strategy<Value = u16> {
        1u16..=65535u16
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        #[test]
        fn prop_domain_exact_match_is_case_insensitive(
            domain in arb_domain()
        ) {
            let lower = domain.to_lowercase();
            let upper = domain.to_uppercase();

            let rule = CompiledRule {
                rule_type: RuleType::Domain,
                pattern: lower.clone(),
                outbound: "proxy".to_string(),
                ..CompiledRule::blank()
            };

            let router = Router {
                config: std::sync::Arc::new(RwLock::new(Config::default())),
                rules: RwLock::new(vec![rule].into()),
                defaults: RwLock::new(DefaultOutbounds {
                    direct: "proxy".to_string(),
                    global: None,
                    default: "proxy".to_string(),
                    direct_or_reject: HashSet::from(["proxy".to_string()]),
                }),
                geoip_manager: Arc::new(GeoIpManager::new()),
                local: None,
                rule_provider_manager: Arc::new(RuleProviderManager::new()),
            };

            let matches_lower = router.matches_rule(
                &router.rules.read()[0],
                Some(&lower),
                None,
                None,
                None,
            );
            let matches_upper = router.matches_rule(
                &router.rules.read()[0],
                Some(&upper),
                None,
                None,
                None,
            );

            prop_assert!(matches_lower);
            prop_assert!(matches_upper);
        }

        #[test]
        fn prop_domain_suffix_matches_subdomain(
            base_domain in "[a-z]{3,8}\\.[a-z]{2,4}",
            subdomain in "[a-z]{1,5}"
        ) {
            let full_domain = format!("{}.{}", subdomain, base_domain);

            let rule = CompiledRule {
                rule_type: RuleType::DomainSuffix,
                pattern: base_domain.clone(),
                outbound: "proxy".to_string(),
                ..CompiledRule::blank()
            };

            let router = Router {
                config: std::sync::Arc::new(RwLock::new(Config::default())),
                rules: RwLock::new(vec![rule].into()),
                defaults: RwLock::new(DefaultOutbounds {
                    direct: "proxy".to_string(),
                    global: None,
                    default: "proxy".to_string(),
                    direct_or_reject: HashSet::from(["proxy".to_string()]),
                }),
                geoip_manager: Arc::new(GeoIpManager::new()),
                local: None,
                rule_provider_manager: Arc::new(RuleProviderManager::new()),
            };

            let matches = router.matches_rule(
                &router.rules.read()[0],
                Some(&full_domain),
                None,
                None,
                None,
            );

            prop_assert!(matches, "Domain suffix {} should match {}", base_domain, full_domain);
        }

        #[test]
        fn prop_domain_keyword_matches_containing_domain(
            keyword in "[a-z]{3,6}",
            prefix in "[a-z]{0,3}",
            suffix in "[a-z]{0,3}\\.[a-z]{2,4}"
        ) {
            let domain = format!("{}{}{}", prefix, keyword, suffix);

            let rule = CompiledRule {
                rule_type: RuleType::DomainKeyword,
                pattern: keyword.clone(),
                outbound: "proxy".to_string(),
                ..CompiledRule::blank()
            };

            let router = Router {
                config: std::sync::Arc::new(RwLock::new(Config::default())),
                rules: RwLock::new(vec![rule].into()),
                defaults: RwLock::new(DefaultOutbounds {
                    direct: "proxy".to_string(),
                    global: None,
                    default: "proxy".to_string(),
                    direct_or_reject: HashSet::from(["proxy".to_string()]),
                }),
                geoip_manager: Arc::new(GeoIpManager::new()),
                local: None,
                rule_provider_manager: Arc::new(RuleProviderManager::new()),
            };

            let matches = router.matches_rule(
                &router.rules.read()[0],
                Some(&domain),
                None,
                None,
                None,
            );

            prop_assert!(matches, "Keyword {} should match domain {}", keyword, domain);
        }

        #[test]
        fn prop_ip_cidr_contains_network_ips(
            base_ip in arb_ipv4(),
            prefix_len in 16u8..=30u8,
            offset in 0u32..256u32
        ) {
            let base_octets = base_ip.octets();
            let base_u32 = u32::from_be_bytes(base_octets);

            let mask = !((1u32 << (32 - prefix_len)) - 1);
            let network_base = base_u32 & mask;

            let network_size = 1u32 << (32 - prefix_len);
            let test_offset = offset % network_size;
            let test_ip_u32 = network_base.wrapping_add(test_offset);
            let test_ip = Ipv4Addr::from(test_ip_u32);

            let network_ip = Ipv4Addr::from(network_base);
            let cidr = format!("{}/{}", network_ip, prefix_len);

            let matches = Router::matches_cidr(&cidr, IpAddr::V4(test_ip));
            prop_assert!(matches, "IP {} should be in CIDR {}", test_ip, cidr);
        }

        #[test]
        fn prop_port_in_range_matches(
            start in 1u16..32000u16,
            range_size in 1u16..1000u16
        ) {
            let end = start.saturating_add(range_size);
            let pattern = format!("{}-{}", start, end);

            for port in start..=end.min(start + 10) {
                prop_assert!(
                    Router::matches_port_range(&pattern, port),
                    "Port {} should match range {}", port, pattern
                );
            }
        }

        #[test]
        fn prop_port_outside_range_does_not_match(
            start in 100u16..32000u16,
            range_size in 10u16..1000u16
        ) {
            let end = start.saturating_add(range_size).min(65534);
            let pattern = format!("{}-{}", start, end);

            if start > 1 {
                prop_assert!(
                    !Router::matches_port_range(&pattern, start - 1),
                    "Port {} should not match range {}", start - 1, pattern
                );
            }

            if end < 65535 {
                prop_assert!(
                    !Router::matches_port_range(&pattern, end + 1),
                    "Port {} should not match range {}", end + 1, pattern
                );
            }
        }

        #[test]
        fn prop_match_rule_always_matches(
            domain in proptest::option::of(arb_domain()),
            ip in proptest::option::of(arb_ipv4().prop_map(IpAddr::V4)),
            port in proptest::option::of(arb_port())
        ) {
            let rule = CompiledRule {
                rule_type: RuleType::Match,
                pattern: String::new(),
                outbound: "proxy".to_string(),
                ..CompiledRule::blank()
            };

            let router = Router {
                config: std::sync::Arc::new(RwLock::new(Config::default())),
                rules: RwLock::new(vec![rule].into()),
                defaults: RwLock::new(DefaultOutbounds {
                    direct: "proxy".to_string(),
                    global: None,
                    default: "proxy".to_string(),
                    direct_or_reject: HashSet::from(["proxy".to_string()]),
                }),
                geoip_manager: Arc::new(GeoIpManager::new()),
                local: None,
                rule_provider_manager: Arc::new(RuleProviderManager::new()),
            };

            let matches = router.matches_rule(
                &router.rules.read()[0],
                domain.as_deref(),
                ip,
                port,
                None,
            );

            prop_assert!(matches, "MATCH rule should always match");
        }

        #[test]
        fn prop_rules_match_in_priority_order(
            domain in "[a-z]{5,10}\\.[a-z]{2,4}"
        ) {
            // This test is about rule priority only. Clear the process-global
            // rule-provider staging so `Router::new` never touches the network
            // (other tests may have staged a real HTTP provider), and pin the
            // runtime mode to CONFIG under the mode lock so parallel mode
            // tests cannot interleave a different mode.
            let _mode = tests::ModeGuard::pin(proxy_mode::CONFIG);

            let rules = vec![
                RuleConfig {
                    rule_type: RuleType::Domain,
                    payload: domain.clone(),
                    outbound: "first".to_string(),
                    process_name: None,
                    ..RuleConfig::default()
                },
                RuleConfig {
                    rule_type: RuleType::DomainSuffix,
                    payload: domain.split('.').next_back().unwrap_or("com").to_string(),
                    outbound: "second".to_string(),
                    process_name: None,
                    ..RuleConfig::default()
                },
                RuleConfig {
                    rule_type: RuleType::Match,
                    payload: String::new(),
                    outbound: "fallback".to_string(),
                    process_name: None,
                    ..RuleConfig::default()
                },
            ];

            let config = Config {
                rules: rules.clone(),
                outbounds: vec![
                    crate::engine::config::OutboundConfig {
                        outbound_type: crate::engine::config::OutboundType::Direct,
                        tag: "first".to_string(),
                        server: None,
                        port: None,
                        options: std::collections::HashMap::new(),
                    },
                ],
                ..Default::default()
            };

            let router = Router::new(std::sync::Arc::new(RwLock::new(config))).unwrap();
            let result = router.match_outbound(Some(&domain), None, None, None);

            prop_assert_eq!(result, "first", "First matching rule should be used");
        }
    }
}

#[cfg(test)]
mod domain_index_tests {
    use super::*;
    #[test]
    fn indexed_candidates_preserve_order_case_and_label_boundaries() {
        let mut rules = Vec::new();
        for (kind, pattern) in [
            (RuleType::DomainSuffix, "example.com"),
            (RuleType::DomainKeyword, "example"),
            (RuleType::Domain, "a.example.com"),
            (RuleType::Match, ""),
            (RuleType::DomainSuffix, "com"),
            (RuleType::Domain, "a.example.com"),
            (RuleType::DomainSuffix, "example.com"),
            (RuleType::DomainSuffix, "com"),
        ] {
            let mut rule = CompiledRule::blank();
            rule.rule_type = kind;
            rule.pattern = pattern.into();
            rules.push(rule);
        }
        let table = RuleTable::from(rules);
        assert!(table.candidates(Some("A.Example.COM.")).eq(0..8));
        assert!(table.candidates(Some("notexample.com")).eq([1, 3, 4, 7]));
        assert!(table.candidates(None).eq([1, 3]));
    }

    #[test]
    fn literal_networks_preserve_first_match_and_lazy_resolution() {
        let mut rules = Vec::new();
        for (cidr, no_resolve) in [
            ("10.1.2.3/8", true),
            ("0.0.0.0/0", false),
            ("10.2.0.0/16", true),
            ("10.0.0.0/8", true),
            ("::/0", true),
            ("::1/128", true),
        ] {
            let mut rule = CompiledRule::blank();
            rule.rule_type = RuleType::IpCidr;
            rule.matcher = Matcher::Ip(cidr.parse().unwrap());
            rule.no_resolve = no_resolve;
            rules.push(rule);
        }
        let table = RuleTable::from(rules);
        let v4 = "10.2.3.4".parse().unwrap();
        let v6 = "::1".parse().unwrap();
        assert_eq!(table.first_network(v4, 0), Some(0));
        assert_eq!(table.first_network(v4, 1), Some(2));
        assert_eq!(table.first_network(v4, 3), Some(3));
        assert_eq!(table.first_network(v6, 0), Some(4));
        assert_eq!(table.first_network(v6, 5), Some(5));
        assert!(table.candidates(Some("example.test")).eq([1]));
    }
    #[test]
    fn hundred_thousand_domains_produce_only_matching_candidates() {
        let mut rules = Vec::with_capacity(100_001);
        for index in 0..100_000 {
            let mut rule = CompiledRule::blank();
            rule.rule_type = RuleType::DomainSuffix;
            rule.pattern = format!("site{index}.example");
            rules.push(rule);
        }
        rules.push(CompiledRule::blank());
        let table = RuleTable::from(rules);
        assert!(
            table
                .candidates(Some("www.site99999.example"))
                .eq([99_999, 100_000])
        );
        assert!(table.candidates(Some("unmatched.test")).eq([100_000]));
        let start = Instant::now();
        for _ in 0..10_000 {
            std::hint::black_box(table.candidates(Some("www.site99999.example")).next());
        }
        eprintln!("100k domain rules, 10k lookups: {:?}", start.elapsed());
    }
}
