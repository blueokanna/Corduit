//! Offline, transactional changes to a portable profile. No mutation of the running engine.
mod files;
mod hosts;
mod repair;
mod route;
pub use repair::ModuleRepair;
mod system_proxy;
use super::*;
use crate::engine::http_module::{self, HttpModule};
use crate::engine::module_tasks::TaskManifest;
use crate::engine::resources::{self, resource_url};
use crate::engine::ruleset::Format;
use std::path::Path;
use subscriptions::{RuleProviderBehavior, RuleProviderType};
pub use system_proxy::{SystemProxyEdits, SystemProxyExceptions};

const MAX_RULES: usize = 100_000;
const MAX_PROVIDERS: usize = 128;

/// All preset effects are opt-in, including the network requests made on activation.
pub mod presets {
    use super::*;
    /// Offline application scopes. No account, provider download or default action.
    pub const APPLICATIONS: &[(&str, &[&str], &[&str])] = &[
        ("airlane", &["airlane.cloud"], &["AirLane", "AirLane.exe"]),
        (
            "openai",
            &[
                "openai.com",
                "chatgpt.com",
                "oaistatic.com",
                "oaiusercontent.com",
            ],
            &["ChatGPT", "ChatGPT.exe", "com.openai.chatgpt"],
        ),
        (
            "claude",
            &[
                "anthropic.com",
                "claude.ai",
                "claude.com",
                "claudeusercontent.com",
            ],
            &["Claude", "Claude.exe", "com.anthropic.claude"],
        ),
        (
            "github",
            &[
                "github.com",
                "githubassets.com",
                "githubusercontent.com",
                "githubcopilot.com",
                "ghcr.io",
            ],
            &["GitHubDesktop.exe", "GitHub Desktop"],
        ),
        (
            "telegram",
            &[
                "telegram.org",
                "telegram.me",
                "t.me",
                "telegra.ph",
                "telegram-cdn.org",
            ],
            &["Telegram.exe", "Telegram", "org.telegram.messenger"],
        ),
        (
            "discord",
            &[
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "discord.media",
            ],
            &["Discord.exe", "Discord", "com.discord"],
        ),
        (
            "steam",
            &[
                "steampowered.com",
                "steamcommunity.com",
                "steamstatic.com",
                "steamcontent.com",
                "steamserver.net",
            ],
            &["steam", "steam.exe", "steamwebhelper.exe"],
        ),
        (
            "youtube",
            &[
                "youtube.com",
                "youtu.be",
                "ytimg.com",
                "googlevideo.com",
                "youtube-nocookie.com",
            ],
            &["com.google.android.youtube"],
        ),
        (
            "netflix",
            &[
                "netflix.com",
                "netflix.net",
                "nflxvideo.net",
                "nflximg.net",
                "nflxso.net",
                "nflxext.com",
            ],
            &["com.netflix.mediaclient"],
        ),
        (
            "spotify",
            &["spotify.com", "scdn.co", "spotifycdn.com", "spotifycdn.net"],
            &["Spotify", "Spotify.exe", "com.spotify.music"],
        ),
    ];
    pub const DNS: &[(&str, &str)] = &[
        ("Cloudflare", "tls://1.1.1.1:853#cloudflare-dns.com"),
        ("Google", "tls://8.8.8.8:853#dns.google"),
        ("Quad9", "tls://9.9.9.9:853#dns.quad9.net"),
        ("AliDNS", "tls://223.5.5.5:853#dns.alidns.com"),
        ("DNSPod", "tls://1.12.12.12:853#dot.pub"),
    ];
    pub const RULES: &[(&str, &str, RuleProviderBehavior)] = &[
        (
            "ads",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.mrs",
            RuleProviderBehavior::Domain,
        ),
        (
            "private",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs",
            RuleProviderBehavior::IpCidr,
        ),
        (
            "cn-domains",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
            RuleProviderBehavior::Domain,
        ),
        (
            "cn-ip",
            "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
            RuleProviderBehavior::IpCidr,
        ),
    ];
}

/// Import counts and one-based source lines for explicit omissions and conversions.
#[derive(Default, Debug, NsonSerialize)]
pub struct ImportReport {
    pub name: Option<String>,
    pub rules: usize,
    pub hosts: usize,
    pub dns_aliases: usize,
    pub dns_policies: usize,
    /// Source lines using the caller's fixed or dynamic system DNS selection.
    pub system_dns_lines: Vec<usize>,
    /// Explicit global settings, including requests for the existing direct DNS path.
    pub use_local_host_item_for_proxy: Option<bool>,
    pub encrypted_dns_follow_outbound_mode: Option<bool>,
    /// Explicit selection of DNS address families, independent of TUN IPv6.
    pub dns_ipv6: Option<bool>,
    /// New whole-host exclusions added to the TUN Fake-IP filter.
    pub real_ip_hosts: usize,
    /// Ordered system proxy exceptions for the host's capture settings.
    pub system_proxy: Option<SystemProxyEdits>,
    pub providers: usize,
    pub skipped_sections: Vec<usize>,
    pub skipped_rules: Vec<usize>,
    /// Source lines lowered to the REJECT outbound with an explicit drop policy.
    pub adapted_rules: Vec<usize>,
    /// Malformed QX request header edits normalized with the host's consent.
    pub repaired_encoding_lines: Vec<usize>,
    /// Individually approved syntax repairs, in source order.
    pub repaired_syntax_lines: Vec<usize>,
    /// Number of imported top-level routes resolved by an explicit host mapping.
    pub mapped_rules: usize,
    /// Remote filter rows assigned to the selected Quantumult X force-policy.
    pub forced_rules: usize,
    /// Non-HTTP declarations require a separate explicit local binding.
    pub tasks: Option<TaskManifest>,
}

/// A single ordered batch. Use a fresh batch per copy. An error discards the batch.
#[derive(Default)]
pub struct ProfileEdits {
    rules: Vec<RuleConfig>,
    hosts: hosts::Mappings,
    providers: Vec<RuleProviderConfig>,
    dns: Option<&'static str>,
    report: ImportReport,
}

/// Optional omissions for mixed modules. The default requires every line.
#[derive(Clone, Copy, Debug, Default)]
pub struct ModuleImportOptions {
    pub skip_general: bool,
    /// Omit only quoted empty jq programs, reporting each in `skipped_rules`.
    pub skip_empty_jq: bool,
    /// Repair the single-capture QX Accept-Encoding spelling in the HTTP copy.
    pub repair_qx_encoding: bool,
}

// Keep the original `skip_general` argument accepted by Rust callers.
impl From<bool> for ModuleImportOptions {
    fn from(skip_general: bool) -> Self {
        Self {
            skip_general,
            ..Self::default()
        }
    }
}

impl ProfileEdits {
    /// Compile a mixed module without installing it. API callers must explicitly
    /// bind the returned HTTP component on an authorized inspection listener.
    pub fn parse_module(
        text: &str,
        arguments: &HashMap<String, String>,
    ) -> Result<(Self, Option<HttpModule>)> {
        Self::parse_module_with_options(text, arguments, ModuleImportOptions::default())
    }

    /// Each requested omission is reported. MITM scope always remains mandatory.
    /// A boolean argument controls only `[General]` for backwards compatibility.
    pub fn parse_module_with_options(
        text: &str,
        arguments: &HashMap<String, String>,
        options: impl Into<ModuleImportOptions>,
    ) -> Result<(Self, Option<HttpModule>)> {
        Self::parse_module_with_system_dns(text, arguments, options, &[])
    }

    /// Supply the platform's physical-network DNS servers for enhanced-mode
    /// `server:system` and `server:syslib`. The resulting copy is a snapshot.
    /// Refresh it on network changes. `force-syslib` cannot use a snapshot.
    pub fn parse_module_with_system_dns(
        text: &str,
        arguments: &HashMap<String, String>,
        options: impl Into<ModuleImportOptions>,
        system_dns: &[std::net::SocketAddr],
    ) -> Result<(Self, Option<HttpModule>)> {
        Self::parse_module_with_repairs(text, arguments, options, system_dns, &Default::default())
    }

    /// Apply only the specified repair on each one-based source line. Reject
    /// stale instructions, including those pointing to comments or omitted sections.
    pub fn parse_module_with_repairs(
        text: &str,
        arguments: &HashMap<String, String>,
        options: impl Into<ModuleImportOptions>,
        system_dns: &[std::net::SocketAddr],
        repairs: &std::collections::BTreeMap<usize, ModuleRepair>,
    ) -> Result<(Self, Option<HttpModule>)> {
        let mut edits = Self::default();
        edits.hosts.set_system_dns(system_dns)?;
        edits.compile_module(text, arguments, options.into(), repairs)
    }

    /// Bind system selectors to the physical DNS addresses supplied by the
    /// host at runtime. The copy stores no addresses from the current network.
    pub fn parse_module_with_physical_dns(
        text: &str,
        arguments: &HashMap<String, String>,
        options: impl Into<ModuleImportOptions>,
        repairs: &std::collections::BTreeMap<usize, ModuleRepair>,
    ) -> Result<(Self, Option<HttpModule>)> {
        let mut edits = Self::default();
        edits.hosts.physical_dns = true;
        edits.compile_module(text, arguments, options.into(), repairs)
    }

    fn compile_module(
        mut self,
        text: &str,
        arguments: &HashMap<String, String>,
        options: ModuleImportOptions,
        repairs: &std::collections::BTreeMap<usize, ModuleRepair>,
    ) -> Result<(Self, Option<HttpModule>)> {
        if repairs.len() > 32 || repairs.contains_key(&0) {
            return Err(invalid(
                "syntax_repairs",
                "expected up to 32 one-based source lines",
            ));
        }
        let text = http_module::expand_arguments(text, arguments)?;
        if text.contains('\0') {
            return Err(invalid("module", "invalid document"));
        }
        let mut http = http_module::Builder::default();
        self.module(
            text.trim_start_matches('\u{feff}'),
            false,
            Some(&mut http),
            options,
            repairs,
        )?;
        let compiled = http.finish()?;
        if self.hosts.has_system_dns() && self.report.system_dns_lines.is_empty() {
            return Err(invalid("system_dns", "unused system DNS servers"));
        }
        if self.rules.is_empty()
            && self.hosts.is_empty()
            && compiled.is_none()
            && self.report.tasks.is_none()
            && self.report.system_proxy.is_none()
        {
            return Err(invalid("module", "empty module"));
        }
        Ok((self, compiled))
    }

    pub fn from_file(
        path: impl AsRef<Path>,
        target: Option<&str>,
        routes_only: bool,
    ) -> Result<Self> {
        let path = path.as_ref();
        let bytes = codec::read_bounded(path)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("rules", "expected UTF-8"))?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        match ext.as_str() {
            "json" | "yaml" | "yml" | "toml" | "json5" | "hjson" | "ndjson" | "jsonl" | "csv" => {
                Self::parse_rules(text, &ext, target)
            }
            _ => Self::parse(text, target, routes_only),
        }
    }

    pub fn from_url(
        link: &str,
        target: Option<&str>,
        routes_only: bool,
        dial: &crate::common::socket::DialContext,
    ) -> Result<Self> {
        let text = resources::download(link, dial).map_err(|e| Error::config(e.to_string()))?;
        Self::parse(&text, target, routes_only)
    }

    pub(crate) fn has_non_http_edits(&self) -> bool {
        !self.rules.is_empty()
            || !self.hosts.is_empty()
            || self.report.tasks.is_some()
            || self.report.system_proxy.is_some()
    }

    /// A selected QX filter contains only flat routing predicates. The
    /// optional default fills missing policies. An explicit force-policy
    /// replaces every action in this resource, including direct and reject.
    pub fn parse_qx_filter(
        text: &str,
        target: Option<&str>,
        force_policy: Option<&str>,
    ) -> Result<Self> {
        if text.len() > Config::MAX_PROFILE_BYTES
            || text.contains('\0')
            || (target.is_some() && force_policy.is_some())
        {
            return Err(invalid(
                "filter_remote",
                "invalid filter input or competing policy choices",
            ));
        }
        let target = target.map(|t| route::qx_target(t, "target")).transpose()?;
        let force_policy = force_policy
            .map(|t| route::qx_target(t, "force-policy"))
            .transpose()?;
        let mut batch = Self::default();
        let mut predicates = rule_compiler::PredicateValidator::default();
        let aliases = Map::new();
        let mut left = Config::MAX_PROFILE_BYTES;
        let mut globs = 0;
        for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = raw.trim();
            if comment(line) {
                continue;
            }
            let path = format!("filter_remote line {}", i + 1);
            let (condition, original, no_resolve) =
                route::qx_filter(route::inline_comment(line), &path)?;
            let selected = force_policy
                .or(original)
                .or(target)
                .ok_or_else(|| invalid(&path, "missing filter policy"))?;
            let mut rule = rules::condition(condition, selected, &path, 0, &aliases)?;
            route::qx_domain(&mut rule, &path)?;
            if matches!(
                rule.rule_type,
                RuleType::DomainRegex | RuleType::DomainWildcard
            ) {
                globs += 1;
                if globs > crate::rule_index::MAX_RULE_SET_REGEXES {
                    return Err(invalid(&path, "too many wildcard filters"));
                }
            }
            left = left
                .checked_sub(selected.len() + rule.payload.len())
                .ok_or_else(|| invalid(&path, "expanded filter exceeds document budget"))?;
            rule.no_resolve = no_resolve;
            rules::validate(&rule, &path, 0, None, &mut predicates)?;
            batch.push(rule)?;
        }
        if batch.rules.is_empty() {
            return Err(invalid("filter_remote", "empty filter"));
        }
        if force_policy.is_some() {
            batch.report.forced_rules = batch.rules.len();
        }
        Ok(batch)
    }

    /// `target` is used for condition-only lists, never to replace an explicit action.
    /// `routes_only` opts into skipping unsupported module sections and predicates.
    pub fn parse(text: &str, target: Option<&str>, routes_only: bool) -> Result<Self> {
        if let Some(target) = target {
            check_target(target, "target")?;
        }
        if text.len() > Config::MAX_PROFILE_BYTES || text.contains('\0') {
            return Err(invalid("rules", "invalid or oversized document"));
        }
        let text = text.trim_start_matches('\u{feff}');
        let first = text
            .lines()
            .map(str::trim)
            .find(|s| !comment(s))
            .ok_or_else(|| invalid("rules", "empty document"))?;
        let mut batch = Self::default();
        let toml = toml_rule_list(first);
        if first
            .split_once('=')
            .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("name"))
            || (first.starts_with('[')
                && first.ends_with(']')
                && first[1..first.len() - 1]
                    .trim()
                    .starts_with(|c: char| c.is_ascii_alphabetic())
                && !first.contains([',', '\'', '"', '{', '.']))
        {
            batch.module(
                text,
                routes_only,
                None,
                ModuleImportOptions::default(),
                &Default::default(),
            )?;
        } else if toml
            || first.starts_with(['{', '[', '-'])
            || first
                .split_once(':')
                .is_some_and(|(key, _)| matches!(key.trim(), "rules" | "payload"))
        {
            let doc = if toml {
                codec::toml(text)?
            } else if text
                .trim_start()
                .strip_prefix('[')
                .is_some_and(|s| s.trim_start().starts_with(['"', '{', ']']))
            {
                codec::json(text)?
            } else {
                codec::profile_text(text)?
            };
            batch.document(doc, target)?;
        } else {
            for (i, line) in text.lines().enumerate() {
                let line = line.trim();
                if !comment(line) {
                    let (line, adapted) = route::normalize(line);
                    if adapted {
                        batch.report.adapted_rules.push(i + 1);
                    }
                    batch.push(parse_line(&line, target, &format!("line {}", i + 1))?)?;
                }
            }
        }
        if batch.rules.is_empty() && batch.hosts.is_empty() {
            return Err(invalid("rules", "no compatible rules or hosts"));
        }
        Ok(batch)
    }

    fn push(&mut self, rule: RuleConfig) -> Result<()> {
        if self.rules.len() >= MAX_RULES {
            return Err(invalid("rules", "too many entries"));
        }
        self.rules.push(rule);
        Ok(())
    }

    fn module(
        &mut self,
        text: &str,
        routes_only: bool,
        mut http: Option<&mut http_module::Builder>,
        options: ModuleImportOptions,
        repairs: &std::collections::BTreeMap<usize, ModuleRepair>,
    ) -> Result<()> {
        enum Section {
            Rules,
            Hosts,
            QxDns,
            General,
            Panel,
            Http(String),
            Skip,
        }
        let mut section = if http.is_some() {
            Section::Http(String::new())
        } else {
            Section::Skip
        };
        let mut preamble = true;
        let mut priority = Vec::new();
        let mut tasks = TaskManifest::default();
        let mut predicates = rule_compiler::PredicateValidator::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            let number = i + 1;
            if let Some((key, name)) = line.split_once('=')
                && (key.trim_end().eq_ignore_ascii_case("#!name")
                    || preamble && key.trim_end().eq_ignore_ascii_case("name"))
            {
                self.report.name = Some(name.trim().to_owned());
                continue;
            }
            if line.starts_with("#!PROFILE-VERSION-REQUIRED") && http.is_some() {
                if !matches!(&section, Section::Http(name) if name == "script")
                    || !tasks.push(false, line, number)?
                {
                    return Err(invalid(
                        &format!("module line {number}"),
                        "unsupported version requirement",
                    ));
                }
                continue;
            }
            if comment(line) {
                continue;
            }
            let path = format!("module line {number}");
            if self.rules.len()
                + priority.len()
                + self.hosts.len()
                + self.report.skipped_sections.len()
                + self.report.skipped_rules.len()
                >= MAX_RULES
            {
                return Err(invalid(&path, "too many module entries"));
            }
            if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                preamble = false;
                section = match header.trim().to_ascii_lowercase().as_str() {
                    "rule" | "rules" | "filter_local" => Section::Rules,
                    "host" | "hosts" if !routes_only => Section::Hosts,
                    "dns" if !routes_only => Section::QxDns,
                    "panel" if http.is_some() => Section::Panel,
                    name if http.is_some() && http_module::Builder::section(name) => {
                        Section::Http(name.into())
                    }
                    name if routes_only || (options.skip_general && name == "general") => {
                        self.report.skipped_sections.push(number);
                        Section::Skip
                    }
                    "general" => Section::General,
                    _ => return Err(invalid(&path, "unsupported module section")),
                };
                continue;
            }
            if preamble && http.is_none() {
                return Err(invalid(&path, "expected a module section"));
            }
            // Standalone Quantumult X resources can interleave local filters
            // with hostname and URL lines. Never reinterpret a sectioned rule.
            let spaced = if preamble && (line.starts_with("DOMAIN") || line.starts_with("IP-CIDR"))
            {
                route::spaced_filter(line)
            } else {
                None
            };
            let line = spaced.as_deref().unwrap_or(line);
            let bare_filter = spaced.is_some()
                || preamble
                    && line.split_once(',').is_some_and(|(kind, _)| {
                        matches!(
                            kind.trim().to_ascii_lowercase().as_str(),
                            "host"
                                | "host-suffix"
                                | "host-wildcard"
                                | "host-keyword"
                                | "ip-cidr"
                                | "ip6-cidr"
                                | "geoip"
                                | "ip-asn"
                                | "user-agent"
                                | "final"
                        )
                    });
            let active = if bare_filter {
                &Section::Rules
            } else {
                &section
            };
            let repaired;
            let line = if let Some(repair) = repairs.get(&number) {
                let Section::Http(name) = active else {
                    return Err(invalid(&path, "unexpected syntax repair"));
                };
                repaired = repair
                    .apply(name, line)
                    .ok_or_else(|| invalid(&path, "syntax repair does not match"))?;
                self.report.repaired_syntax_lines.push(number);
                repaired.as_str()
            } else {
                line
            };
            match active {
                Section::Panel => {
                    tasks.push(true, line, number)?;
                }
                Section::Http(name) if name == "script" && tasks.push(false, line, number)? => (),
                Section::Http(name)
                    if options.skip_empty_jq && http_module::Builder::empty_jq(name, line) =>
                {
                    if self.report.skipped_rules.len() >= 32 {
                        return Err(invalid(&path, "too many empty jq programs"));
                    }
                    self.report.skipped_rules.push(number);
                }
                Section::Http(name) => {
                    let builder = http
                        .as_deref_mut()
                        .ok_or_else(|| invalid(&path, "HTTP module disabled"))?;
                    if options.repair_qx_encoding
                        && let Some(repaired) = http_module::Builder::repair_qx_encoding(name, line)
                    {
                        if self.report.repaired_encoding_lines.len() >= 32 {
                            return Err(invalid(&path, "too many QX encoding repairs"));
                        }
                        builder.push(name, &repaired, number)?;
                        self.report.repaired_encoding_lines.push(number);
                    } else {
                        builder.push(name, line, number)?;
                    }
                }
                Section::Skip => (),
                Section::General => {
                    let line = route::inline_comment(line);
                    if http.is_some()
                        && let Some((name, value)) = line.split_once('=')
                        && name.trim().eq_ignore_ascii_case("skip-proxy")
                    {
                        self.report
                            .system_proxy
                            .get_or_insert_default()
                            .push(value.trim(), &path)?;
                    } else if let Some(builder) = http.as_deref_mut()
                        && line.split_once('=').is_some_and(|(name, _)| {
                            name.trim().eq_ignore_ascii_case("force-http-engine-hosts")
                        })
                    {
                        builder.push("general", line, number)?;
                    } else {
                        self.hosts.general(line, &path)?;
                    }
                }
                Section::Hosts | Section::QxDns => {
                    let line = route::inline_comment(line);
                    let system = if matches!(active, Section::QxDns) {
                        self.hosts.qx_dns(line, &path, number)?
                    } else {
                        self.hosts.insert(line, &path)?
                    };
                    if system {
                        self.report.system_dns_lines.push(number);
                    }
                }
                Section::Rules => {
                    let (line, adapted) = route::normalize(line);
                    let parsed = self.module_rule(&line, &path, &mut predicates);
                    match parsed {
                        Ok(rule) => {
                            if adapted {
                                self.report.adapted_rules.push(number);
                            }
                            if rule.pre_matching {
                                priority.push(rule);
                            } else {
                                self.push(rule)?;
                            }
                        }
                        Err(_) if routes_only => self.report.skipped_rules.push(number),
                        Err(err) => return Err(err),
                    }
                }
            }
        }
        if repairs.len() != self.report.repaired_syntax_lines.len() {
            return Err(invalid("syntax_repairs", "unused syntax repair"));
        }
        self.hosts.finish_qx(&mut self.report)?;
        self.report.tasks = tasks.finish()?;
        self.rules.splice(..0, priority);
        Ok(())
    }

    fn module_rule(
        &mut self,
        line: &str,
        path: &str,
        predicates: &mut rule_compiler::PredicateValidator,
    ) -> Result<RuleConfig> {
        let (kind, rest) = line
            .split_once(',')
            .ok_or_else(|| invalid(path, "expected a route"))?;
        if line.contains("{{")
            || line.contains("${")
            || line.contains("%APPEND%")
            || line.contains("%INSERT%")
        {
            return Err(invalid(path, "unresolved module argument"));
        }
        let domain_set = kind.trim().eq_ignore_ascii_case("domain-set");
        let mut rule = if domain_set {
            parse_line(&format!("RULE-SET,{rest}"), None, path)?
        } else {
            parse_line(line, None, path)?
        };
        check_target(&rule.outbound, path)?;
        let action = rule.outbound.to_ascii_uppercase();
        if matches!(action.as_str(), "REJECT" | "DIRECT") {
            rule.outbound = action.clone();
        }
        if action.starts_with("REJECT-")
            || matches!(
                action.as_str(),
                "REJECT_DROP"
                    | "NO-RESOLVE"
                    | "EXTENDED-MATCHING"
                    | "PRE-MATCHING"
                    | "PASS"
                    | "DROP"
                    | "REJECT_TINYGIF"
                    | "REJECT_DICT"
                    | "REJECT_ARRAY"
            )
        {
            return Err(invalid(path, "unsupported module action or modifier"));
        }
        rules::validate(&rule, path, 0, None, predicates)?;
        if rule.rule_type == RuleType::RuleSet && rule.payload.contains("://") {
            let url = resource_url(&rule.payload)
                .map_err(|_| invalid(path, "invalid rule provider URL"))?;
            let behavior = if domain_set {
                RuleProviderBehavior::Domain
            } else {
                RuleProviderBehavior::Classical
            };
            // Index-based names collide as soon as a second module is installed.
            let digest = crate::crypto::hash::Sha256::digest(url.as_bytes());
            let kind = if domain_set { "domain" } else { "classical" };
            let name = format!(
                "module-{kind}-{}",
                crate::crypto::codec::hex_encode(&digest[..12])
            );
            rule.payload = self.provider(name, url, behavior, Format::Text)?;
        }
        Ok(rule)
    }

    fn provider(
        &mut self,
        name: String,
        url: String,
        behavior: RuleProviderBehavior,
        format: Format,
    ) -> Result<String> {
        if let Some(provider) = self.providers.iter().find(|p| {
            p.url.as_ref() == Some(&url) && p.behavior == behavior && p.format == Some(format)
        }) {
            return Ok(provider.name.clone());
        }
        if self.providers.len() >= MAX_PROVIDERS {
            return Err(invalid("rule-providers", "too many providers"));
        }
        self.providers.push(RuleProviderConfig {
            name: name.clone(),
            provider_type: RuleProviderType::Http,
            behavior,
            format: Some(format),
            url: Some(url),
            path: None,
            interval: 86400,
        });
        Ok(name)
    }

    pub fn dns_preset(&mut self, name: &str) -> Result<()> {
        self.dns = Some(
            presets::DNS
                .iter()
                .find(|(id, _)| *id == name)
                .ok_or_else(|| invalid("dns", "unknown preset"))?
                .1,
        );
        Ok(())
    }

    pub fn rule_preset(&mut self, name: &str, target: &str) -> Result<()> {
        check_target(target, "target")?;
        if let Some(&(_, domains, apps)) =
            presets::APPLICATIONS.iter().find(|(id, _, _)| *id == name)
        {
            if self.rules.len() + domains.len() + apps.len() > MAX_RULES {
                return Err(invalid("rules", "too many entries"));
            }
            for (kind, values) in [
                (RuleType::DomainSuffix, domains),
                (RuleType::ProcessName, apps),
            ] {
                for &value in values {
                    self.push(list_rule(kind, value.into(), target))?;
                }
            }
            return Ok(());
        }
        let &(_, url, behavior) = presets::RULES
            .iter()
            .find(|(id, _, _)| *id == name)
            .ok_or_else(|| invalid("rules", "unknown preset"))?;
        let payload = self.provider(
            format!("corduit-{name}"),
            url.to_owned(),
            behavior,
            Format::Mrs,
        )?;
        self.push(list_rule(RuleType::RuleSet, payload, target))
    }

    /// Resolve missing policy names in this batch against real outbounds in
    /// the destination profile. Existing routes, providers and tables are never
    /// renamed. Every mapping must be used and must resolve in a single step.
    pub fn apply_with_outbound_map(
        mut self,
        profile: ImportedConfig,
        mappings: &HashMap<String, String>,
    ) -> Result<(ImportedConfig, ImportReport)> {
        if self.report.forced_rules != 0 && !mappings.is_empty() {
            return Err(invalid(
                "outbound_map",
                "cannot remap a forced filter policy",
            ));
        }
        self.report.mapped_rules = route::map_missing(&mut self.rules, &profile.config, mappings)?;
        self.apply(profile)
    }

    /// Prepend in source order, preserving previous providers, sub-tables and final action.
    pub fn apply(mut self, mut profile: ImportedConfig) -> Result<(ImportedConfig, ImportReport)> {
        self.report.rules = self.rules.len();
        // Reapplying a preset or module may reuse an identical declaration.
        // Never retarget a pre-existing rule to a different resource.
        let existing: HashMap<_, _> = profile
            .rule_providers
            .iter()
            .map(|p| (&p.name, p))
            .collect();
        for new in &self.providers {
            if let Some(old) = existing.get(&new.name)
                && (old.url != new.url || old.behavior != new.behavior || old.format != new.format)
            {
                return Err(invalid("rule-providers", "conflicting provider name"));
            }
        }
        self.providers.retain(|p| !existing.contains_key(&p.name));
        self.report.providers = self.providers.len();
        let dns = &mut profile.config.dns;
        if let Some(upstream) = self.dns {
            dns.nameservers = vec![upstream.to_owned()];
            dns.concurrent_encrypted_dns = false;
        }
        self.hosts.apply(dns, &mut self.report)?;
        profile.rule_providers.extend(self.providers);
        profile.config.rules.splice(..0, self.rules);
        profile.check_portable_endpoints()?;
        profile.validate()?;
        Ok((profile, self.report))
    }
}

// Select the same checked TOML decoder as full profiles. An invalid list must
// never fall back to a plain-text rule or a module with omitted sections.
fn toml_rule_list(line: &str) -> bool {
    let line = line.split('#').next().unwrap_or_default().trim();
    let key = line
        .strip_prefix("[[")
        .and_then(|s| s.strip_suffix("]]"))
        .or_else(|| line.split_once('=').map(|(key, _)| key));
    key.is_some_and(|s| {
        matches!(
            s.trim(),
            "rules" | "payload" | "\"rules\"" | "\"payload\"" | "'rules'" | "'payload'"
        )
    })
}

fn comment(line: &str) -> bool {
    line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//")
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn check_target(target: &str, path: &str) -> Result<()> {
    if target.is_empty()
        || target.len() > 255
        || target.trim() != target
        || target.contains([',', '(', ')'])
        || target.contains(char::is_control)
    {
        return Err(invalid(path, "invalid list target"));
    }
    Ok(())
}

fn parse_line(line: &str, target: Option<&str>, path: &str) -> Result<RuleConfig> {
    let aliases = Map::new();
    let Some(target) = target else {
        return rules::parse(line, path, &aliases);
    };
    if line.contains(',') {
        if let Some((body, modifier)) = line.rsplit_once(',')
            && modifier.trim().eq_ignore_ascii_case("no-resolve")
            && body.matches(',').count() == 1
        {
            let mut rule = rules::condition(body.trim(), target, path, 0, &aliases)?;
            rule.no_resolve = true;
            return Ok(rule);
        }
        return rules::parse(line, path, &aliases)
            .or_else(|_| rules::condition(line, target, path, 0, &aliases));
    }
    let (rule_type, payload) = if let Ok(ip) = line.parse::<std::net::IpAddr>() {
        (RuleType::IpCidr, ipnet::IpNet::from(ip).to_string())
    } else if line.parse::<ipnet::IpNet>().is_ok() {
        (RuleType::IpCidr, line.to_owned())
    } else {
        let suffix = line.strip_prefix("+.").or_else(|| line.strip_prefix('.'));
        let name = suffix.unwrap_or(line);
        let name = name.strip_suffix('.').unwrap_or(name);
        if !valid_domain(name) {
            return Err(invalid(path, "invalid domain or CIDR"));
        }
        (
            if suffix.is_some() {
                RuleType::DomainSuffix
            } else {
                RuleType::Domain
            },
            name.to_owned(),
        )
    };
    Ok(list_rule(rule_type, payload, target))
}

fn list_rule(rule_type: RuleType, payload: String, target: &str) -> RuleConfig {
    let reject_drop = rules::drop_policy(target);
    RuleConfig {
        rule_type,
        payload,
        outbound: if reject_drop.is_some() {
            "REJECT"
        } else {
            target
        }
        .into(),
        reject_drop,
        ..Default::default()
    }
}
