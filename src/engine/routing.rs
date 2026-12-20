use crate::dns::bogon::{BogonType, classify_bogon};
use crate::dns::pattern::is_local_hostname;
use crate::engine::config::{Config, Mode, RuleConfig, RuleType};
use crate::engine::error::{Error, Result};
use crate::engine::geoip::{CountryMatcher, GeoIpManager, is_non_routable};
use crate::engine::rule_provider::{RuleProviderConfig, RuleProviderManager, RuleProviders};
use ipnet::IpNet;
use parking_lot::RwLock;
use regex::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

mod wasm;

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

pub fn set_runtime_proxy_mode(mode: i32) {
    let normalized = match mode {
        proxy_mode::CONFIG | proxy_mode::GLOBAL | proxy_mode::DIRECT | proxy_mode::RULE => mode,
        // Unknown values fall back to the configured mode instead of
        // poisoning the engine with an unhandled state.
        _ => proxy_mode::CONFIG,
    };
    tracing::info!("Setting runtime proxy mode to {}", normalized);
    RUNTIME_PROXY_MODE.store(normalized, Ordering::SeqCst);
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

pub struct Router {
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

/// Nesting limit for `and` / `or` / `not` rules. A cycle is impossible in a
/// tree, but a deeply nested config would otherwise recurse until the stack
/// gives out during compilation.
const MAX_RULE_DEPTH: usize = 8;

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

#[derive(Debug)]
struct CompiledRule {
    rule_type: RuleType,
    /// Canonical pattern. Domain and process patterns are lowercased once at
    /// compile time so matching never allocates or re-parses.
    pattern: String,
    outbound: String,
    regex: Option<Box<Regex>>,
    predicate: Option<wasm::Program>,
    /// Pre-parsed CIDR for `IpCidr` / `SrcIpCidr` rules.
    ipnet: Option<IpNet>,
    /// Pre-parsed inclusive port ranges for `SrcPort` / `DstPort` rules.
    port_ranges: Vec<(u16, u16)>,
    /// Required transport for a `Network` rule.
    network: Option<Network>,
    /// `no-resolve`: never compare against an address the router resolved.
    no_resolve: bool,
    /// Children of `and` / `or` / `not`.
    children: Vec<CompiledRule>,
    /// Connections this rule has decided since it was compiled.
    hits: AtomicU64,
}

/// Rules and their index swap together under one lock on profile reload.
/// Keep original positions: a suffix rule must never leapfrog an earlier
/// regex, IP or process rule just because it can be indexed.
struct RuleTable {
    rules: Vec<CompiledRule>,
    exact: HashMap<String, Vec<usize>>,
    suffix: HashMap<String, Vec<usize>>,
    literal_networks: HashMap<IpNet, usize>,
    prefix_lengths: [Vec<u8>; 2],
    residual: Vec<usize>,
    uses_domain: bool,
}

impl From<Vec<CompiledRule>> for RuleTable {
    fn from(rules: Vec<CompiledRule>) -> Self {
        let mut table = Self {
            uses_domain: rules.iter().any(CompiledRule::uses_domain),
            rules,
            exact: HashMap::new(),
            suffix: HashMap::new(),
            literal_networks: HashMap::new(),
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
                // Only literal-only rules can be removed from the lazy DNS
                // path. Identical networks always have the same predicate.
                RuleType::IpCidr if rule.no_resolve => {
                    if let Some(network) = rule.ipnet {
                        let lengths =
                            &mut table.prefix_lengths[usize::from(network.addr().is_ipv6())];
                        if !lengths.contains(&network.prefix_len()) {
                            lengths.push(network.prefix_len());
                        }
                        table
                            .literal_networks
                            .entry(network.trunc())
                            .or_insert(position);
                    }
                }
                _ => {
                    table.residual.push(position);
                }
            }
        }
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
    fn candidates(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
    ) -> impl Iterator<Item = usize> + '_ {
        let mut indexed = Vec::new();
        if let Some(ip) = dst_ip {
            // Profile order decides between overlapping prefixes. The first
            // matching literal rule also dominates all later literal matches.
            let lengths = &self.prefix_lengths[usize::from(ip.is_ipv6())];
            if let Some(&first) = lengths
                .iter()
                .filter_map(|&length| {
                    let key = IpNet::new(ip, length).ok()?.trunc();
                    self.literal_networks.get(&key)
                })
                .min()
            {
                indexed.push(first);
            }
        }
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
                indexed.extend_from_slice(exact);
            }
            let mut tail = normalized;
            loop {
                if let Some(suffix) = self.suffix.get(tail) {
                    indexed.extend_from_slice(suffix);
                }
                let Some((_, rest)) = tail.split_once('.') else {
                    break;
                };
                tail = rest;
            }
        }
        indexed.sort_unstable();
        // Both streams are in profile order. Stop reading either stream as soon
        // as the router accepts a rule, even with a large inline CIDR list.
        let mut indexed = indexed.into_iter().peekable();
        let mut residual = self.residual.iter().copied().peekable();
        std::iter::from_fn(move || match (indexed.peek(), residual.peek()) {
            (Some(a), Some(b)) if a < b => indexed.next(),
            (_, Some(_)) => residual.next(),
            _ => indexed.next(),
        })
    }
}

impl CompiledRule {
    fn uses_domain(&self) -> bool {
        match self.rule_type {
            RuleType::Domain
            | RuleType::DomainSuffix
            | RuleType::DomainKeyword
            | RuleType::DomainRegex
            | RuleType::Geosite
            | RuleType::RuleSet => true,
            RuleType::And | RuleType::Or | RuleType::Not => {
                self.children.iter().any(Self::uses_domain)
            }
            _ => false,
        }
    }

    /// Whether this rule, or a nested one, can only be decided once the
    /// destination address is known.
    ///
    /// Covers the rules whose need is knowable from the compiled form alone.
    /// A rule set's need depends on what its provider holds, which is why
    /// [`Router::wants_dst_ip`] is the entry point that callers use.
    fn wants_dst_ip_without_provider(&self) -> bool {
        if self.no_resolve {
            return false;
        }
        match self.rule_type {
            RuleType::IpCidr | RuleType::Geoip => true,
            RuleType::RuleSet | RuleType::Geosite => false,
            RuleType::And | RuleType::Or | RuleType::Not => self
                .children
                .iter()
                .any(Self::wants_dst_ip_without_provider),
            _ => false,
        }
    }

    fn matches_port(&self, port: u16) -> bool {
        self.port_ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }

    /// A rule with every optional field empty, for tests that only care about
    /// the type and the pattern.
    #[cfg(test)]
    fn blank() -> Self {
        Self {
            rule_type: RuleType::Match,
            pattern: String::new(),
            outbound: String::new(),
            regex: None,
            predicate: None,
            ipnet: None,
            port_ranges: Vec::new(),
            network: None,
            no_resolve: false,
            children: Vec::new(),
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
    resolved: &'a [IpAddr],
    dst_port: Option<u16>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    network: Network,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    inbound: InboundContext<'a>,
}

impl MatchContext<'_> {
    /// The subset of this context that a rule set matches against.
    ///
    /// `no_resolve` travels with the rule rather than with the context: two
    /// rule-set rules can reference the same resolved answer with different
    /// intents, and the entry a set holds is the only thing that decides which
    /// addresses it may see.
    fn rule_input(&self, no_resolve: bool) -> crate::engine::rule_provider::RuleMatchInput<'_> {
        crate::engine::rule_provider::RuleMatchInput {
            domain: self.domain,
            dst_ip: self.dst_ip,
            resolved: self.resolved,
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
    /// A literal destination address always counts; an address the router had
    /// to resolve only counts when the rule did not ask for `no-resolve`.
    fn dst_candidates(&self, no_resolve: bool) -> impl Iterator<Item = IpAddr> + '_ {
        let resolved: &[IpAddr] = if no_resolve { &[] } else { self.resolved };
        self.dst_ip.into_iter().chain(resolved.iter().copied())
    }
}

impl Router {
    /// Whether this rule, or a nested one, can only be decided once the
    /// destination address is known.
    ///
    /// The router resolves a domain at most once per request, and only when
    /// this returns `true` somewhere in the rule list — a configuration whose
    /// IP rules are all `no-resolve` never pays for a lookup, and nor does one
    /// whose rule sets hold domain patterns only.
    fn wants_dst_ip(&self, rule: &CompiledRule) -> bool {
        if rule.no_resolve {
            return false;
        }
        match rule.rule_type {
            RuleType::Geosite => false,
            RuleType::RuleSet => self
                .rule_provider_manager
                .carries_dst_ip_entries(&rule.pattern),
            RuleType::And | RuleType::Or | RuleType::Not => {
                rule.children.iter().any(|child| self.wants_dst_ip(child))
            }
            _ => rule.wants_dst_ip_without_provider(),
        }
    }

    pub fn new(config: Arc<RwLock<Config>>) -> Result<Self> {
        Self::new_with_providers(config, runtime_rule_providers())
    }

    pub(crate) fn new_with_providers(
        config: Arc<RwLock<Config>>,
        provider_configs: Vec<RuleProviderConfig>,
    ) -> Result<Self> {
        let (rules, defaults) = Self::compile_config(&config.read(), &provider_configs)?;
        let geoip_manager: Arc<dyn CountryMatcher> = Arc::new(GeoIpManager::with_lazy_discovery());
        let rule_provider_manager = Arc::new(RuleProviderManager::new());
        let dns = config.read().dns.clone();
        rule_provider_manager.replace_all(rule_provider_manager.prepare(provider_configs, &dns)?);
        Ok(Self {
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
        let rules = Self::compile_rules(&config.rules)?;
        let mut configured_names = HashSet::new();
        for provider in providers {
            if !configured_names.insert(provider.name.as_str()) {
                return Err(Error::config(format!(
                    "Duplicate rule provider name '{}'",
                    provider.name
                )));
            }
        }
        Self::validate_provider_references(&rules, &configured_names)?;
        Ok((rules.into(), Self::resolve_default_outbounds(config)))
    }

    pub(crate) fn validate_resources(&self) -> Result<()> {
        self.check_categories(&self.rules.read())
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
                RuleType::Geoip => self.geoip_manager.validate_geoip(&rule.pattern)?,
                _ => (),
            }
            if !rule.children.is_empty() {
                self.check_categories(&rule.children)?;
            }
        }
        Ok(())
    }

    fn validate_provider_references(rules: &[CompiledRule], names: &HashSet<&str>) -> Result<()> {
        for rule in rules {
            if rule.rule_type == RuleType::RuleSet && !names.contains(rule.pattern.as_str()) {
                return Err(Error::config(format!(
                    "Rule references missing provider '{}'",
                    rule.pattern
                )));
            }
            Self::validate_provider_references(&rule.children, names)?;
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

    /// Decide which outbound serves one connection attempt.
    pub fn route(&self, request: &RouteRequest<'_>) -> RouteDecision {
        self.route_with_hint(request, None)
    }

    pub(crate) fn should_sniff(&self, ip: IpAddr) -> bool {
        !is_local_address(ip)
            && self.effective_mode() == Mode::Rule
            && self.rules.read().uses_domain
    }

    /// A hostname observed on a literal-address flow can inform domain rules.
    /// Address rules and automatic bypass still use the actual destination.
    pub(crate) fn route_with_hint(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
    ) -> RouteDecision {
        let started = Instant::now();
        let (outbound, rule_index, rule_type) = self.decide(request, hint);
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

    fn effective_mode(&self) -> Mode {
        match get_runtime_proxy_mode() {
            proxy_mode::GLOBAL => Mode::Global,
            proxy_mode::DIRECT => Mode::Direct,
            proxy_mode::RULE => Mode::Rule,
            _ => self.config.read().general.mode,
        }
    }

    fn decide(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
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
        let mut resolved = Vec::new();
        let mut resolution_attempted = request.dst_ip.is_some() || rules.is_empty();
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

            let addresses = if request.dst_ip.is_some() {
                request.dst_ip.as_slice()
            } else {
                resolved = Self::resolve_destination_ips(request.domain, None);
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

        for index in rules.candidates(domain, request.dst_ip) {
            let rule = &rules[index];
            if !resolution_attempted && request.dst_ip.is_none() && self.wants_dst_ip(rule) {
                resolved = Self::resolve_destination_ips(request.domain, None);
                resolution_attempted = true;
            }

            let context = MatchContext {
                mode: effective_mode,
                domain,
                dst_ip: request.dst_ip,
                resolved: &resolved,
                dst_port: request.dst_port,
                src_ip: request.src_ip,
                src_port: request.src_port,
                network: request.network,
                process_name: request.process_name,
                process_path: request.process_path,
                inbound: request.inbound,
            };

            if self.matches_rule_with(rule, &context) {
                if local {
                    let defaults = self.defaults.read();
                    if !defaults.direct_or_reject.contains(&rule.outbound) {
                        tracing::debug!(outbound = %defaults.direct, "Local destination route");
                        return (defaults.direct.clone(), None, None);
                    }
                }
                rule.hits.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    "Rule matched: #{} {:?} '{}' -> '{}'",
                    index,
                    rule.rule_type,
                    rule.pattern,
                    rule.outbound
                );
                return (rule.outbound.clone(), Some(index), Some(rule.rule_type));
            }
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

    fn resolve_destination_ips(domain: Option<&str>, ip: Option<IpAddr>) -> Vec<IpAddr> {
        if let Some(ip) = ip {
            return vec![ip];
        }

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
        crate::common::socket::resolve_host_all(&normalized, DNS_LOOKUP_TIMEOUT).unwrap_or_else(
            |error| {
                tracing::debug!(%error, "DNS lookup failed during routing");
                Vec::new()
            },
        )
    }

    pub fn reload(&self) -> Result<()> {
        let config = self.config.read().clone();
        let routes = self.prepare_reload(&config, runtime_rule_providers())?;
        self.install_rules(routes);
        Ok(())
    }

    pub(super) fn prepare_reload(
        &self,
        config: &Config,
        providers: Vec<RuleProviderConfig>,
    ) -> Result<PreparedRoutes> {
        let (rules, defaults) = Self::compile_config(config, &providers)?;
        self.check_categories(&rules)?;
        let providers = self.rule_provider_manager.prepare(providers, &config.dns)?;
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
        let direct = config
            .outbounds
            .iter()
            .find(|outbound| outbound.outbound_type == crate::engine::config::OutboundType::Direct)
            .map(|outbound| outbound.tag.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        let global = config
            .outbounds
            .iter()
            .find(|outbound| outbound.tag == "GLOBAL")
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
                    )
                })
            })
            .map(|outbound| outbound.tag.clone());
        let default = config
            .outbounds
            .first()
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
    fn compile_rules(rules: &[RuleConfig]) -> Result<Vec<CompiledRule>> {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut budget = wasm::Budget::default();
        for rule in rules {
            compiled.push(Self::compile_rule(rule, 0, &mut budget)?);
        }
        Ok(compiled)
    }

    /// Standalone validation has no live router. Check the same per-profile
    /// execution budget, including predicates inside logical conditions.
    pub(super) fn validate_predicates(rules: &[RuleConfig]) -> Result<()> {
        let mut budget = wasm::Budget::default();
        for rule in rules {
            if matches!(
                rule.rule_type,
                RuleType::Wasm | RuleType::And | RuleType::Or | RuleType::Not
            ) {
                Self::compile_rule(rule, 0, &mut budget)?;
            }
        }
        Ok(())
    }

    /// Decode and compile one level of nested rules.
    ///
    /// Children arrive as untyped values because `RuleConfig` cannot hold a
    /// `Vec<RuleConfig>` — see the field's own note. Check the depth before
    /// decoding each level.
    fn compile_nested_rules(
        rules: &[nextjson::Value],
        depth: usize,
        budget: &mut wasm::Budget,
    ) -> Result<Vec<CompiledRule>> {
        if depth > MAX_RULE_DEPTH {
            return Err(Error::config(format!(
                "Routing rules nest deeper than {MAX_RULE_DEPTH} levels"
            )));
        }

        let mut compiled = Vec::with_capacity(rules.len());
        for value in rules {
            let rule: RuleConfig = nextjson::from_value(value.clone())
                .map_err(|error| Error::config(format!("Invalid nested routing rule: {error}")))?;
            compiled.push(Self::compile_rule(&rule, depth, budget)?);
        }
        Ok(compiled)
    }

    fn compile_rule(
        rule: &RuleConfig,
        depth: usize,
        budget: &mut wasm::Budget,
    ) -> Result<CompiledRule> {
        let rule_type = rule.rule_type;
        let outbound = rule.outbound.as_str();

        let children = if matches!(rule_type, RuleType::And | RuleType::Or | RuleType::Not) {
            let children = Self::compile_nested_rules(&rule.rules, depth + 1, budget)?;
            match rule_type {
                RuleType::And | RuleType::Or if children.is_empty() => {
                    return Err(Error::config(format!(
                        "{rule_type:?} rule for '{outbound}' has no child rules"
                    )));
                }
                RuleType::Not if children.len() != 1 => {
                    return Err(Error::config(format!(
                        "not rule for '{outbound}' takes exactly one child rule, got {}",
                        children.len()
                    )));
                }
                _ => {}
            }
            children
        } else {
            Vec::new()
        };

        // `match` is the catch-all and the combinators carry their condition in
        // their children, so an empty payload is only wrong anywhere else.
        if !matches!(
            rule_type,
            RuleType::And | RuleType::Or | RuleType::Not | RuleType::Match
        ) && rule.payload.trim().is_empty()
        {
            return Err(Error::config(format!(
                "{rule_type:?} rule for '{outbound}' has an empty payload"
            )));
        }

        if rule_type == RuleType::ProxyMode && Mode::parse(rule.payload.trim()).is_none() {
            return Err(Error::config(format!(
                "proxy-mode rule for '{outbound}' names '{}'; expected 'rule', 'global' or \
                 'direct'",
                rule.payload
            )));
        }

        let regex = if rule_type == RuleType::DomainRegex {
            Some(Box::new(
                RegexBuilder::new(&rule.payload)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| Error::config(format!("Invalid regex pattern: {}", e)))?,
            ))
        } else {
            None
        };
        let predicate = if rule_type == RuleType::Wasm {
            if rule.no_resolve || !rule.rules.is_empty() {
                return Err(Error::config("WASM takes no modifiers or child rules"));
            }
            Some(wasm::Program::compile(&rule.payload, budget)?)
        } else {
            None
        };

        // Pre-parse CIDRs and port ranges so hot-path matching never re-parses
        // strings, and so an unusable payload is reported at load time.
        let ipnet =
            if matches!(rule_type, RuleType::IpCidr | RuleType::SrcIpCidr) {
                Some(rule.payload.trim().parse::<IpNet>().map_err(|e| {
                    Error::config(format!("Invalid CIDR '{}': {}", rule.payload, e))
                })?)
            } else {
                None
            };
        let port_ranges = if matches!(
            rule_type,
            RuleType::SrcPort | RuleType::DstPort | RuleType::InPort
        ) {
            Self::compile_port_ranges(&rule.payload)?
        } else {
            Vec::new()
        };
        let network = if rule_type == RuleType::Network {
            Some(Network::parse(&rule.payload).ok_or_else(|| {
                Error::config(format!(
                    "Invalid network '{}': expected 'tcp' or 'udp'",
                    rule.payload
                ))
            })?)
        } else {
            None
        };

        let pattern = if predicate.is_some() {
            // Do not retain a second copy of the module or log its bytes.
            String::new()
        } else if matches!(
            rule_type,
            RuleType::Domain
                | RuleType::DomainSuffix
                | RuleType::DomainKeyword
                | RuleType::ProcessName
                | RuleType::ProcessPath
                | RuleType::InType
                | RuleType::InUser
                | RuleType::InName
        ) {
            rule.payload.trim().to_ascii_lowercase()
        } else {
            rule.payload.clone()
        };

        Ok(CompiledRule {
            rule_type,
            pattern,
            outbound: rule.outbound.clone(),
            regex,
            predicate,
            ipnet,
            port_ranges,
            network,
            no_resolve: rule.no_resolve,
            children,
            hits: AtomicU64::new(0),
        })
    }

    /// Parse a comma-separated port list / range list into inclusive ranges.
    fn compile_port_ranges(pattern: &str) -> Result<Vec<(u16, u16)>> {
        let mut ranges = Vec::new();
        for part in pattern.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(Error::config("Empty port in port rule"));
            }
            if let Some((start, end)) = part.split_once('-') {
                let start: u16 = start
                    .trim()
                    .parse()
                    .map_err(|_| Error::config(format!("Invalid port '{start}'")))?;
                let end: u16 = end
                    .trim()
                    .parse()
                    .map_err(|_| Error::config(format!("Invalid port '{end}'")))?;
                if start > end {
                    return Err(Error::config(format!("Invalid port range '{part}'")));
                }
                ranges.push((start, end));
            } else {
                let port: u16 = part
                    .parse()
                    .map_err(|_| Error::config(format!("Invalid port '{part}'")))?;
                ranges.push((port, port));
            }
        }
        Ok(ranges)
    }

    fn matches_rule_with(&self, rule: &CompiledRule, context: &MatchContext<'_>) -> bool {
        match rule.rule_type {
            RuleType::Wasm => rule.predicate.as_ref().is_some_and(|p| p.matches(context)),
            RuleType::Domain => context
                .domain
                .is_some_and(|d| d.trim_end_matches('.').eq_ignore_ascii_case(&rule.pattern)),
            RuleType::DomainSuffix => context
                .domain
                .is_some_and(|d| Self::matches_domain_suffix(d, &rule.pattern)),
            RuleType::DomainKeyword => context
                .domain
                .is_some_and(|d| contains_ignore_case(d, &rule.pattern)),
            RuleType::DomainRegex => match (context.domain, rule.regex.as_ref()) {
                (Some(domain), Some(regex)) => regex.is_match(domain),
                _ => false,
            },
            RuleType::IpCidr => match rule.ipnet {
                Some(network) => context
                    .dst_candidates(rule.no_resolve)
                    .any(|address| network.contains(&address)),
                None => false,
            },
            RuleType::Geoip => context
                .dst_candidates(rule.no_resolve)
                .any(|address| self.geoip_manager.matches_country(&rule.pattern, address)),
            RuleType::SrcIpCidr => match (rule.ipnet, context.src_ip) {
                (Some(network), Some(address)) => network.contains(&address),
                _ => false,
            },
            RuleType::DstPort => context.dst_port.is_some_and(|port| rule.matches_port(port)),
            RuleType::SrcPort => context.src_port.is_some_and(|port| rule.matches_port(port)),
            RuleType::InPort => context
                .inbound
                .port
                .is_some_and(|port| rule.matches_port(port)),
            RuleType::InType => context
                .inbound
                .inbound_type
                .is_some_and(|value| value.eq_ignore_ascii_case(&rule.pattern)),
            RuleType::InUser => context
                .inbound
                .user
                .is_some_and(|value| value.eq_ignore_ascii_case(&rule.pattern)),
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
            RuleType::Network => rule.network == Some(context.network),
            RuleType::RuleSet => self
                .rule_provider_manager
                .matches(&rule.pattern, &context.rule_input(rule.no_resolve)),
            RuleType::Geosite => context
                .domain
                .is_some_and(|domain| self.geoip_manager.matches_geosite(&rule.pattern, domain)),
            // A `proxy-mode` rule names the routing mode it applies to. In global
            // and direct mode the rule table is not consulted at all, so in
            // practice this decides between "the mode the rules were written for" and
            // nothing, which is what such a profile means by it.
            RuleType::ProxyMode => context.mode.as_str().eq_ignore_ascii_case(&rule.pattern),
            RuleType::And => rule
                .children
                .iter()
                .all(|child| self.matches_rule_with(child, context)),
            RuleType::Or => rule
                .children
                .iter()
                .any(|child| self.matches_rule_with(child, context)),
            // `not` negates the match of its single child.
            RuleType::Not => !rule
                .children
                .iter()
                .any(|child| self.matches_rule_with(child, context)),
            RuleType::Match => true,
        }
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
            &MatchContext {
                domain,
                dst_ip: ip,
                resolved: &[],
                dst_port: port,
                src_ip: None,
                src_port: None,
                network: Network::Tcp,
                mode: Mode::Rule,
                process_name,
                process_path: None,
                inbound: InboundContext::default(),
            },
        )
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

    /// The runtime proxy mode is a process-global; tests that set it must be
    /// serialized so parallel execution cannot interleave different modes.
    ///
    /// Crate-visible because the end-to-end tests in [`crate::engine::tests`]
    /// read the same global through a real inbound: a `GLOBAL` window left open
    /// by a routing test turns their `CONNECT` into a SOCKS failure. Locking the
    /// readers against the writers makes that impossible rather than unlikely.
    pub(crate) static MODE_LOCK: std::sync::LazyLock<parking_lot::Mutex<()>> =
        std::sync::LazyLock::new(|| parking_lot::Mutex::new(()));

    /// Pins the runtime proxy mode for as long as the guard lives.
    ///
    /// The mode is a process-global, not a property of one [`Router`], so a
    /// test that sets it decides how every other test in the binary routes.
    /// Leaving it set is how the end-to-end tests used to see `GLOBAL` and get
    /// their `CONNECT` answered with a SOCKS failure (0x01) instead of an echo:
    /// a `GLOBAL` mode with no proxy group in the profile resolves to `REJECT`.
    ///
    /// Resetting on `Drop` also covers a failing assertion — a test that panics
    /// must not poison its siblings for the rest of the run.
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
            // `CONFIG` is the neutral value: the engine follows its own
            // profile. Restoring the previous value instead would keep a
            // leaked mode alive through the next test.
            set_runtime_proxy_mode(proxy_mode::CONFIG);
        }
    }

    use std::net::{Ipv4Addr, Ipv6Addr};

    /// Deterministic matcher that mimics a real GeoIP database for a small set
    /// of well-known test IPs, so routing tests are independent of any
    /// on-disk `Country.mmdb`.
    struct StubCountryMatcher;

    impl CountryMatcher for StubCountryMatcher {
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
            module.replace("03020100", "02010003020100"),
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
        let regex = rule.regex.as_ref().expect("a compiled regex");
        assert!(regex.is_match("ad.example.com"));
        assert!(regex.is_match("AD.example.com"));
        assert!(regex.is_match("Ad.Example.COM"));
        // The pattern still decides what matches; only its case is relaxed.
        assert!(!regex.is_match("ads.example.com"));

        // A pattern that genuinely needs case sensitivity can ask for it.
        let strict = compile(r"(?-i)^AD\.");
        let strict = strict.regex.as_ref().expect("a compiled regex");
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
        let ranges = Router::compile_port_ranges("1000-2000,53").expect("parses");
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
                regex: None,
                ipnet: None,
                port_ranges: Vec::new(),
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
                regex: None,
                ipnet: None,
                port_ranges: Vec::new(),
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
                regex: None,
                ipnet: None,
                port_ranges: Vec::new(),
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
                regex: None,
                ipnet: None,
                port_ranges: Vec::new(),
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
        ] {
            let mut rule = CompiledRule::blank();
            rule.rule_type = kind;
            rule.pattern = pattern.into();
            rules.push(rule);
        }
        let table = RuleTable::from(rules);
        assert!(
            table
                .candidates(Some("A.Example.COM."), None)
                .eq([0, 1, 2, 3])
        );
        assert!(table.candidates(Some("notexample.com"), None).eq([1, 3]));
        assert!(table.candidates(None, None).eq([1, 3]));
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
            rule.ipnet = Some(cidr.parse().unwrap());
            rule.no_resolve = no_resolve;
            rules.push(rule);
        }
        let table = RuleTable::from(rules);
        assert!(
            table
                .candidates(None, Some("10.2.3.4".parse().unwrap()))
                .eq([0, 1])
        );
        assert!(
            table
                .candidates(None, Some("::1".parse().unwrap()))
                .eq([1, 4])
        );
        assert!(table.candidates(Some("example.test"), None).eq([1]));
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
                .candidates(Some("www.site99999.example"), None)
                .eq([99_999, 100_000])
        );
        assert!(table.candidates(Some("unmatched.test"), None).eq([100_000]));
        let start = Instant::now();
        for _ in 0..10_000 {
            std::hint::black_box(table.candidates(Some("www.site99999.example"), None).next());
        }
        eprintln!("100k domain rules, 10k lookups: {:?}", start.elapsed());
    }
}
