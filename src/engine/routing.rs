use crate::common::bogon::{BogonType, classify_bogon};
use crate::common::domain::is_local_hostname;
use crate::common::socket::DialContext;
#[cfg(test)]
use crate::engine::config::RuleConfig;
use crate::engine::config::rule_compiler::{self, CompiledRule, MAX_RULE_DEPTH, Matcher};
use crate::engine::config::sniffer::{Policy as SniffPolicy, Selection as SniffSelection};
use crate::engine::config::{Config, Mode, RuleType};
use crate::engine::error::{Error, Result};
use crate::engine::geoip::{CountryMatcher, GeoIpManager, is_non_routable};
use crate::engine::network::InstanceNetwork;
use crate::engine::predicate as wasm;
use crate::engine::rule_provider::{
    ProviderUsage, RuleProviderConfig, RuleProviderManager, RuleProviders,
};
use crate::engine::ruleset::{Traffic, lowercase_mihomo_hostname};
#[cfg(test)]
use ipnet::IpNet;
use parking_lot::RwLock;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, binary_heap::PeekMut};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

mod datagram;
mod prefixes;
mod rejection;
pub(crate) use crate::flow::ObservedProtocol;
use crate::tun_config::{PreRejection, REJECT_ADDRESS};
pub(crate) use datagram::{Datagram as DatagramObservation, DatagramProtocols};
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
    #[cfg(feature = "tailscale")]
    private_peers: HashMap<Box<str>, Box<[IpAddr]>>,
}

impl DefaultOutbounds {
    fn permits_local(&self, tag: &str, context: &MatchContext<'_>) -> bool {
        if self.direct_or_reject.contains(tag) {
            return true;
        }
        #[cfg(feature = "tailscale")]
        if let Some(peers) = self.private_peers.get(tag) {
            // A sniffed name is not an address supplied by the client.
            let target = context.dst_ip.or_else(|| {
                if context.domain_is_hint {
                    return None;
                }
                context.domain?.parse().ok()
            });
            return target.is_some_and(|ip| peers.binary_search(&ip).is_ok());
        }
        #[cfg(not(feature = "tailscale"))]
        let _ = context;
        false
    }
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
    /// PID observed by the local transport. Never derived from proxy credentials.
    pub pid: Option<u32>,
    /// Six-bit differentiated services code point, without the ECN bits.
    pub dscp: Option<u8>,
    /// Previous routing stage supplied by the embedding host.
    pub rematch_name: Option<&'a str>,
    /// Which inbound the connection arrived on.
    pub inbound: InboundContext<'a>,
}

impl<'a> RouteRequest<'a> {
    pub(super) fn with_owner(mut self, owner: &'a super::process::Identity) -> Self {
        self.uid = owner.uid;
        self.pid = owner.pid;
        self.process_name = owner.name.as_deref();
        self.process_path = owner.path.as_deref();
        self
    }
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
    /// A matching URL rule requested a local HTTP 200 image response.
    pub reject_tinygif: bool,
    /// Silently discard the request, including any ICMP or HTTP feedback.
    pub reject_drop: bool,
    /// Wall-clock time the decision took.
    pub elapsed: Duration,
}

/// Diagnostic visits are collected only for explicit previews. Candidate
/// indexes are local to their table, including after a missed child branch.
#[derive(Default, Debug, nextjson::NsonSerialize)]
pub struct RouteExplanation {
    pub outbound: String,
    pub steps: Vec<RouteStep>,
    pub truncated: bool,
}

#[derive(Debug, nextjson::NsonSerialize)]
pub struct RouteStep {
    pub table: Option<String>,
    pub index: usize,
    pub target: String,
    pub event: String,
}

struct Observer<'a> {
    accepts: &'a mut dyn FnMut(&str) -> bool,
    trace: Option<&'a mut RouteExplanation>,
}

impl Observer<'_> {
    fn visit(&mut self, table: Option<&str>, index: usize, rule: &CompiledRule, event: &str) {
        if let Some(trace) = &mut self.trace {
            if trace.steps.len() >= 256 {
                trace.truncated = true;
                return;
            }
            trace.steps.push(RouteStep {
                table: table.map(str::to_owned),
                index,
                target: rule.outbound.clone(),
                event: event.into(),
            });
        }
    }
}

impl RouteDecision {
    fn new(outbound: String, rule_index: Option<usize>, rule_type: Option<RuleType>) -> Self {
        Self {
            outbound,
            rule_index,
            rule_type,
            reject_tinygif: false,
            reject_drop: false,
            elapsed: Duration::ZERO,
        }
    }
}

/// Rules and their index swap together under one lock on profile reload.
/// Keep original positions: a suffix rule must never leapfrog an earlier
/// regex, IP or process rule just because it can be indexed.
struct RuleTable {
    sniffer: Option<Arc<SniffPolicy>>,
    rules: Vec<CompiledRule>,
    named: HashMap<String, RuleTable>,
    rematches: HashMap<String, subrules::Rematch>,
    exact: HashMap<String, Vec<usize>>,
    suffix: HashMap<String, Vec<usize>>,
    networks: prefixes::PrefixIndex,
    residual: Vec<usize>,
    uses_domain: bool,
    uses_extended: bool,
    uses_numeric_owner: bool,
    uses_process: bool,
    tun_process_metadata: bool,
    providers: ProviderUsage,
    uses_datagram_protocol: bool,
    uses_web_protocol: bool,
    pre_end: usize,
    pre_ordered: bool,
    reserves_reject_address: bool,
    rejections: rejection::Protection,
}

impl From<Vec<CompiledRule>> for RuleTable {
    fn from(rules: Vec<CompiledRule>) -> Self {
        let pre_end = rules
            .iter()
            .rposition(|r| r.pre_matching)
            .map_or(0, |i| i + 1);
        let mut table = Self {
            sniffer: None,
            pre_end,
            pre_ordered: rules[..pre_end].iter().all(|r| r.pre_matching),
            reserves_reject_address: rules[..pre_end]
                .iter()
                .any(|r| r.pre_matching && r.reject_drop == Some(false)),
            rejections: Default::default(),
            uses_domain: rules.iter().any(CompiledRule::uses_domain),
            uses_extended: rules.iter().any(CompiledRule::uses_extended),
            uses_numeric_owner: rules.iter().any(|r| {
                r.contains(RuleType::Uid) || (cfg!(windows) && r.contains(RuleType::ProcessPid))
            }),
            uses_process: rules.iter().any(CompiledRule::uses_process),
            tun_process_metadata: rules.iter().any(CompiledRule::uses_json_metadata),
            providers: ProviderUsage::default(),
            uses_datagram_protocol: rules.iter().any(|r| r.uses_protocol(Network::Udp)),
            uses_web_protocol: rules.iter().any(|r| r.uses_protocol(Network::Tcp)),
            networks: rules
                .iter()
                .enumerate()
                .filter_map(|(position, rule)| {
                    // Retain duplicate positions. A later rule with the same
                    // prefix can use a different outbound.
                    if rule.rule_type == RuleType::IpCidr
                        && rule.no_resolve
                        && let Matcher::Ip(network) = rule.matcher
                    {
                        Some((network, position))
                    } else {
                        None
                    }
                })
                .collect(),
            rules,
            named: HashMap::new(),
            rematches: HashMap::new(),
            exact: HashMap::new(),
            suffix: HashMap::new(),
            residual: Vec::new(),
        };
        for (position, rule) in table.rules.iter().enumerate() {
            rule.visit_providers(&mut |name| {
                table.providers.names.insert(name.into());
            });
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
                RuleType::IpCidr if rule.no_resolve => {}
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
    fn early_providers(&self) -> HashSet<&str> {
        let mut names = HashSet::new();
        for rule in &self[..self.pre_end] {
            if rule.pre_matching {
                rule.visit_providers(&mut |name| {
                    names.insert(name);
                });
            }
        }
        names
    }

    fn cursor(
        &self,
        context: &MatchContext<'_>,
    ) -> impl FnMut(&MatchContext<'_>) -> Option<usize> + '_ {
        // Module imports already place the priority block first. Native JSON
        // can interleave it with ordinary rules. Preserve original hit indices.
        let mut priority = (!self.pre_ordered).then(|| self.ordered_cursor(context));
        let mut next = self.ordered_cursor(context);
        move |ctx| {
            if let Some(early) = &mut priority {
                while let Some(i) = early(ctx).filter(|i| *i < self.pre_end) {
                    if self[i].pre_matching {
                        return Some(i);
                    }
                }
                priority = None;
            }
            loop {
                let i = next(ctx)?;
                if self.pre_ordered || !self[i].pre_matching {
                    return Some(i);
                }
            }
        }
    }

    // The context can gain addresses during a logical condition or a call
    // into another table. Merge the next matching prefix at that point only.
    fn ordered_cursor(
        &self,
        context: &MatchContext<'_>,
    ) -> impl FnMut(&MatchContext<'_>) -> Option<usize> + '_ {
        let mut order = self
            .domain_candidates(context.domain, context.observed)
            .peekable();
        let mut checked = self.networks.is_empty();
        let mut pending = None;
        let mut start = 0;
        move |context| {
            // The requested and observed names can share a suffix bucket.
            while order.peek().is_some_and(|&position| position < start) {
                order.next();
            }
            if !checked && (context.dst_ip.is_some() || context.resolved.is_some()) {
                checked = true;
                pending = context
                    .dst_candidates()
                    .filter_map(|ip| self.networks.first(ip, start))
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

    #[cfg(test)]
    fn candidates(&self, domain: Option<&str>) -> impl Iterator<Item = usize> + '_ {
        self.domain_candidates(domain, None)
    }

    fn domain_candidates(
        &self,
        domain: Option<&str>,
        observed: Option<&str>,
    ) -> impl Iterator<Item = usize> + '_ {
        let mut first: &[usize] = &[];
        let mut remaining = BinaryHeap::new();
        let mut add = |positions| {
            if first.is_empty() {
                first = positions;
            } else {
                remaining.push(Reverse(positions));
            }
        };
        for domain in domain.into_iter().chain(observed) {
            if self.exact.is_empty() && self.suffix.is_empty() {
                break;
            }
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
        matches!(
            self.rule_type,
            RuleType::ProcessName
                | RuleType::ProcessNameRegex
                | RuleType::ProcessNameWildcard
                | RuleType::ProcessPath
                | RuleType::ProcessPathRegex
                | RuleType::ProcessPathWildcard
        ) || (!cfg!(windows) && self.rule_type == RuleType::ProcessPid)
            || self.children().iter().any(Self::uses_process)
    }

    fn uses_json_metadata(&self) -> bool {
        self.uses_json() || self.children().iter().any(Self::uses_json_metadata)
    }

    fn uses_json(&self) -> bool {
        matches!(&self.matcher, Matcher::Wasm(p) if matches!(p.as_ref(), wasm::Program::Json(_)))
    }

    fn uses_extended(&self) -> bool {
        self.extended_matching || self.children().iter().any(Self::uses_extended)
    }

    fn visit_providers<'a>(&'a self, visit: &mut impl FnMut(&'a str)) {
        if self.rule_type == RuleType::RuleSet {
            visit(&self.pattern);
        }
        for child in self.children() {
            child.visit_providers(visit);
        }
    }

    fn uses_protocol(&self, network: Network) -> bool {
        matches!(self.matcher, Matcher::Traffic(condition) if condition.observation() == Some(network))
            || self.children().iter().any(|r| r.uses_protocol(network))
    }

    fn uses_domain(&self) -> bool {
        match self.rule_type {
            RuleType::Wasm | RuleType::Script => self.uses_json(),
            RuleType::Domain
            | RuleType::DomainSuffix
            | RuleType::DomainKeyword
            | RuleType::DomainRegex
            | RuleType::DomainWildcard
            | RuleType::Geosite => true,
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
            Matcher::FixedUrl(url) => url.is_match(text),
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
            extended_matching: false,
            pre_matching: false,
            reject_tinygif: false,
            reject_drop: None,
            hits: AtomicU64::new(0),
        }
    }
}

/// Unknown evidence stays unknown under NOT. A guest execution failure is
/// separate and still aborts routing, even inside a nested predicate.
enum Predicate {
    Known(bool),
    Unknown,
}

/// The inputs a compiled rule is evaluated against.
struct MatchContext<'a> {
    /// The routing mode this request is being decided under.
    mode: Mode,
    domain: Option<&'a str>,
    /// A name inferred from a literal-address connection is useful for domain
    /// rules, but must not change the form of the requested destination.
    domain_is_hint: bool,
    observed: Option<&'a str>,
    dst_ip: Option<IpAddr>,
    resolved: Option<Vec<IpAddr>>,
    dst_port: Option<u16>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    network: Network,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
    pid: Option<u32>,
    uid: Option<u32>,
    dscp: Option<u8>,
    rematch_name: Option<&'a str>,
    inbound: InboundContext<'a>,
    http: Option<HttpContext<'a>>,
    observed_url: Option<&'a str>,
    protocol: Option<ObservedProtocol>,
}

impl MatchContext<'_> {
    fn traffic(&self) -> Traffic<'_> {
        use ObservedProtocol::{Http, Https};
        let visible = self.http.and_then(|h| h.url).and_then(|url| {
            if url.starts_with("https://") {
                Some(Https)
            } else if url.starts_with("http://") {
                Some(Http)
            } else {
                None
            }
        });
        Traffic {
            domain: self.domain.filter(|_| !self.domain_is_hint),
            ip: self.dst_ip,
            network: self.network,
            protocol: visible.or(self.protocol),
        }
    }

    fn matches_name(&self, rule: &CompiledRule, test: impl Fn(&str) -> bool) -> bool {
        self.domain.is_some_and(&test)
            || (rule.extended_matching && self.observed.is_some_and(test))
    }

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

impl crate::tun_config::PreMatcher for Router {
    fn allows_recovery_flow(
        &self,
        source: IpAddr,
        destination: std::net::SocketAddr,
        observed: Option<(&str, bool)>,
    ) -> bool {
        self.rules.read().sniffer.as_ref().is_none_or(|policy| {
            !policy.excludes(source, Some(destination.ip()))
                && policy.allows_recovery(destination.port(), observed)
        })
    }

    fn allows_recovery(&self, port: u16, observed: Option<(&str, bool)>) -> bool {
        self.rules
            .read()
            .sniffer
            .as_ref()
            .is_none_or(|policy| policy.allows_recovery(port, observed))
    }
    fn reserves_reject_address(&self) -> bool {
        self.rules.read().reserves_reject_address
    }

    fn reject_dns(&self, domain: &str) -> Option<PreRejection> {
        self.pre_rejects(RouteRequest {
            domain: Some(domain),
            ..Default::default()
        })
    }

    fn reject_syn(
        &self,
        source: std::net::SocketAddr,
        domain: Option<&str>,
        destination: Option<IpAddr>,
        port: u16,
    ) -> Option<PreRejection> {
        self.pre_rejects(RouteRequest {
            domain,
            dst_ip: destination,
            dst_port: Some(port),
            src_ip: Some(source.ip()),
            src_port: Some(source.port()),
            ..Default::default()
        })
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
        let rule_provider_manager =
            Arc::new(RuleProviderManager::with_dial(dial, geoip_manager.clone()));
        let (dns, tcp_concurrent) = {
            let profile = config.read();
            (profile.dns.clone(), profile.general.tcp_concurrent)
        };
        rule_provider_manager.replace_all(rule_provider_manager.prepare(
            provider_configs,
            &rules.early_providers(),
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
        rules.sniffer = config
            .general
            .sniffer
            .as_ref()
            .map(|s| s.compile().map(Arc::new))
            .transpose()?;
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
            rules.uses_extended |= table.uses_extended;
            rules.uses_numeric_owner |= table.uses_numeric_owner;
            rules.uses_process |= table.uses_process;
            rules.tun_process_metadata |= table.tun_process_metadata;
            rules
                .providers
                .names
                .extend(table.providers.names.iter().cloned());
            rules.uses_datagram_protocol |= table.uses_datagram_protocol;
            rules.uses_web_protocol |= table.uses_web_protocol;
            rules.named.insert(name.clone(), table);
        }
        Ok((rules, Self::resolve_default_outbounds(config)?))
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

    /// Only a known upstream receives a DNS protocol label. A numeric target
    /// is mandatory so even an IP rule cannot start another destination lookup.
    pub(super) fn route_dns(
        &self,
        address: std::net::SocketAddr,
        domain: Option<&str>,
        protocol: crate::dns::UpstreamProtocol,
    ) -> std::io::Result<String> {
        use crate::dns::UpstreamProtocol;
        let protocol = match protocol {
            UpstreamProtocol::Tcp => ObservedProtocol::DnsTcp,
            UpstreamProtocol::Tls => ObservedProtocol::Dot,
            UpstreamProtocol::Https => ObservedProtocol::Doh,
            #[cfg(feature = "quic")]
            UpstreamProtocol::Quic => ObservedProtocol::Doq,
            #[cfg(feature = "quic")]
            UpstreamProtocol::Http3 => ObservedProtocol::Doh3,
            _ => return Err(std::io::ErrorKind::Unsupported.into()),
        };
        let request = RouteRequest {
            domain,
            dst_ip: Some(address.ip()),
            dst_port: Some(address.port()),
            network: match protocol {
                ObservedProtocol::Doh3 | ObservedProtocol::Doq => Network::Udp,
                _ => Network::Tcp,
            },
            ..Default::default()
        };
        Ok(self
            .decide(
                &request,
                None,
                None,
                Some(protocol),
                None,
                Observer {
                    accepts: &mut |_| true,
                    trace: None,
                },
            )
            .outbound)
    }

    pub(crate) fn tcp_sniffer(
        &self,
        source: IpAddr,
        original_dst: Option<IpAddr>,
        ip: Option<IpAddr>,
        domain: Option<&str>,
        mapped: bool,
        port: u16,
    ) -> SniffSelection {
        if ip.is_some_and(|ip| is_local_address(ip.to_canonical()))
            || domain.is_some_and(is_local_hostname)
        {
            return SniffSelection::default();
        }
        let automatic = ip.map_or_else(
            || domain.is_some_and(|s| self.should_sniff_name(s)),
            |ip| self.should_sniff(ip),
        );
        match self.rules.read().sniffer.as_ref() {
            Some(policy) if policy.excludes(source, original_dst.or(ip)) => {
                SniffSelection::default()
            }
            Some(policy) => policy.select(port, domain, mapped, automatic),
            None if automatic => SniffSelection {
                http: Some(false),
                tls: Some(false),
                quic: None,
            },
            _ => SniffSelection::default(),
        }
    }

    pub(crate) fn apply_sniffer(
        &self,
        selection: SniffSelection,
        observation: &mut crate::flow::sniff::Observation,
    ) -> Option<String> {
        let http = observation.protocol == Some(ObservedProtocol::Http);
        let configured = if http { selection.http } else { selection.tls };
        if configured.is_none()
            || observation
                .name
                .as_deref()
                .is_some_and(|s| self.skip_sniffed(s))
        {
            *observation = Default::default();
            return None;
        }
        if configured == Some(true) && (!http || observation.http_head.is_some()) {
            observation.name.clone()
        } else {
            None
        }
    }

    pub(crate) fn skip_sniffed(&self, name: &str) -> bool {
        self.rules
            .read()
            .sniffer
            .as_ref()
            .is_some_and(|s| s.skip(name))
    }

    pub(crate) fn should_sniff(&self, ip: IpAddr) -> bool {
        if is_local_address(ip) || self.effective_mode() != Mode::Rule {
            return false;
        }
        let rules = self.rules.read();
        rules.uses_domain
            || rules.uses_web_protocol
            || rules.uses_extended
            || rules
                .providers
                .observations(&self.rule_provider_manager)
                .sniff_ip()
    }

    pub(crate) fn should_sniff_name(&self, host: &str) -> bool {
        if self.effective_mode() != Mode::Rule || is_local_hostname(host) {
            return false;
        }
        let rules = self.rules.read();
        rules.uses_extended
            || rules.uses_web_protocol
            || rules
                .providers
                .observations(&self.rule_provider_manager)
                .sniff_name()
    }

    /// Only run checked pre-matching rejections. No DNS, process lookup or
    /// guest execution is permitted while servicing a TUN DNS query or SYN.
    fn pre_rejects(&self, request: RouteRequest<'_>) -> Option<PreRejection> {
        let mode = self.effective_mode();
        let rules = self.rules.read();
        if rules.reserves_reject_address && request.dst_ip == Some(IpAddr::V4(REJECT_ADDRESS)) {
            return Some(rules.rejections.syn(PreRejection::NoDrop));
        }
        if rules.pre_end == 0 || mode != Mode::Rule {
            return None;
        }
        let mut context = MatchContext {
            mode: Mode::Rule,
            domain: request.domain,
            domain_is_hint: false,
            observed: None,
            dst_ip: request.dst_ip,
            resolved: Some(Vec::new()),
            dst_port: request.dst_port,
            src_ip: request.src_ip,
            src_port: request.src_port,
            network: Network::Tcp,
            process_name: None,
            process_path: None,
            uid: None,
            pid: None,
            dscp: None,
            rematch_name: None,
            inbound: InboundContext::default(),
            http: None,
            observed_url: None,
            protocol: None,
        };
        let mut next = rules.ordered_cursor(&context);
        while let Some(i) = next(&context).filter(|i| *i < rules.pre_end) {
            let rule = &rules[i];
            if rule.pre_matching
                && matches!(
                    self.predicate::<true>(rule, &mut context, &mut 0),
                    Some(Predicate::Known(true))
                )
            {
                rule.hits.fetch_add(1, Ordering::Relaxed);
                let policy =
                    rules
                        .rejections
                        .action(rule.reject_drop, request.domain, request.dst_ip);
                return Some(if request.dst_port.is_some() {
                    rules.rejections.syn(policy)
                } else {
                    policy
                });
            }
        }
        None
    }

    pub(super) fn tcp_identity(
        &self,
        flow: Option<crate::flow::tun_bridge::Flow>,
        peer: SocketAddr,
        stream: &TcpStream,
    ) -> super::process::Identity {
        self.inbound_identity(flow, Network::Tcp, peer, || stream.local_addr().ok())
    }

    fn owner_requirement(
        &self,
        tun: bool,
        client: SocketAddr,
    ) -> Option<super::process::Requirement> {
        use super::process::Requirement;
        if (!tun && !client.ip().to_canonical().is_loopback())
            || self.effective_mode() != Mode::Rule
        {
            return None;
        }
        // JSON predicates already receive TUN metadata. On explicit proxy
        // listeners only a process rule or provider opts into image lookup.
        let rules = self.rules.read();
        if rules.uses_process
            || (tun && rules.tun_process_metadata)
            || rules
                .providers
                .observations(&self.rule_provider_manager)
                .process()
        {
            Some(Requirement::Process)
        } else {
            rules.uses_numeric_owner.then_some(Requirement::Numeric)
        }
    }

    /// ALE has already identified the client. Numeric PID rules require no
    /// per-connection process handle or executable path allocation.
    #[cfg(windows)]
    pub(crate) fn redirect_image(&self, pid: u32, client: SocketAddr) -> Option<String> {
        match self.owner_requirement(true, client) {
            Some(super::process::Requirement::Process) => super::process::image(pid),
            _ => None,
        }
    }

    /// A provider refresh or mode change can alter the metadata required by
    /// later requests on the same HTTP connection or UDP association.
    pub(super) fn cached_identity<'a>(
        &self,
        flow: Option<crate::flow::tun_bridge::Flow>,
        network: Network,
        client: SocketAddr,
        listener: impl FnOnce() -> Option<SocketAddr>,
        cache: &'a super::process::ConnectionOwner,
    ) -> Option<&'a super::process::Identity> {
        let need = self.owner_requirement(flow.is_some(), client)?;
        Some(cache.get(need, || {
            need.resolve(flow, client, listener, network == Network::Udp)
        }))
    }

    /// TUN has the original endpoints. An explicit proxy only knows the
    /// client socket on this machine, never the owner of a LAN client's flow.
    pub(super) fn inbound_identity(
        &self,
        flow: Option<crate::flow::tun_bridge::Flow>,
        network: Network,
        client: SocketAddr,
        listener: impl FnOnce() -> Option<SocketAddr>,
    ) -> super::process::Identity {
        let Some(need) = self.owner_requirement(flow.is_some(), client) else {
            return Default::default();
        };
        need.resolve(flow, client, listener, network == Network::Udp)
    }

    /// A hostname observed on a literal-address flow can inform domain rules.
    /// Address rules and automatic bypass still use the actual destination.
    pub(crate) fn route_with_hint(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
    ) -> RouteDecision {
        self.route_filtered(request, hint, None, None, None, &mut |_| true)
    }

    /// Evaluate one request, even when the client connection is reused.
    pub fn route_http(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
        http: HttpContext<'_>,
    ) -> RouteDecision {
        self.route_filtered(request, hint, Some(http), None, None, &mut |_| true)
    }

    pub(crate) fn route_tunnel(
        &self,
        request: &RouteRequest<'_>,
        observation: &crate::flow::sniff::Observation,
        http: Option<HttpContext<'_>>,
    ) -> RouteDecision {
        self.route_filtered(
            request,
            observation.name.as_deref(),
            http,
            observation.protocol,
            observation.url.as_deref(),
            &mut |_| true,
        )
    }

    /// A name supplied by an application cannot turn an existing deny into an
    /// allow. Check the new destination as well before changing the dial.
    pub(crate) fn route_sniffed(
        &self,
        request: &RouteRequest<'_>,
        observation: &crate::flow::sniff::Observation,
        http: Option<HttpContext<'_>>,
        replacement: Option<&str>,
        outbounds: &crate::engine::outbound::OutboundManager,
    ) -> RouteDecision {
        let Some(host) = replacement.filter(|s| Some(*s) != request.domain) else {
            return self.route_tunnel(request, observation, http);
        };
        let original = self.route_filtered(
            request,
            None,
            http,
            observation.protocol,
            observation.url.as_deref(),
            &mut |_| true,
        );
        if outbounds
            .get_proxy(&original.outbound)
            .is_none_or(|p| p.is_reject())
        {
            return original;
        }
        self.route_tunnel(
            &RouteRequest {
                domain: Some(host),
                dst_ip: None,
                ..*request
            },
            observation,
            http,
        )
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
        self.route_observed(
            request,
            outbounds,
            require_ip_reply,
            &DatagramObservation::default(),
        )
    }

    pub(crate) fn inspects_datagrams(&self) -> bool {
        let rules = self.rules.read();
        rules.sniffer.as_ref().is_some_and(|p| p.udp())
            || rules.uses_datagram_protocol
            || rules
                .providers
                .observations(&self.rule_provider_manager)
                .datagrams()
    }

    pub(crate) fn route_observed(
        &self,
        request: &RouteRequest<'_>,
        outbounds: &crate::engine::outbound::OutboundManager,
        require_ip_reply: bool,
        observation: &DatagramObservation,
    ) -> RouteDecision {
        let name = observation.hint();
        let effective = if observation.replaces() {
            let first =
                self.route_filtered(request, None, None, observation.protocol, None, &mut |_| {
                    true
                });
            if outbounds
                .get_proxy(&first.outbound)
                .is_none_or(|p| p.is_reject())
            {
                return first;
            }
            RouteRequest {
                domain: name,
                dst_ip: None,
                ..*request
            }
        } else {
            *request
        };
        self.route_transport(&effective, outbounds, require_ip_reply, observation, None)
    }

    /// Apply current rule mode, DNS policy and outbound eligibility without
    /// opening a relay or consuming hit counters and rejection-rate budgets.
    pub fn explain(
        &self,
        request: &RouteRequest<'_>,
        outbounds: &crate::engine::outbound::OutboundManager,
    ) -> RouteExplanation {
        let mut report = RouteExplanation::default();
        let decision = self.route_transport(
            request,
            outbounds,
            false,
            &DatagramObservation::default(),
            Some(&mut report),
        );
        report.outbound = decision.outbound;
        report
    }

    fn route_transport(
        &self,
        request: &RouteRequest<'_>,
        outbounds: &crate::engine::outbound::OutboundManager,
        require_ip_reply: bool,
        observation: &DatagramObservation,
        trace: Option<&mut RouteExplanation>,
    ) -> RouteDecision {
        let name = observation.hint();
        let domain = request.network == Network::Udp
            && request.dst_ip.is_none()
            && request
                .domain
                .is_some_and(|host| !outbounds.has_proxy_mapping(host));
        let mut walk = crate::engine::outbound::UdpEligibility::for_destination(
            domain.then_some(require_ip_reply),
        );
        let started = Instant::now();
        let mut decision = self.decide(
            request,
            name,
            None,
            observation.protocol,
            None,
            Observer {
                trace,
                accepts: &mut |tag| {
                    request.network != Network::Udp
                        || outbounds
                            .get_proxy(tag)
                            .is_none_or(|proxy| walk.accepts(&proxy))
                },
            },
        );
        decision.elapsed = started.elapsed();
        decision
    }

    fn route_filtered(
        &self,
        request: &RouteRequest<'_>,
        hint: Option<&str>,
        http: Option<HttpContext<'_>>,
        protocol: Option<ObservedProtocol>,
        observed_url: Option<&str>,
        accepts: &mut dyn FnMut(&str) -> bool,
    ) -> RouteDecision {
        let started = Instant::now();
        let mut decision = self.decide(
            request,
            hint,
            http,
            protocol,
            observed_url,
            Observer {
                accepts,
                trace: None,
            },
        );
        decision.elapsed = started.elapsed();
        decision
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
        protocol: Option<ObservedProtocol>,
        observed_url: Option<&str>,
        observer: Observer<'_>,
    ) -> RouteDecision {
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
            return RouteDecision::new(outbound.to_owned(), None, None);
        }

        if matches!(effective_mode, Mode::Direct) {
            let direct_outbound = self.defaults.read().direct.clone();
            tracing::debug!("Direct mode: routing to '{}'", direct_outbound);
            return RouteDecision::new(direct_outbound, None, None);
        }

        // A route may be waiting for this lookup while holding a read guard.
        // Never queue behind a pending reload that needs the same guard.
        let rules = if protocol.is_some_and(ObservedProtocol::is_dns) {
            let Some(rules) = self.rules.try_read() else {
                return RouteDecision::new("REJECT".into(), None, None);
            };
            rules
        } else {
            self.rules.read()
        };
        if rules.is_empty() {
            if local {
                return RouteDecision::new(self.defaults.read().direct.clone(), None, None);
            }
            if Self::is_mainland_china_domain(request.domain) {
                let direct_outbound = self.defaults.read().direct.clone();
                tracing::info!(
                    "Mainland China domain identified: domain={:?} -> '{}'",
                    request.domain,
                    direct_outbound
                );
                return RouteDecision::new(direct_outbound, None, None);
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
                return RouteDecision::new(direct_outbound, None, None);
            }
        }

        let mut context = MatchContext {
            mode: effective_mode,
            domain,
            domain_is_hint: request.domain.is_none(),
            observed: hint.filter(|name| {
                rules.uses_extended
                    && !local
                    && request
                        .domain
                        .is_some_and(|d| !d.eq_ignore_ascii_case(name))
                    && !is_local_hostname(name)
            }),
            dst_ip: request.dst_ip,
            resolved: None,
            dst_port: request.dst_port,
            src_ip: request.src_ip,
            src_port: request.src_port,
            network: request.network,
            process_name: request.process_name,
            process_path: request.process_path,
            pid: request.pid,
            uid: request.uid,
            dscp: request.dscp,
            rematch_name: request.rematch_name,
            inbound: request.inbound,
            http,
            observed_url,
            protocol,
        };
        if let Some(decision) = self.follow_rules(&rules, &mut context, observer, local) {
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
        RouteDecision::new(default_outbound, None, None)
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
            &rules.early_providers(),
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
    fn resolve_default_outbounds(config: &Config) -> Result<DefaultOutbounds> {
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
        let mut direct_or_reject = HashSet::new();
        #[cfg(feature = "tailscale")]
        let mut private_peers = HashMap::new();
        for node in &config.outbounds {
            match node.outbound_type {
                OutboundType::Direct | OutboundType::Reject => {
                    direct_or_reject.insert(node.tag.clone());
                }
                #[cfg(feature = "tailscale")]
                OutboundType::Tailscale => {
                    use super::config::mesh_options::tailscale::{PrivateMesh, mtu};
                    if let Some(mesh) = node.options.get("mesh") {
                        private_peers.insert(
                            node.tag.as_str().into(),
                            PrivateMesh::destinations(mesh, mtu(node)?)?,
                        );
                    }
                }
                _ => {}
            }
        }
        Ok(DefaultOutbounds {
            direct,
            global,
            default,
            direct_or_reject,
            #[cfg(feature = "tailscale")]
            private_peers,
        })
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
        Some(matches!(
            self.predicate::<false>(rule, context, fuel)?,
            Predicate::Known(true)
        ))
    }

    fn predicate<const EARLY: bool>(
        &self,
        rule: &CompiledRule,
        context: &mut MatchContext<'_>,
        fuel: &mut u64,
    ) -> Option<Predicate> {
        if EARLY {
            // A DNS question has no flow ports. NOT(DEST-PORT,443) must
            // remain undecided until the connection supplies a port.
            use RuleType::*;
            let missing = match rule.rule_type {
                RuleSet => {
                    return Some(
                        self.rule_provider_manager
                            .pre_matches(&rule.pattern, &context.rule_input(true))
                            .map_or(Predicate::Unknown, Predicate::Known),
                    );
                }
                Domain | DomainKeyword | DomainSuffix | DomainWildcard => context.domain.is_none(),
                IpCidr | Geoip | IpAsn => context.dst_ip.is_none(),
                SrcIpCidr => context.src_ip.is_none(),
                DstPort => context.dst_port.is_none(),
                SrcPort => context.src_port.is_none(),
                _ => false,
            };
            if missing {
                return Some(Predicate::Unknown);
            }
        } else if context.dst_ip.is_none() && context.resolved.is_none() && self.wants_dst_ip(rule)
        {
            context.resolved = Some(self.resolve_destination_ips(context.domain));
        }
        let matched = match rule.rule_type {
            RuleType::UrlRegex => {
                let url = context.http.and_then(|h| h.url).or_else(|| rule.extended_matching.then_some(context.observed_url).flatten());
                if url.is_none() && rule.extended_matching { return Some(Predicate::Unknown); }
                url.is_some_and(|url| rule.matches_text(url))
            }
            RuleType::UserAgent => context.http.and_then(|h| h.user_agent).is_some_and(|agent| {
                matches!(&rule.matcher, Matcher::Glob(regex) if regex.is_match(agent.as_bytes()))
            }),
            RuleType::HttpMethod => context.http.is_some_and(|h| rule.pattern.split('/').any(|m| m == h.method)),
            RuleType::Wasm | RuleType::Script => {
                let Matcher::Wasm(program) = &rule.matcher else {
                    return None;
                };
                return program.matches(wasm_input::parameters(context), || wasm_input::json(context), fuel).map(Predicate::Known);
            }
            RuleType::Domain => context.matches_name(rule, |d| d.trim_end_matches('.').eq_ignore_ascii_case(&rule.pattern)),
            RuleType::DomainSuffix => context.matches_name(rule, |d| Self::matches_domain_suffix(d, &rule.pattern)),
            RuleType::DomainKeyword => context.matches_name(rule, |d| contains_ignore_case(d, &rule.pattern)),
            RuleType::DomainRegex | RuleType::DomainWildcard => {
                context.matches_name(rule, |d| rule.matches_text(d))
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
            RuleType::ProcessPid => context.pid.is_some_and(|pid| pid != 0 && rule.matches_number(pid)),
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
            RuleType::Protocol | RuleType::HostnameType => {
                let Matcher::Traffic(condition) = rule.matcher else { return None; };
                return Some(condition.evaluate(context.traffic()).map_or(Predicate::Unknown, Predicate::Known));
            }
            RuleType::RuleSet => {
                let observed = rule.extended_matching.then_some(context.observed).flatten();
                let matched = self.rule_provider_manager.evaluate(&rule.pattern, context.rule_input(rule.no_resolve), context.traffic(), observed);
                return Some(matched.map_or(Predicate::Unknown, Predicate::Known));
            }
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
                let mut result = Predicate::Known(all);
                for child in rule.children() {
                    match self.predicate::<EARLY>(child, context, fuel)? {
                        Predicate::Known(value) if value != all => return Some(Predicate::Known(value)),
                        Predicate::Unknown => result = Predicate::Unknown,
                        _ => (),
                    }
                }
                return Some(result);
            }
            RuleType::Not => match self.predicate::<EARLY>(rule.children().first()?, context, fuel)? {
                Predicate::Known(value) => !value,
                Predicate::Unknown => return Some(Predicate::Unknown),
            }
            RuleType::SubRule => return self.predicate::<EARLY>(rule.children().first()?, context, fuel),
            RuleType::Match => true,
        };
        Some(Predicate::Known(matched))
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
                domain_is_hint: false,
                observed: None,
                dst_ip: ip,
                resolved: Some(Vec::new()),
                uid: None,
                pid: None,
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
                observed_url: None,
                protocol: None,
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
                #[cfg(feature = "tailscale")]
                private_peers: HashMap::new(),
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
                .route_filtered(&request, None, None, None, None, &mut |tag| tag != "REJECT")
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
    fn hostname_type_uses_the_original_target_without_triggering_sniffing() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router(
            [
                "HOSTNAME-TYPE,SIMPLE,DIRECT",
                "AND,((HOSTNAME-TYPE,IPv4),(PROTOCOL,TCP)),DIRECT",
                "HOSTNAME-TYPE,IPv6,DIRECT",
                "HOSTNAME-TYPE,DOMAIN,DIRECT",
                "NOT,((HOSTNAME-TYPE,SIMPLE)),REJECT",
            ]
            .map(|line| parse_clash_rule(line).unwrap())
            .into(),
        );
        let v4 = "203.0.113.20".parse().unwrap();
        let v6 = "2001:db8::20".parse().unwrap();
        assert!(!router.should_sniff(v4));
        assert!(!router.should_sniff_name("node.example.org"));
        for (domain, dst_ip, index) in [
            (Some("printer."), None, Some(0)),
            (Some("localhost"), None, Some(0)),
            (None, Some(v4), Some(1)),
            (Some("203.0.113.20"), None, Some(1)),
            (None, Some(v6), Some(2)),
            (Some("[2001:db8::20]"), None, Some(2)),
            (Some("::ffff:203.0.113.20"), None, Some(2)),
            (Some("node.example.org."), None, Some(3)),
            (Some("node.example.org"), Some(v4), Some(3)),
            (Some(".."), None, None),
            (None, None, None),
        ] {
            let request = RouteRequest {
                domain,
                dst_ip,
                ..Default::default()
            };
            let decision = router.route_with_hint(&request, Some("sniffed.example.org"));
            assert_eq!(decision.rule_index, index, "{request:?}");
        }
        for invalid in [
            "HOSTNAME-TYPE,IPV4,DIRECT",
            "HOSTNAME-TYPE,ipv6,DIRECT",
            "HOSTNAME-TYPE,domain,DIRECT",
            "HOSTNAME-TYPE,IP,DIRECT",
            "HOSTNAME-TYPE,SIMPLE,REJECT,pre-matching",
            "PROTOCOL,tcp,DIRECT",
            "PROTOCOL,Udp,DIRECT",
        ] {
            assert!(parse_clash_rule(invalid).is_err(), "{invalid}");
        }
        assert!(parse_clash_rule("NETWORK,udp,DIRECT").is_ok());
    }

    #[test]
    fn extended_domain_rules_and_protocols_use_observed_metadata_only() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let lines = [
            "DOMAIN,cdn.example.org,ordinary",
            "AND,((DOMAIN-SUFFIX,example.org,extended-matching),(PROTOCOL,QUIC)),quic",
            "PROTOCOL,STUN,stun",
            "DOMAIN,cdn.example.org,extended,extended-matching",
            "PROTOCOL,HTTPS,secure",
            "PROTOCOL,HTTP,plain",
        ];
        let router = rule_table_router(lines.map(|line| parse_clash_rule(line).unwrap()).into());
        let request = RouteRequest {
            domain: Some("public.example.net"),
            dst_port: Some(443),
            ..Default::default()
        };
        assert!(router.should_sniff_name("public.example.net"));
        assert_eq!(router.route(&request).outbound, "DIRECT");
        assert_eq!(
            router
                .route_with_hint(&request, Some("CDN.Example.Org."))
                .outbound,
            "extended"
        );
        for (url, expected) in [
            (None, "DIRECT"),
            (Some("http://public.example.net/"), "plain"),
            (Some("https://public.example.net/"), "secure"),
        ] {
            let http = HttpContext {
                method: "GET",
                url,
                user_agent: None,
            };
            assert_eq!(router.route_http(&request, None, http).outbound, expected);
        }
        let udp = RouteRequest {
            domain: Some("www.example.org"),
            network: Network::Udp,
            ..request
        };
        let route = |p| {
            router
                .route_filtered(&udp, None, None, p, None, &mut |_| true)
                .outbound
        };
        assert_eq!(route(None), "DIRECT");
        assert_eq!(route(Some(ObservedProtocol::Quic)), "quic");
        assert_eq!(route(Some(ObservedProtocol::Stun)), "stun");
        for invalid in [
            "PROTOCOL,unknown,DIRECT",
            "DOMAIN,a,DIRECT,extended-matching,extended-matching",
            "IP-CIDR,192.0.2.0/24,DIRECT,extended-matching",
            "RULE-SET,one,DIRECT,src,extended-matching",
        ] {
            assert!(parse_clash_rule(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn classical_traffic_preserves_unknown_and_refreshes_observation_requirements() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("active.txt");
        let unused = temp.path().join("unused.txt");
        std::fs::write(&path, "HOSTNAME-TYPE,IPv4").unwrap();
        std::fs::write(&unused, "PROTOCOL,HTTP\nPROTOCOL,STUN").unwrap();
        let profile = Config::import_json(
            &nextjson::to_string(&nextjson::json!({
                "rule-providers": {
                    "active":{"type":"file","behavior":"classical","path":path.to_str().unwrap()},
                    "unused":{"type":"file","behavior":"classical","path":unused.to_str().unwrap()}
                },
                "rules":["NOT,((RULE-SET,active)),REJECT", "RULE-SET,active,DIRECT", "MATCH,DIRECT"]
            }))
            .unwrap(),
        )
        .unwrap();
        let router = Router::new_with_providers(
            Arc::new(RwLock::new(profile.config)),
            profile.rule_providers.clone(),
        )
        .unwrap();
        let manager = router.rule_provider_manager();
        let provider = manager.get_provider("active").unwrap();
        let ip = "203.0.113.12".parse().unwrap();
        let named = RouteRequest {
            domain: Some("cdn.example.net"),
            dst_port: Some(443),
            ..Default::default()
        };
        let literal = RouteRequest {
            dst_ip: Some(ip),
            ..Default::default()
        };
        let needs = || {
            (
                router.should_sniff(ip),
                router.should_sniff_name("cdn.example.net"),
                router.inspects_datagrams(),
            )
        };
        let update = |s: &str| {
            std::fs::write(&path, s).unwrap();
            provider.update().unwrap();
        };
        assert_eq!(needs(), (false, false, false));
        assert_eq!(
            router.route_with_hint(&literal, named.domain).rule_index,
            Some(1)
        );
        assert_eq!(router.route(&named).rule_index, Some(0));
        assert_eq!(router.route(&RouteRequest::default()).rule_index, Some(2));
        update("NOT,((OR,((PROTOCOL,HTTPS),(DEST-PORT,80))))");
        assert_eq!(needs(), (true, true, false));
        assert_eq!(router.route(&named).rule_index, Some(2));
        assert_eq!(
            router
                .route(&RouteRequest {
                    dst_port: Some(80),
                    ..named
                })
                .rule_index,
            Some(0)
        );
        for (url, index) in [
            ("https://cdn.example.net/", 0),
            ("http://cdn.example.net/", 1),
        ] {
            let http = HttpContext {
                method: "GET",
                url: Some(url),
                user_agent: None,
            };
            assert_eq!(
                router.route_http(&named, None, http).rule_index,
                Some(index)
            );
        }
        update(
            "AND,((PROTOCOL,UDP),(HOSTNAME-TYPE,DOMAIN),(NOT,((PROTOCOL,QUIC))))\nDOMAIN,override.example.net",
        );
        assert_eq!(needs(), (true, false, true));
        let udp = RouteRequest {
            network: Network::Udp,
            ..named
        };
        let route = |p| {
            router
                .route_filtered(&udp, None, None, p, None, &mut |_| true)
                .rule_index
        };
        assert_eq!(route(None), Some(2));
        assert_eq!(route(Some(ObservedProtocol::Quic)), Some(0));
        assert_eq!(route(Some(ObservedProtocol::Stun)), Some(1));
        assert_eq!(
            router
                .route(&RouteRequest {
                    domain: Some("override.example.net"),
                    ..udp
                })
                .rule_index,
            Some(1)
        );
        assert_eq!(router.route(&named).rule_index, Some(0));
        for invalid in [
            "PROTOCOL,tcp",
            "PROTOCOL,DoH",
            "PROTOCOL,HTTPS,DIRECT",
            "HOSTNAME-TYPE,ipv4",
            "HOSTNAME-TYPE,DOMAIN,no-resolve",
            "NOT,((PROTOCOL,quic))",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(provider.update().is_err(), "{invalid}");
            assert_eq!(needs(), (true, false, true));
            assert_eq!(route(Some(ObservedProtocol::Stun)), Some(1));
        }
        manager.remove_provider("active");
        assert_eq!(needs(), (false, false, false));
        assert_eq!(route(Some(ObservedProtocol::Stun)), Some(2));
        std::fs::write(&path, "PROTOCOL,QUIC").unwrap();
        manager.add_provider(provider.config().clone()).unwrap();
        assert_eq!(needs(), (false, false, true));
        assert_eq!(route(Some(ObservedProtocol::Quic)), Some(1));
        // Updating an externally retained old provider cannot affect the replacement.
        update("PROTOCOL,HTTPS");
        assert_eq!(needs(), (false, false, true));
        assert_eq!(route(Some(ObservedProtocol::Quic)), Some(1));
    }

    #[test]
    fn subrule_provider_refresh_tracks_process_lookups_for_text_and_decoded_rules() {
        use crate::engine::rule_provider::RuleMatchInput;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("nested.txt");
        let unused = temp.path().join("unused.txt");
        std::fs::write(&path, "PROTOCOL,HTTPS").unwrap();
        std::fs::write(&unused, "PROCESS-NAME,other").unwrap();
        let profile = Config::import_json(
            &nextjson::to_string(&nextjson::json!({
                "rule-providers": {
                    "nested":{"type":"file","behavior":"classical","path":path.to_str().unwrap()},
                    "unused":{"type":"file","behavior":"classical","path":unused.to_str().unwrap()}
                },
                "sub-rules":{"web":["RULE-SET,nested,REJECT"]},
                "rules":["SUB-RULE,(MATCH),web", "MATCH,DIRECT"]
            }))
            .unwrap(),
        )
        .unwrap();
        let router = Router::new_with_providers(
            Arc::new(RwLock::new(profile.config)),
            profile.rule_providers,
        )
        .unwrap();
        let manager = router.rule_provider_manager();
        let provider = manager.get_provider("nested").unwrap();
        let needs = || {
            let flags = router.rules.read().providers.observations(manager);
            (
                flags.process(),
                flags.sniff_name(),
                flags.sniff_ip(),
                flags.datagrams(),
            )
        };
        let query = RuleMatchInput {
            process_name: Some("browser"),
            ..Default::default()
        };
        assert_eq!(needs(), (false, true, true, false));
        assert_eq!(provider.evaluate(&query, None), None);
        assert_eq!(
            provider.evaluate(&query, Some(ObservedProtocol::Https)),
            Some(true)
        );
        assert!(!provider.matches(&query));
        for (source, expected, matched) in [
            ("PROCESS-NAME,browser", (true, false, false, false), true),
            (
                r#"{"version":1,"rules":[{"domain":["www.test"]}]}"#,
                (false, false, true, false),
                false,
            ),
            (
                r#"{"version":1,"rules":[{"process_name":["browser"]}]}"#,
                (true, false, false, false),
                true,
            ),
            ("PROTOCOL,STUN", (false, false, false, true), false),
        ] {
            std::fs::write(&path, source).unwrap();
            provider.update().unwrap();
            assert_eq!(needs(), expected, "{source}");
            assert_eq!(
                router
                    .owner_requirement(false, ([127, 0, 0, 1], 4000).into())
                    .is_some(),
                expected.0
            );
            assert_eq!(provider.matches(&query), matched);
            let request = RouteRequest {
                process_name: query.process_name,
                ..Default::default()
            };
            assert_eq!(
                router.route(&request).outbound == "REJECT",
                matched,
                "{source}"
            );
        }
    }

    #[test]
    fn classical_extended_matching_keeps_the_original_target_type() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("extended.txt");
        std::fs::write(
            &path,
            "AND,((HOSTNAME-TYPE,IPv4),(DOMAIN,cdn.example.org),(PROTOCOL,TCP))",
        )
        .unwrap();
        let path_json = nextjson::to_string(&path.to_str().unwrap()).unwrap();
        let profile = Config::import_json(&format!(
            r#"{{
            "rule-providers":{{"set":{{"type":"file","behavior":"classical","path":{path_json}}}}},
            "rules":["RULE-SET,set,REJECT,extended-matching", "MATCH,DIRECT"]
        }}"#
        ))
        .unwrap();
        let router = Router::new_with_providers(
            Arc::new(RwLock::new(profile.config)),
            profile.rule_providers,
        )
        .unwrap();
        for (name, hit) in [
            ("203.0.113.12", true),
            ("printer.test", false),
            ("printer", false),
        ] {
            let request = RouteRequest {
                domain: Some(name),
                ..Default::default()
            };
            assert_eq!(router.route(&request).outbound, "DIRECT");
            assert_eq!(
                router
                    .route_with_hint(&request, Some("cdn.example.org"))
                    .outbound
                    == "REJECT",
                hit
            );
        }
    }

    #[test]
    fn pre_matching_mixed_provider_checks_refreshes_and_missing_fields() {
        struct DnsCalls(AtomicU64);
        impl crate::common::socket::HostResolver for DnsCalls {
            fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(vec!["192.0.2.99:0".parse().unwrap()])
            }
        }
        let dns = Arc::new(DnsCalls(AtomicU64::new(0)));
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("early.txt");
        let path_json = nextjson::to_string(&path.to_string_lossy().as_ref()).unwrap();
        let profile = Config::import_json(&format!(r#"{{
            "rule-providers":{{"early":{{"type":"file","behavior":"classical","path":{path_json}}}}},
            "rules":["MATCH,DIRECT", "AND,((DOMAIN-SUFFIX,example.org),(RULE-SET,early)),REJECT-DROP,pre-matching",
                     "NOT,((RULE-SET,early)),REJECT-NO-DROP,pre-matching"]
        }}"#)).unwrap();
        let good = "DOMAIN,ads.example.org\nAND,((DOMAIN,updates.example.org),(NOT,((DEST-PORT,443))))\nOR,((SRC-IP,192.0.2.4),(IP-CIDR6,2001:db8::/32,no-resolve))";
        std::fs::write(&path, good).unwrap();
        let router = Router::build(
            Arc::new(RwLock::new(profile.config.clone())),
            profile.rule_providers.clone(),
            Some(LocalRouting {
                mode: AtomicI32::new(proxy_mode::RULE),
                dial: DialContext::new(Some(dns.clone()), false),
            }),
        )
        .unwrap();
        let check = |domain, port: Option<u16>, src| {
            router.pre_rejects(RouteRequest {
                domain: Some(domain),
                dst_ip: port.map(|_| "203.0.113.8".parse().unwrap()),
                dst_port: port,
                src_ip: src,
                ..Default::default()
            })
        };
        let source = Some("192.0.2.6".parse().unwrap());
        assert_eq!(
            check("ads.example.org", None, None),
            Some(PreRejection::Drop)
        );
        assert_eq!(check("updates.example.org", None, None), None);
        assert_eq!(
            check("updates.example.org", Some(443), source),
            Some(PreRejection::NoDrop)
        );
        assert_eq!(
            check("updates.example.org", Some(80), source),
            Some(PreRejection::Drop)
        );
        assert_eq!(
            check(
                "other.example.org",
                Some(443),
                Some("192.0.2.4".parse().unwrap())
            ),
            Some(PreRejection::Drop)
        );
        let provider = router
            .rule_provider_manager()
            .get_provider("early")
            .unwrap();
        // A reload with unchanged scope and settings must not reread the file.
        std::fs::remove_file(&path).unwrap();
        let same = router
            .prepare_reload(&profile.config, profile.rule_providers.clone())
            .unwrap();
        assert!(Arc::ptr_eq(&same.providers["early"], &provider));
        router.install_rules(same);
        std::fs::write(&path, "DOMAIN,ads.example.org\nIP-CIDR,192.0.2.0/24\nNOT,((NOT,((DOMAIN,other.example.org))))").unwrap();
        provider.update().unwrap();
        assert_eq!(
            check("ads.example.org", None, None),
            Some(PreRejection::Drop)
        );
        assert_eq!(
            check("other.example.org", None, None),
            Some(PreRejection::Drop)
        );
        assert_eq!(check("unknown.example.org", None, None), None);
        assert_eq!(
            check("unknown.example.org", Some(443), source),
            Some(PreRejection::NoDrop)
        );
        assert_eq!(
            router.pre_rejects(RouteRequest {
                dst_ip: Some("203.0.113.8".parse().unwrap()),
                dst_port: Some(443),
                ..Default::default()
            }),
            None
        );
        assert_eq!(dns.0.load(Ordering::Relaxed), 0);
        for invalid in [
            "PROCESS-NAME,app",
            "NETWORK,tcp",
            "HOSTNAME-TYPE,IPv4",
            "PROTOCOL,TCP",
            "NOT,((PROTOCOL,QUIC))",
            "DOMAIN-REGEX,.*",
            "DOMAIN,example.org,DIRECT",
            "AND,((NOT,((PROCESS-PATH,app))),(DOMAIN,other.test))",
            "IP-CIDR,bad",
            r#"{"version":1,"rules":[{"network":"tcp"}]}"#,
        ] {
            let payload = if invalid.starts_with('{') {
                invalid.to_owned()
            } else {
                format!("DOMAIN,other.test\n{invalid}")
            };
            std::fs::write(&path, payload).unwrap();
            assert!(provider.update().is_err(), "{invalid}");
            assert_eq!(
                check("ads.example.org", None, None),
                Some(PreRejection::Drop)
            );
        }
        std::fs::write(
            &path,
            r#"{"version":1,"rules":[{"domain":"ads.example.org","port":443,"invert":true}]}"#,
        )
        .unwrap();
        provider.update().unwrap();
        assert_eq!(check("ads.example.org", None, None), None);
        assert_eq!(
            check("ads.example.org", Some(443), source),
            Some(PreRejection::NoDrop)
        );
        assert_eq!(
            check("other.example.org", None, None),
            Some(PreRejection::Drop)
        );

        let manager = router.rule_provider_manager();
        manager.remove_provider("early");
        assert_eq!(check("other.example.org", None, None), None);
        std::fs::write(&path, "PROCESS-NAME,app").unwrap();
        assert!(
            manager
                .add_provider(profile.rule_providers[0].clone())
                .is_err()
        );
        assert!(manager.get_provider("early").is_none());
        std::fs::write(&path, good).unwrap();
        manager
            .add_provider(profile.rule_providers[0].clone())
            .unwrap();
        assert_eq!(
            check("ads.example.org", None, None),
            Some(PreRejection::Drop)
        );
        assert_eq!(dns.0.load(Ordering::Relaxed), 0);

        // Scope changes cannot reuse a less restrictive cached provider.
        let mut ordinary = profile.config.clone();
        for rule in &mut ordinary.rules {
            rule.pre_matching = false;
        }
        std::fs::write(&path, "PROCESS-NAME,app").unwrap();
        router.install_rules(
            router
                .prepare_reload(&ordinary, profile.rule_providers.clone())
                .unwrap(),
        );
        assert!(
            router
                .prepare_reload(&profile.config, profile.rule_providers)
                .is_err()
        );
        assert_eq!(check("ads.example.org", Some(443), source), None);
    }

    #[test]
    fn pre_matching_logic_waits_for_missing_flow_fields() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let profile = Config::import_yaml(
            r#"rules:
  - MATCH,DIRECT
  - 'AND,((DOMAIN,cdn.example.org),(NOT,((DEST-PORT,443)))),REJECT,pre-matching'
  - 'AND,((SRC-IP,192.0.2.8),(SRC-PORT,2345),(DEST-PORT,443)),REJECT,pre-matching'
  - {match: 'OR,((DOMAIN,ads.example.org),(DEST-PORT,1234))', action: reject, pre-matching: true}
"#,
        )
        .unwrap();
        let router =
            Router::new_with_providers(Arc::new(RwLock::new(profile.config)), vec![]).unwrap();
        let mut request = RouteRequest {
            domain: Some("cdn.example.org"),
            ..Default::default()
        };
        assert!(router.pre_rejects(request).is_none());
        request.dst_port = Some(80);
        assert_eq!(router.pre_rejects(request), Some(PreRejection::Reject));
        request.dst_port = Some(443);
        assert!(router.pre_rejects(request).is_none());
        request.src_ip = Some("192.0.2.8".parse().unwrap());
        request.src_port = Some(2345);
        assert_eq!(router.pre_rejects(request), Some(PreRejection::Reject));
        assert_eq!(router.route(&request).rule_index, Some(2));
        assert!(
            router
                .pre_rejects(RouteRequest {
                    domain: Some("ads.example.org"),
                    ..Default::default()
                })
                .is_some()
        );
        assert_eq!(router.rule_hits(), [0, 1, 2, 1]);
        for invalid in [
            "AND,((DOMAIN,example.org),(PROTOCOL,QUIC)),REJECT,pre-matching",
            "NOT,((DST-PORT,53,pre-matching)),REJECT",
            "DOMAIN,example.org,DIRECT,pre-matching",
            "PROTOCOL,TCP,REJECT,pre-matching",
        ] {
            assert!(parse_clash_rule(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn unknown_datagrams_do_not_match_negated_protocols() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router(
            [
                "NOT,((OR,((PROTOCOL,QUIC),(DEST-PORT,53)))),non-quic",
                "AND,((PROTOCOL,QUIC),(NOT,((PROTOCOL,STUN)))),quic",
                "OR,((PROTOCOL,STUN),(DEST-PORT,53)),dns",
                "NOT,((AND,((PROTOCOL,QUIC),(DEST-PORT,9999)))),other",
                "MATCH,DIRECT",
            ]
            .map(|line| parse_clash_rule(line).unwrap())
            .into(),
        );
        let route = |port, protocol| {
            let request = RouteRequest {
                network: Network::Udp,
                dst_port: Some(port),
                ..Default::default()
            };
            router
                .route_filtered(&request, None, None, protocol, None, &mut |_| true)
                .outbound
        };
        assert_eq!(route(9999, None), "DIRECT");
        assert_eq!(route(443, None), "other");
        assert_eq!(route(53, None), "dns");
        assert_eq!(route(443, Some(ObservedProtocol::Quic)), "quic");
        assert_eq!(route(443, Some(ObservedProtocol::Stun)), "non-quic");
    }

    #[test]
    fn tunnel_protocol_is_distinct_from_a_visible_url_and_the_connect_authority() {
        use crate::engine::config::parse_clash_rule;
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router([
            "URL-REGEX,.*,url",
            "AND,((DOMAIN,api.example.org,extended-matching),(DEST-PORT,443),(NOT,((PROTOCOL,HTTPS)))),REJECT",
            "PROTOCOL,HTTPS,web",
        ].map(|line| parse_clash_rule(line).unwrap()).into());
        assert!(!router.inspects_datagrams());
        let request = RouteRequest {
            domain: Some("service.example.org"),
            dst_port: Some(443),
            ..Default::default()
        };
        let connect = HttpContext {
            method: "CONNECT",
            url: None,
            user_agent: None,
        };
        for http in [None, Some(connect)] {
            let mut observation = crate::flow::sniff::Observation {
                name: Some("api.example.org".into()),
                ..Default::default()
            };
            assert_eq!(
                router.route_tunnel(&request, &observation, http).outbound,
                "DIRECT"
            );
            observation.protocol = Some(ObservedProtocol::Http);
            assert_eq!(
                router.route_tunnel(&request, &observation, http).outbound,
                "REJECT"
            );
            observation.protocol = Some(ObservedProtocol::Https);
            assert_eq!(
                router.route_tunnel(&request, &observation, http).outbound,
                "web"
            );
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
    #[cfg(feature = "tailscale")]
    fn private_mesh_routes_only_the_chosen_rosters_exact_hosts_across_reload() {
        use crate::protocol::tailscale::key;
        let mode = ModeGuard::pin(proxy_mode::RULE);
        let private = key::format_private(&key::generate_private_key().unwrap());
        let peer = key::format_node_public(&key::public_from_private(
            &key::generate_private_key().unwrap(),
        ));
        let source = format!(
            r#"{{"proxies":[{{"name":"private","type":"tailscale","node-key":"{private}",
            "mesh":{{"listen-port":42000,"addresses":["10.2.0.1","fd01:7::1"],"peers":[
                {{"key":"{peer}","name":"remote","addresses":["10.2.0.2/32","fd01:7::2/128"]}}]}}}},
            {{"name":"other","type":"socks5","server":"127.0.0.1","port":1080}}],
            "rules":["DST-PORT,22,REJECT","DST-PORT,80,other","MATCH,private"]}}"#
        );
        let profile = Config::import_json(&source).unwrap();
        let router = Router::new(Arc::new(RwLock::new(profile.config))).unwrap();
        let route = |ip: &str, port| {
            router
                .route(&RouteRequest {
                    dst_ip: Some(ip.parse().unwrap()),
                    dst_port: Some(port),
                    ..Default::default()
                })
                .outbound
        };
        for ip in ["10.2.0.2", "fd01:7::2"] {
            assert_eq!(route(ip, 443), "private");
            assert_eq!(route(ip, 80), "DIRECT");
            assert_eq!(route(ip, 22), "REJECT");
        }
        for ip in [
            "10.2.0.1",
            "fd01:7::1",
            "fd01:7::3",
            "127.0.0.1",
            "::ffff:10.2.0.2",
            "fe80::2",
        ] {
            assert_eq!(route(ip, 443), "DIRECT");
        }
        let next = Config::import_json(&source.replace("fd01:7::2/128", "fd01:7::3/128")).unwrap();
        router.install_rules(router.prepare_reload(&next.config, vec![]).unwrap());
        assert_eq!(route("fd01:7::2", 443), "DIRECT");
        assert_eq!(route("fd01:7::3", 443), "private");
        mode.set(proxy_mode::GLOBAL);
        assert_eq!(route("fd01:7::3", 443), "DIRECT");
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
                #[cfg(feature = "tailscale")]
                private_peers: HashMap::new(),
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
                #[cfg(feature = "tailscale")]
                private_peers: HashMap::new(),
            }),
            geoip_manager: Arc::new(StubCountryMatcher),
            local: None,
            rule_provider_manager: Arc::new(RuleProviderManager::new()),
        }
    }

    #[test]
    fn local_pid_rules_match_ranges_without_aliasing_missing_owners_or_uids() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router(vec![
            rule(RuleType::ProcessPid, "1024/2048-2050", "REJECT"),
            rule(RuleType::Match, "", "DIRECT"),
        ]);
        for (pid, expected) in [
            (None, "DIRECT"),
            (Some(0), "DIRECT"),
            (Some(1024), "REJECT"),
            (Some(2048), "REJECT"),
            (Some(2050), "REJECT"),
            (Some(2051), "DIRECT"),
        ] {
            let request = RouteRequest {
                pid,
                uid: Some(1024),
                ..Default::default()
            };
            assert_eq!(router.route(&request).outbound, expected);
        }
        for invalid in ["0", "203-1", "-1", "abc", "4294967296"] {
            let config = format!("rules: ['PROCESS-PID,{invalid},REJECT']");
            assert!(Config::import_yaml(&config).is_err(), "accepted {invalid}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_loopback_pid_matches_only_the_client_socket_without_an_image_query() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let pid = std::process::id();
        let router = rule_table_router(vec![
            rule(RuleType::ProcessPid, &pid.to_string(), "REJECT"),
            rule(RuleType::Match, "", "DIRECT"),
        ]);
        let peer = "127.0.0.1:30000".parse().unwrap();
        assert!(router.redirect_image(pid, peer).is_none());
        let executable = std::env::current_exe().unwrap();
        let name = executable.file_name().unwrap().to_str().unwrap();
        let by_name = rule_table_router(vec![rule(RuleType::ProcessName, name, "REJECT")]);
        assert_eq!(
            by_name.redirect_image(pid, peer).as_deref(),
            executable.to_str()
        );
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let server = std::net::TcpListener::bind(address).unwrap();
            let _client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (stream, peer) = server.accept().unwrap();
            let owner = router.tcp_identity(None, peer, &stream);
            assert_eq!(owner.pid, Some(pid));
            assert!(owner.name.is_none() && owner.path.is_none());
            assert_eq!(
                router
                    .route(&RouteRequest::default().with_owner(&owner))
                    .outbound,
                "REJECT"
            );
            let udp = std::net::UdpSocket::bind(address).unwrap();
            let owner =
                router
                    .inbound_identity(None, Network::Udp, udp.local_addr().unwrap(), || Some(peer));
            assert_eq!(owner.pid, Some(pid));
            let remote = router.inbound_identity(
                None,
                Network::Tcp,
                "192.0.2.1:443".parse().unwrap(),
                || panic!("remote client lookup"),
            );
            assert!(remote.pid.is_none());
        }
    }

    #[test]
    fn proxy_owner_skips_remote_peers_and_unused_lookups() {
        let mode = ModeGuard::pin(proxy_mode::RULE);
        let local = ([127, 0, 0, 1], 4000).into();
        let remote = ([192, 0, 2, 1], 4000).into();
        let unused = rule_table_router(vec![rule(RuleType::Match, "", "DIRECT")]);
        let active = rule_table_router(vec![rule(RuleType::ProcessName, "browser", "REJECT")]);
        let no_lookup = || panic!("unexpected listener lookup");
        for network in [Network::Tcp, Network::Udp] {
            unused.inbound_identity(None, network, local, no_lookup);
            active.inbound_identity(None, network, remote, no_lookup);
            let unknown = active.inbound_identity(None, network, local, || Some(remote));
            assert!(unknown.uid.is_none() && unknown.name.is_none() && unknown.path.is_none());
        }
        mode.set(proxy_mode::DIRECT);
        active.inbound_identity(None, Network::Tcp, local, no_lookup);
    }

    #[test]
    fn proxy_owner_cached_fields_follow_the_current_rule_table() {
        use super::super::process::{ConnectionOwner, Identity, Requirement};
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let client = ([127, 0, 0, 1], 1234).into();
        let router = rule_table_router(vec![]);
        let cache = ConnectionOwner::default();
        cache.get(Requirement::Process, || Identity {
            uid: Some(0),
            pid: Some(4312),
            name: Some("client".into()),
            path: Some("/client".into()),
        });
        cache.get(Requirement::Numeric, || Identity {
            uid: Some(0),
            ..Default::default()
        });
        let owner = || {
            router.cached_identity(
                None,
                Network::Udp,
                client,
                || panic!("redundant lookup"),
                &cache,
            )
        };
        for (predicate, process, uid) in [
            ("MATCH", false, false),
            ("PROCESS-NAME,client", true, true),
            ("UID,0", false, true),
            ("MATCH", false, false),
        ] {
            let profile = Config::import_yaml(&format!("rules: ['{predicate},REJECT']")).unwrap();
            router.install_rules(router.prepare_reload(&profile.config, vec![]).unwrap());
            assert_eq!(owner().is_some(), uid);
            assert_eq!(
                owner().and_then(|o| o.name.as_deref()),
                process.then_some("client")
            );
            assert_eq!(
                owner().and_then(|o| o.path.as_deref()),
                process.then_some("/client")
            );
            assert_eq!(owner().and_then(|o| o.uid), uid.then_some(0));
        }
    }

    #[cfg(any(target_os = "windows", target_os = "linux"))]
    #[test]
    fn proxy_owner_resolves_the_client_and_preserves_tun_endpoints() {
        use crate::flow::tun_bridge::Flow;
        use std::net::{TcpListener, UdpSocket};
        let mode = ModeGuard::pin(proxy_mode::RULE);
        let exe = std::env::current_exe().unwrap();
        let app = exe.file_name().unwrap().to_str().unwrap();
        let router = rule_table_router(vec![rule(RuleType::ProcessName, app, "REJECT")]);
        let endpoints = ["127.0.0.1:0", "[::1]:0"];
        for endpoint in endpoints {
            let listener = TcpListener::bind(endpoint).unwrap();
            let destination = listener.local_addr().unwrap();
            let client = TcpStream::connect(destination).unwrap();
            let (proxy, source) = listener.accept().unwrap();
            assert_eq!(client.local_addr().unwrap(), source);
            let cache = super::super::process::ConnectionOwner::default();
            mode.set(proxy_mode::DIRECT);
            let cached = || {
                router.cached_identity(
                    None,
                    Network::Tcp,
                    source,
                    || proxy.local_addr().ok(),
                    &cache,
                )
            };
            assert!(cached().is_none());
            mode.set(proxy_mode::RULE);
            let http = cached().unwrap();
            assert!(std::ptr::eq(http, cached().unwrap()));
            assert_eq!(http.path.as_deref(), exe.to_str());
            if let (SocketAddr::V4(src), SocketAddr::V4(dst)) = (source, destination) {
                let mapped = |a: std::net::SocketAddrV4| {
                    SocketAddr::new(a.ip().to_ipv6_mapped().into(), a.port())
                };
                assert_eq!(
                    router
                        .inbound_identity(None, Network::Tcp, mapped(src), || Some(mapped(dst)))
                        .name
                        .as_deref(),
                    Some(app)
                );
            }
            let owner = router.tcp_identity(None, source, &proxy);
            let request = RouteRequest {
                domain: Some("web.example"),
                ..Default::default()
            }
            .with_owner(&owner);
            assert_eq!(router.route(&request).outbound, "REJECT");
            let datagram = UdpSocket::bind(endpoint).unwrap();
            let udp =
                router.inbound_identity(None, Network::Udp, datagram.local_addr().unwrap(), || {
                    Some(destination)
                });
            assert_eq!(udp.name.as_deref(), Some(app));
            let flow = Flow {
                src: source,
                dst: destination,
                dscp: 0,
            };
            let original = router.inbound_identity(Some(flow), Network::Tcp, destination, || {
                panic!("TUN must use the original tuple")
            });
            assert_eq!(original.name.as_deref(), Some(app));
            let unrelated = router.tcp_identity(
                Some(Flow {
                    dst: source,
                    ..flow
                }),
                source,
                &proxy,
            );
            assert!(unrelated.name.is_none());
        }
    }

    #[test]
    fn dns_routing_during_reload_never_waits_or_defaults_to_direct() {
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let router = rule_table_router(vec![rule(RuleType::Match, "", "resolver-proxy")]);
        let lookup = || {
            router
                .route_dns(
                    ([192, 0, 2, 53], 443).into(),
                    Some("dns.example"),
                    crate::dns::UpstreamProtocol::Https,
                )
                .unwrap()
        };
        let reader = router.rules.read();
        assert_eq!(lookup(), "resolver-proxy");
        drop(reader);
        std::thread::scope(|scope| {
            let writer = router.rules.write();
            let (tx, rx) = std::sync::mpsc::channel();
            scope.spawn(move || tx.send(lookup()).unwrap());
            let result = rx.recv_timeout(Duration::from_secs(2));
            drop(writer);
            assert_eq!(result.unwrap(), "REJECT");
        });
        assert_eq!(lookup(), "resolver-proxy");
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
                    #[cfg(feature = "tailscale")]
                    private_peers: HashMap::new(),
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
                    #[cfg(feature = "tailscale")]
                    private_peers: HashMap::new(),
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
                    #[cfg(feature = "tailscale")]
                    private_peers: HashMap::new(),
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
                    #[cfg(feature = "tailscale")]
                    private_peers: HashMap::new(),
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
        for address in [v4, v6, "::ffff:10.2.3.4".parse().unwrap()] {
            for start in 0..=table.len() {
                let expected = table.iter().enumerate().skip(start).find_map(|(i, rule)| {
                    (rule.no_resolve && rule.matches_ip(address)).then_some(i)
                });
                assert_eq!(table.networks.first(address, start), expected);
            }
        }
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
