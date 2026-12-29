//! The engine's own resolver: which servers answer the names the engine dials.
//!
//! Subscription profiles routinely route their **own node domains** through a
//! private resolver (a `nameserver-policy` entry, e.g.
//! `+.v51124-6.qpon: tcp://<host>:8080`). The public DNS either has no record
//! for those names or hands back a decoy address — a system-resolver lookup
//! then fails instantly (NXDOMAIN) or dials the wrong host, which surfaces as
//! "every VMess connection dies silently in a quarter second". A profile that
//! carries the policy expects it to be honoured; the engine must as well.
//!
//! # What this module owns, and what RecurseX owns
//!
//! RecurseX implements the wire codec, cache, DNSSEC validation, forwarding
//! (UDP/TCP/DoT/DoH/DoH3/DoQ/MASQUE), request coalescing and retransmission.
//! Corduit scopes persistent caches by role and profile, and adapts these inputs.
//!
//! 1. **The profile's shape.** A profile names its servers with a scheme —
//!    `https://dns.google/dns-query` — and RecurseX refuses a hostname
//!    upstream on principle, because a resolver that has to ask
//!    `/etc/resolv.conf` what its own servers are is not a resolver. Bridging
//!    that is [`crate::dns::upstream`] plus the bootstrap set built here.
//! 2. **Country-based answer filtering.** RecurseX ships no country database,
//!    so only an active country matcher needs a separate fallback resolver.
//!    Otherwise RecurseX routes and caches the final answer in one resolver.
//! 3. **The dial path's error type.** Keep DNS negatives distinct from I/O
//!    failures and reject unusable fallback addresses before dialing.
//!
//! # Why the resolver is built lazily
//!
//! A profile that names a DoH server by hostname cannot be turned into a
//! RecurseX configuration without a lookup, and the engine is routinely
//! configured before the network is up. So configuration only *validates* and
//! stores a plan; the resolver, its sockets and its maintenance thread appear
//! on the first lookup, and a failed attempt is retried on a slow timer instead
//! of being re-attempted once per dial.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use recurse_x::cache::CacheConfig;
use recurse_x::cidr::IpCidr;
use recurse_x::forward::Forwarder;
use recurse_x::hosts::HostsTable;
use recurse_x::pattern::DomainPattern;
use recurse_x::resolver::{DnsPolicy, EngineConfig, ResolverConfig, UpstreamGroups};
use recurse_x::routing::{FallbackFilter, NameserverPolicy, Route};
use recurse_x::{ErrorKind, Name, Rcode, Resolver, RrType};
use tracing::{debug, info, warn};

use crate::common::socket::DnsRole;
use crate::dns::bogon;
use crate::dns::pattern::{LOOPBACK, is_localhost};
use crate::dns::persistence::{SnapshotStore, SnapshotWriter};
use crate::dns::upstream::{Upstream, UpstreamProtocol};
use crate::dns::{DnsPersistence, DnssecTrustAnchor};

#[path = "address.rs"]
mod address;
use address::RoutedQuery;
#[path = "policy.rs"]
mod policy;
#[path = "proxied.rs"]
pub(crate) mod proxied;
pub(crate) use policy::{ClientPolicy, PolicyLookup};
use policy::{Dispatch, Selection};

/// One upstream group can serve multiple selectors. Check equivalent spellings
/// before assigning precedence so the same domain cannot silently choose a
/// different resolver according to its spelling or map iteration order.
pub(crate) fn compile_nameserver_policy<'a>(
    entries: impl Iterator<Item = (&'a str, usize)>,
) -> Result<(NameserverPolicy, Dispatch), &'static str> {
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let mut descendants = HashSet::new();
    let mut live = std::collections::BTreeMap::new();
    let mut ordered = std::collections::BTreeMap::new();
    for (key, group) in entries {
        for selector in key.split(',').map(str::trim) {
            use crate::common::domain::{MAX_ORDERED_DNS, dns_policy_key, ordered_dns_selector};
            if let Some((index, pattern)) = ordered_dns_selector(selector)? {
                if !seen.insert(dns_policy_key(&pattern))
                    || ordered.insert(index, (pattern, group)).is_some()
                {
                    return Err("duplicate ordered DNS pattern or ordinal");
                }
                if ordered.len() > MAX_ORDERED_DNS {
                    return Err("too many ordered DNS patterns");
                }
                continue;
            }
            if let Some(source) = crate::common::domain::DomainSelector::parse(selector)? {
                if live.insert(source, group).is_some() {
                    return Err("duplicate live selector");
                }
                if live.len() > 64 {
                    return Err("more than 64 live DNS selectors");
                }
                continue;
            }
            if selector.contains(':') {
                return Err("unknown DNS selector");
            }
            let pattern = DomainPattern::parse(selector).map_err(|_| "invalid domain selector")?;
            if matches!(pattern, DomainPattern::Any) {
                return Err("use nameservers for the default route");
            }
            let canonical = pattern.to_string();
            if let Some(base) = canonical.strip_prefix("*.*.")
                && !base.contains('*')
            {
                descendants.insert(Name::from_ascii(base).map_err(|_| "invalid wildcard base")?);
            }
            if !seen.insert(canonical) {
                return Err("duplicate domain selector");
            }
            rules.push((selector.to_owned(), group));
        }
    }
    rules.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    let routes = NameserverPolicy::new(&rules).map_err(|_| "invalid nameserver policy")?;
    let mut dispatch = Dispatch::new(live);
    for (index, (pattern, group)) in ordered {
        dispatch.add_ordered(index, pattern, group);
    }
    // RecurseX 0.2.7 counts both stars in *.*.example.org. That pattern
    // outranks an exact first-level child, but never a deeper exact name.
    // Only these collisions need a separate resolver choice. Index them
    // once, without comparing every exact name with every wildcard.
    if !descendants.is_empty() {
        for (pattern, group) in routes.rules() {
            if let DomainPattern::Exact(name) = pattern
                && name
                    .parent()
                    .is_some_and(|base| descendants.contains(&base))
            {
                dispatch.pin_exact(name.clone(), *group);
            }
        }
    }
    Ok((routes, dispatch))
}

/// Per-resolution default. Bootstrap and a country-filter retry are separate calls.
const QUERY_BUDGET_MS: u64 = 5_000;

/// Budget for resolving an upstream's own hostname.
///
/// Shorter than [`QUERY_BUDGET_MS`] on purpose: this runs while the dial that
/// needed it is waiting, and a bootstrap that cannot answer in three seconds
/// will not answer usefully at all.
const BOOTSTRAP_BUDGET_MS: u64 = 3_000;

/// How long to wait after a failed build before trying again.
///
/// Without it, a profile whose upstream is a hostname would re-run a doomed
/// lookup on every single dial — the exact shaping that turns a broken
/// bootstrap into a DNS flood at the moment the network is least able to
/// absorb one.
const BUILD_RETRY: Duration = Duration::from_secs(30);

/// A country-code matcher, boxed so a resolver can live in a process static.
pub type CountryLookup = Arc<dyn Fn(&str, IpAddr) -> bool + Send + Sync>;

/// What makes a primary answer not worth using.
///
/// These configured heuristics identify addresses to retry elsewhere; they
/// do not authenticate answers or reliably detect poisoning. All
/// four signals are cheap; none of them requires the other.
#[derive(Debug, Default, Clone)]
struct SuspectPolicy {
    /// Any private, loopback, link-local, CGNAT or otherwise bogus address
    /// makes the whole answer suspect.
    ///
    /// Private answers can be legitimate, and forged answers can be public.
    /// Apply this heuristic only when the profile explicitly arms fallback.
    bogus: bool,
    /// Explicit networks that make an answer suspect.
    networks: Vec<IpCidr>,
    /// Compiled RecurseX patterns shared by dial and listener routing.
    domains: Vec<DomainPattern>,
    /// Countries whose addresses may be accepted from the primary servers.
    countries: Vec<String>,
}

impl SuspectPolicy {
    fn is_empty(&self) -> bool {
        !self.bogus
            && self.networks.is_empty()
            && self.domains.is_empty()
            && self.countries.is_empty()
    }

    fn rejects_addresses(&self, ips: &[IpAddr]) -> bool {
        (self.bogus && bogon::contains_bogon(ips))
            || self.networks.iter().any(|net| {
                ips.iter()
                    .any(|ip| net.contains(*ip) || net.contains(ip.to_canonical()))
            })
    }

    /// Domain rules have already selected the route before either family runs.
    fn rejects_primary(&self, ips: &[IpAddr], country: Option<&CountryLookup>) -> bool {
        self.rejects_addresses(ips)
            || country.is_some_and(|matches| {
                !self.countries.is_empty()
                    && ips
                        .iter()
                        .any(|ip| !self.countries.iter().any(|code| matches(code, *ip)))
            })
    }
}

pub(crate) fn default_query_budget_ms() -> u64 {
    QUERY_BUDGET_MS
}
pub(crate) fn default_max_ttl_cap() -> u32 {
    CacheConfig::default().max_ttl_cap
}
pub(crate) fn default_negative_ttl_cap() -> u32 {
    CacheConfig::default().negative_ttl_cap
}
pub(crate) fn default_stale_window_secs() -> u32 {
    CacheConfig::default().stale_window_secs
}

/// Everything the resolver needs from a profile's DNS section.
#[derive(Debug, Clone)]
pub struct EngineDnsSettings {
    /// Enable AAAA lookups independently of upstream transport addresses.
    pub ipv6: bool,
    /// The profile's `nameservers`.
    pub nameservers: Vec<String>,
    /// The profile's `fallback`.
    pub fallback: Vec<String>,
    /// The profile's `default-nameserver`: resolvers used for the hostname of an
    /// upstream that is itself named by one.
    pub default_nameserver: Vec<String>,
    pub proxy_servers: Vec<String>,
    pub proxy_policy: HashMap<String, Vec<String>>,
    pub proxy_hosts: HashMap<String, IpAddr>,
    pub direct_servers: Vec<String>,
    pub direct_follow_policy: bool,
    /// Only explicit static IP mappings may replace a remote destination.
    pub use_local_host_item_for_proxy: bool,
    /// Apply the active router to primary and policy DNS transport endpoints.
    pub follow_outbound: bool,
    /// Race encrypted default resolvers even when DNS routing is disabled.
    pub concurrent_encrypted_dns: bool,
    /// `nameserver-policy`.
    pub policy: HashMap<String, Vec<String>>,
    /// `hosts`, already parsed.
    pub hosts: HashMap<String, IpAddr>,
    /// Static mappings containing more than one address, in source order.
    pub host_lists: HashMap<String, Vec<IpAddr>>,
    /// Exact local aliases, independent of static proxy destinations.
    pub aliases: HashMap<String, String>,
    /// `cache-size`.
    pub cache_size: usize,
    pub query_budget_ms: u64,
    pub max_ttl_cap: u32,
    pub negative_ttl_cap: u32,
    pub stale_window_secs: u32,
    pub dnssec: bool,
    pub dnssec_trust_anchors: Option<Vec<DnssecTrustAnchor>>,
    pub persist: Option<DnsPersistence>,
    /// `fallback-filter.geoip`.
    pub geoip: bool,
    /// `fallback-filter.geoip-code`.
    pub geoip_code: String,
    /// `fallback-filter.ipcidr`.
    pub fallback_ipcidr: Vec<String>,
    /// `fallback-filter.domain`.
    pub fallback_domain: Vec<String>,
}

impl Default for EngineDnsSettings {
    fn default() -> Self {
        Self {
            ipv6: true,
            nameservers: Vec::new(),
            fallback: Vec::new(),
            default_nameserver: Vec::new(),
            proxy_servers: Vec::new(),
            proxy_policy: HashMap::new(),
            proxy_hosts: HashMap::new(),
            direct_servers: Vec::new(),
            direct_follow_policy: false,
            use_local_host_item_for_proxy: false,
            follow_outbound: false,
            concurrent_encrypted_dns: false,
            policy: HashMap::new(),
            hosts: HashMap::new(),
            host_lists: HashMap::new(),
            aliases: HashMap::new(),
            cache_size: 4096,
            query_budget_ms: default_query_budget_ms(),
            max_ttl_cap: default_max_ttl_cap(),
            negative_ttl_cap: default_negative_ttl_cap(),
            stale_window_secs: default_stale_window_secs(),
            dnssec: false,
            dnssec_trust_anchors: None,
            persist: None,
            geoip: false,
            geoip_code: "CN".to_string(),
            fallback_ipcidr: Vec::new(),
            fallback_domain: Vec::new(),
        }
    }
}

/// Parse operator DS records with the same algorithm and digest checks as RecurseX.
pub(crate) fn trust_anchors(
    enabled: bool,
    supplied: Option<&[DnssecTrustAnchor]>,
) -> Result<Option<Vec<recurse_x::Record>>, &'static str> {
    let Some(anchors) = supplied else {
        return Ok(None);
    };
    if !enabled || !(1..=64).contains(&anchors.len()) {
        return Err("dns.dnssec-trust-anchors requires DNSSEC and 1..64 DS records");
    }
    let mut cfg = recurse_x::config::Config::default();
    cfg.engine.dnssec = Some(true);
    cfg.engine.dnssec_trust_anchors = Some(anchors.to_vec());
    let parsed = cfg
        .into_resolver_config()
        .map_err(|_| "invalid dns.dnssec-trust-anchors DS record")?;
    Ok(Some(parsed.engine.dnssec_trust_anchors))
}

#[derive(Default)]
struct Validation {
    enabled: bool,
    anchors: Option<Vec<recurse_x::Record>>,
}

impl Validation {
    fn engine(&self, budget: u64) -> EngineConfig {
        let mut engine = forwarding_engine_config(budget);
        engine.dnssec = self.enabled;
        if let Some(records) = &self.anchors {
            engine.dnssec_trust_anchors.clone_from(records);
        }
        engine
    }
}

/// The validated, network-free half of the resolver.
///
/// Split from [`EngineResolver`] so that "the profile makes sense" and "the
/// network is reachable" are different facts, reported at different times.
struct Plan {
    role: DnsRole,
    physical: bool,
    ipv6: bool,
    /// `nameservers`, in order.
    default: Vec<Upstream>,
    // These endpoints are owned exclusively by the proxy dispatcher.
    proxied: bool,
    /// `fallback`, in order.
    fallback: Vec<Upstream>,
    /// Keep every slot, including groups whose servers could not be resolved.
    policy: Vec<Vec<Upstream>>,
    routes: Option<NameserverPolicy>,
    /// `default-nameserver`, restricted to IP literals.
    bootstrap: Vec<Upstream>,
    /// Static answers, in RecurseX's own table so the resolver serves them
    /// before the cache and before any server.
    hosts: HostsTable,
    aliases: super::Aliases,
    pins_localhost_subtree: bool,
    cache: CacheConfig,
    validation: Validation,
    snapshots: Option<SnapshotStore>,
    query_budget_ms: u64,
    /// When a primary answer is not worth using.
    suspect: SuspectPolicy,
    /// Country matcher, `None` when unavailable or not configured.
    country: Option<CountryLookup>,
}

/// Where an upstream's own hostname is resolved.
enum Bootstrap {
    Resolver(Arc<Resolver>, bool),
    System,
    SystemIpv4,
}

impl Bootstrap {
    /// Resolve `host` to every usable address, preferring IPv4 in the result.
    ///
    /// A hostname-named upstream is represented by one RecurseX forwarder per
    /// address. Keeping both families lets RecurseX's selector move to IPv6
    /// when the preferred IPv4 path is unavailable, and avoids turning a
    /// dual-stack upstream into an IPv4-only dependency during bootstrap.
    fn resolve_all(&self, host: &str) -> Vec<IpAddr> {
        let Ok(name) = parse_name(host) else {
            return Vec::new();
        };
        if is_localhost(&name) {
            return LOOPBACK.to_vec();
        }
        match self {
            Bootstrap::Resolver(resolver, ipv6) => {
                let query = RoutedQuery::direct(
                    name,
                    Arc::clone(resolver),
                    courierust::courierust_net::outbound::generation(),
                );
                let (a, aaaa) = query.addresses(*ipv6).unwrap_or_default();
                crate::common::socket::unique_addresses(a.into_iter().chain(aaaa))
            }
            Bootstrap::SystemIpv4 => crate::dns::system::ipv4(host).unwrap_or_default(),
            Bootstrap::System => {
                let mut ips = crate::common::socket::resolve_system_ips(host).unwrap_or_default();
                ips.sort_by_key(IpAddr::is_ipv6);
                ips
            }
        }
    }
}

/// The live half: what a successful build produced.
struct Live {
    network: u64,
    snapshots: Vec<SnapshotWriter>,
    primary: Option<Arc<Resolver>>,
    // A policy answer must never outlive its primary's cache generation.
    groups: policy::GroupCaches,
    proxied: std::sync::OnceLock<proxied::Caches>,
    /// A separate cache is needed only for the country matcher, which RecurseX
    /// 0.2.7 cannot express. Ordinary fallback answers stay in `primary`.
    fallback: Option<Arc<Resolver>>,
    writers: Vec<std::thread::JoinHandle<()>>,
    retired: bool,
    next_attempt: Instant,
}

impl Default for Live {
    fn default() -> Self {
        Self {
            network: courierust::courierust_net::outbound::generation(),
            snapshots: Vec::new(),
            primary: None,
            groups: Default::default(),
            proxied: Default::default(),
            fallback: None,
            writers: Vec::new(),
            retired: false,
            next_attempt: Instant::now(),
        }
    }
}

/// A resolver over the profile's DNS settings, used for the engine's own
/// outbound server names.
pub struct EngineResolver {
    plan: Arc<Plan>,
    live: RwLock<Live>,
    dispatch: Dispatch,
    direct: Option<Box<Self>>,
    proxy: Option<Box<Self>>,
    proxy_hosts: Option<Box<HostsTable>>,
    direct_follow_policy: bool,
    use_local_host_item_for_proxy: bool,
}

impl crate::common::socket::HostResolver for EngineResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        EngineResolver::resolve(self, host, port)
    }

    fn resolve_for(&self, role: DnsRole, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.resolve_socket(role, host, port)
    }

    fn proxy_addresses(&self, host: &str) -> Option<&[IpAddr]> {
        if !self.use_local_host_item_for_proxy
            || host.len() > 254
            || !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
            || host.parse::<IpAddr>().is_ok()
        {
            return None;
        }
        // Exclude implicit localhost answers, node-only pins and cached DNS.
        self.plan.hosts.lookup(&parse_name(host).ok()?)
    }
}

impl EngineResolver {
    /// Build a resolver from just `nameservers` and `nameserver-policy`.
    ///
    /// The convenience constructor reports a malformed plan as `None`.
    /// Runtime profiles use `from_settings`, which keeps an explicit invalid
    /// upstream closed so callers cannot silently fall back to system DNS.
    pub fn new(nameservers: &[String], policy: &HashMap<String, Vec<String>>) -> Option<Self> {
        Self::from_settings(EngineDnsSettings {
            nameservers: nameservers.to_vec(),
            policy: policy.clone(),
            ..EngineDnsSettings::default()
        })
        .filter(|resolver| resolver.plan.routes.is_some())
    }

    /// Validate a DNS section into a resolver plan.
    ///
    /// Without servers, policies or static hosts the caller keeps its existing
    /// resolver. Hosts-only plans retain that same path for unmatched names.
    pub fn from_settings(settings: EngineDnsSettings) -> Option<Self> {
        Self::with_country_lookup(settings, |codes| {
            country_lookup(
                codes,
                crate::geodata::geoip::GeoIpManager::with_lazy_discovery(),
            )
        })
    }

    /// Construct the classifier only for profiles with an active country filter.
    /// Returning `None` keeps CIDR, domain and bogon checks enabled.
    pub fn with_country_lookup(
        settings: EngineDnsSettings,
        classifier: impl FnOnce(&[String]) -> Option<CountryLookup>,
    ) -> Option<Self> {
        super::transport::install();
        Self::build_plan(settings, classifier, DnsRole::General, &[])
    }

    fn build_plan(
        mut settings: EngineDnsSettings,
        classifier: impl FnOnce(&[String]) -> Option<CountryLookup>,
        role: DnsRole,
        inherited_bootstrap: &[Upstream],
    ) -> Option<Self> {
        let routed = proxied::outbound(&settings.nameservers);
        let follow = proxied::follow(
            settings.follow_outbound,
            settings.concurrent_encrypted_dns,
            &settings.nameservers,
            &settings.policy,
            &settings.fallback,
            settings.dnssec,
        );
        let valid_follow = follow.is_ok();
        let follow = follow.unwrap_or_default();
        let group = routed.ok().flatten();
        let default = if group.is_some() {
            settings
                .nameservers
                .iter()
                .filter_map(|s| Upstream::parse(s.split_once("#proxy=")?.0).ok())
                .collect()
        } else {
            parse_upstreams(&settings.nameservers, "nameservers")
        };
        let primary_proxied = group.is_some() || follow.primary;
        let mut proxied = (primary_proxied || !follow.policies.is_empty()).then(|| {
            proxied::ProxiedDns::new(
                group,
                settings.concurrent_encrypted_dns && !settings.follow_outbound,
                if primary_proxied { &default } else { &[] },
                settings.query_budget_ms,
            )
        });
        let fallback = parse_upstreams(&settings.fallback, "fallback");
        let mut bootstrap = bootstrap_candidates(
            &settings.default_nameserver,
            if primary_proxied { &[] } else { &default },
            &fallback,
        );
        if bootstrap.is_empty() {
            bootstrap.extend_from_slice(inherited_bootstrap);
            if settings.persist.is_some() {
                // Include the actual bootstrap policy in the snapshot namespace.
                settings
                    .default_nameserver
                    .extend(inherited_bootstrap.iter().map(ToString::to_string));
            }
        }
        let direct_servers = std::mem::take(&mut settings.direct_servers);
        let proxy_servers = std::mem::take(&mut settings.proxy_servers);
        let proxy_policy = std::mem::take(&mut settings.proxy_policy);
        // Only configured roles have a second plan. Forwarders and caches are
        // lazy. The shared hosts table is checked before a role is consulted.
        let child_plan = |role, nameservers: Vec<String>, policy: HashMap<String, Vec<String>>| {
            if nameservers.is_empty() && policy.is_empty() {
                return None;
            }
            let child = EngineDnsSettings {
                ipv6: settings.ipv6,
                nameservers,
                policy,
                default_nameserver: settings.default_nameserver.clone(),
                cache_size: settings.cache_size,
                query_budget_ms: settings.query_budget_ms,
                max_ttl_cap: settings.max_ttl_cap,
                negative_ttl_cap: settings.negative_ttl_cap,
                stale_window_secs: settings.stale_window_secs,
                dnssec: settings.dnssec,
                dnssec_trust_anchors: settings.dnssec_trust_anchors.clone(),
                persist: settings.persist.clone(),
                ..Default::default()
            };
            // Dedicated upstreams have no fallback classifier. A function item
            // keeps this instantiation independent of the caller's closure.
            fn no_country_filter(_: &[String]) -> Option<CountryLookup> {
                None
            }
            Self::build_plan(
                child,
                no_country_filter as fn(&[String]) -> _,
                role,
                &bootstrap,
            )
            .map(Box::new)
        };
        let direct = child_plan(DnsRole::Direct, direct_servers, HashMap::new());
        let proxy = child_plan(DnsRole::ProxyServer, proxy_servers, proxy_policy);
        let snapshots = SnapshotStore::for_profile(&settings);
        let anchors = trust_anchors(settings.dnssec, settings.dnssec_trust_anchors.as_deref());
        let mut valid = anchors.is_ok()
            && routed.is_ok()
            && valid_follow
            && (group.is_none()
                || (role == DnsRole::General
                    && proxy.is_some()
                    && proxy.as_ref().is_some_and(|r| !r.plan.default.is_empty())
                    && fallback.is_empty()
                    && !settings.dnssec))
            && default.len() == settings.nameservers.len()
            && fallback.len() == settings.fallback.len()
            && valid_transport_group(&default)
            && valid_transport_group(&fallback)
            && !(is_tunnel(&default) && !fallback.is_empty() && !is_tunnel(&fallback));
        let mut physical = super::physical::selected(&default);
        valid &= !super::physical::selected(&fallback);
        if physical {
            valid &= fallback.is_empty()
                && super::physical::validate(&settings.nameservers, true).is_ok();
        }
        let validation = Validation {
            enabled: settings.dnssec,
            anchors: anchors.unwrap_or_default(),
        };

        let mut entries: Vec<_> = settings.policy.into_iter().collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut policy = Vec::with_capacity(entries.len());
        // RecurseX reserves groups 0 and 1 for default and fallback.
        let routes = compile_nameserver_policy(
            entries
                .iter()
                .enumerate()
                .map(|(i, (key, _))| (key.as_str(), i + 2)),
        );
        let mut empty_answers = std::collections::BTreeSet::new();
        for (key, servers) in entries {
            if servers == ["rcode://success"]
                && key
                    .split(',')
                    .all(|item| item.trim().starts_with("rule-set:"))
            {
                empty_answers.insert(policy.len() + 2);
                policy.push(Vec::new());
                continue;
            }
            let mut group = parse_upstreams(&servers, "nameserver-policy");
            if super::physical::selected(&group) {
                physical = true;
                valid &= super::physical::validate(&servers, false).is_ok();
            }
            if group.len() != servers.len() || !valid_transport_group(&group) {
                // Keep the policy slot so a malformed group cannot use a partial
                // set of servers or accidentally dispatch through the default.
                group.clear();
            }
            if follow.policies.contains(&key)
                && let Some(dns) = &mut proxied
            {
                dns.add_policy(policy.len() + 2, &group);
                // Keep group IDs aligned without publishing a direct forwarder.
                group.clear();
            }
            policy.push(group);
        }
        // A malformed low-level plan must not fall back to system DNS.
        valid &= !physical || (role == DnsRole::General && snapshots.is_none());
        valid &= valid_transport_group(&bootstrap)
            && settings
                .default_nameserver
                .iter()
                .all(|raw| Upstream::parse(raw).is_ok_and(|server| server.is_literal()));
        if settings.dnssec || snapshots.is_some() {
            valid &= !default.is_empty() || !policy.is_empty();
        }
        if settings.dnssec {
            valid &= !bootstrap.is_empty()
                || !default
                    .iter()
                    .chain(&fallback)
                    .chain(policy.iter().flatten())
                    .any(Upstream::needs_bootstrap);
        }
        let aliases = super::Aliases::compile(&settings.aliases);
        valid &= aliases.is_ok();
        let (routes, mut dispatch) = match routes {
            Ok((routes, dispatch)) if valid => (Some(routes), dispatch),
            _ => (None, Dispatch::default()),
        };
        if let Some(mut dns) = proxied {
            dns.set_bootstrap(&bootstrap, settings.ipv6);
            dispatch.proxied = Some(Arc::new(dns));
        }
        dispatch.empty_answers = empty_answers;
        if routes.is_none() {
            warn!(
                "Invalid DNS policy, validation or transport settings, disabling upstream queries"
            );
        }

        let (hosts, pins_localhost_subtree) =
            hosts_table(&settings.hosts, settings.host_lists.iter());
        let proxy_hosts = (!settings.proxy_hosts.is_empty())
            .then(|| Box::new(hosts_table(&settings.proxy_hosts, std::iter::empty()).0));
        let requested_tunnel = settings
            .nameservers
            .iter()
            .chain(&settings.fallback)
            .chain(&settings.default_nameserver)
            .any(|s| {
                s.trim_start()
                    .get(..7)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("masque:"))
            });
        if settings.ipv6
            && !settings.dnssec
            && settings.dnssec_trust_anchors.is_none()
            && !requested_tunnel
            && snapshots.is_none()
            && default.is_empty()
            && settings.nameservers.is_empty()
            && policy.is_empty()
            && hosts.is_empty()
            && settings.aliases.is_empty()
            && proxy_hosts.is_none()
            && direct.is_none()
            && proxy.is_none()
        {
            return None;
        }
        let explicit_fallback = !fallback.is_empty();

        let mut networks = Vec::with_capacity(settings.fallback_ipcidr.len());
        for network in &settings.fallback_ipcidr {
            match IpCidr::parse(network.trim()) {
                Some(parsed) => networks.push(parsed),
                None => {
                    warn!("dns.fallback-filter.ipcidr '{network}' is not a CIDR; entry ignored")
                }
            }
        }

        let (countries, country) = if explicit_fallback && settings.geoip {
            let countries = vec![settings.geoip_code.trim().to_ascii_uppercase()];
            let country = classifier(&countries);
            (countries, country)
        } else {
            (Vec::new(), None)
        };
        let suspect = SuspectPolicy {
            bogus: explicit_fallback,
            networks,
            domains: settings
                .fallback_domain
                .iter()
                .filter_map(|pattern| match DomainPattern::parse(pattern) {
                    Ok(pattern) => Some(pattern),
                    Err(error) => {
                        warn!("invalid dns.fallback-filter.domain '{pattern}': {error}");
                        None
                    }
                })
                .collect(),
            countries,
        };
        if explicit_fallback && suspect.is_empty() {
            debug!("dns.fallback is set but nothing can mark an answer suspect");
        }

        let capacity = settings.cache_size.clamp(1, 65_536);
        Some(Self {
            direct,
            proxy,
            dispatch,
            proxy_hosts,
            direct_follow_policy: settings.direct_follow_policy,
            use_local_host_item_for_proxy: settings.use_local_host_item_for_proxy,
            plan: Arc::new(Plan {
                role,
                physical,
                ipv6: settings.ipv6,
                default,
                proxied: primary_proxied,
                fallback,
                routes,
                policy,
                bootstrap,
                hosts,
                aliases: aliases.unwrap_or_default(),
                pins_localhost_subtree,
                validation,
                snapshots,
                query_budget_ms: settings.query_budget_ms,
                cache: CacheConfig {
                    hot_capacity: capacity.min(512),
                    warm_capacity: capacity,
                    cold_capacity: (capacity / 4).max(1),
                    nx_capacity: (capacity / 4).max(1),
                    max_ttl_cap: settings.max_ttl_cap,
                    negative_ttl_cap: settings.negative_ttl_cap,
                    stale_window_secs: settings.stale_window_secs,
                    ..CacheConfig::default()
                },
                suspect,
                country,
            }),
            live: RwLock::new(Live::default()),
        })
    }

    /// Discard volatile resolver pairs for all dial roles. An in-flight query
    /// retains its old resolver and cannot repopulate the replacement cache.
    /// Persistent plans must not silently restore a discarded answer from disk.
    pub fn clear_memory_cache(&self) -> io::Result<()> {
        if self.plan.snapshots.is_some() || self.hosts_only() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Expected a volatile engine DNS cache",
            ));
        }
        fn acquire(
            resolver: &EngineResolver,
        ) -> io::Result<parking_lot::RwLockWriteGuard<'_, Live>> {
            resolver
                .live
                .try_write()
                .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))
        }
        let mut live = acquire(self)?;
        if live.retired {
            return Err(io::Error::other("DNS resolver was replaced"));
        }
        let mut direct = self.direct.as_deref().map(acquire).transpose()?;
        let mut proxy = self.proxy.as_deref().map(acquire).transpose()?;
        let old = std::mem::take(&mut *live);
        let old_direct = direct.as_deref_mut().map(std::mem::take);
        let old_proxy = proxy.as_deref_mut().map(std::mem::take);
        drop((proxy, direct, live));
        drop((old_proxy, old_direct, old));
        Ok(())
    }

    /// Save only active engine caches. No bootstrap or network access occurs.
    pub fn persist_cache(&self) -> io::Result<usize> {
        let live = self.live.read();
        if self.plan.snapshots.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS persistence is disabled",
            ));
        }
        if live.retired {
            return Err(io::Error::other("DNS resolver was replaced"));
        }
        if live.network != courierust::courierust_net::outbound::generation() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DNS cache belongs to the previous network",
            ));
        }
        let mut saved = 0;
        for resolver in live.primary.iter().chain(&live.fallback) {
            if resolver.config().persist.is_none() {
                return Err(io::Error::other("DNS snapshot directory is unavailable"));
            }
            saved += resolver
                .persist_cache()
                .map_err(|_| io::Error::other("DNS snapshot save failed"))?;
        }
        let network = live.network;
        drop(live);
        for child in self.direct.iter().chain(&self.proxy) {
            saved += child.persist_cache()?;
        }
        if network != courierust::courierust_net::outbound::generation() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(saved)
    }

    pub(crate) fn retire_writers(&self) {
        if let Some(dns) = &self.dispatch.proxied {
            dns.retire();
        }
        if self.plan.snapshots.is_some() {
            for child in self.direct.iter().chain(&self.proxy) {
                child.retire_writers();
            }
            let mut live = self.live.write();
            let old = std::mem::take(&mut *live);
            live.retired = true;
            drop(live);
            drop(old);
        }
    }

    /// Whether an answer from the primary servers would be re-resolved.
    pub fn has_fallback_policy(&self) -> bool {
        !self.plan.fallback.is_empty() && !self.plan.suspect.is_empty()
    }

    /// Read counters without bootstrapping or waiting for a cold upstream.
    pub fn stats(
        &self,
    ) -> Option<(
        recurse_x::stats::StatsSnapshot,
        Option<recurse_x::stats::StatsSnapshot>,
    )> {
        let live = self.live.try_read()?;
        let (primary, fallback) = current(&live)?;
        Some((
            primary.stats_snapshot(),
            fallback.map(|r| r.stats_snapshot()),
        ))
    }

    /// The live resolver pair, building it if this is the first call and the
    /// retry window has elapsed.
    fn live(&self) -> Option<(Arc<Resolver>, Option<Arc<Resolver>>)> {
        self.with_live(|live, primary| (Arc::clone(primary), live.fallback.clone()))
    }

    fn with_live<T>(&self, read: impl FnOnce(&Live, &Arc<Resolver>) -> T) -> Option<T> {
        // A physical network change can invalidate both a successful bootstrap
        // and a previous failure's retry deadline. An old writer must finish
        // its final save before we can publish another writer for that path.
        let stale = |live: &Live| {
            !live.retired && live.network != courierust::courierust_net::outbound::generation()
        };
        {
            let live = self.live.read();
            if let Some(primary) = &live.primary
                && !stale(&live)
            {
                return Some(read(&live, primary));
            }
        }

        let mut live = self.live.write();
        if stale(&live) {
            *live = Live::default();
        }
        if let Some(primary) = &live.primary {
            return Some(read(&live, primary));
        }
        if live.retired || Instant::now() < live.next_attempt {
            return None;
        }

        self.plan.routes.as_ref()?;
        let bootstrap =
            Bootstrap::build(&self.plan.bootstrap, &self.plan.validation, self.plan.ipv6);
        match self.plan.build_engine(Some(&bootstrap), live.network) {
            Some(built) => {
                info!(
                    "Engine DNS resolver online: {} default, {} policy, {} fallback servers",
                    built.default_count, built.policy_count, built.fallback_count
                );
                live.snapshots = built.snapshots;
                for resolver in std::iter::once(&built.primary).chain(&built.fallback) {
                    let worker = resolver.spawn_maintenance();
                    if resolver.config().persist.is_some() {
                        live.writers.push(worker);
                    }
                }
                live.primary = Some(built.primary);
                live.fallback = built.fallback;
                if stale(&live) {
                    return None;
                }
                Some(read(&live, live.primary.as_ref()?))
            }
            None => {
                warn!(
                    "Engine DNS resolver could not be built (no upstream was reachable or \
                     resolvable); configured lookups fail until the next retry"
                );
                live.next_attempt = Instant::now() + BUILD_RETRY;
                None
            }
        }
    }

    /// Whether a `nameserver-policy` entry selected the resolver for `host`.
    ///
    /// A policy is an operator statement about *where* a name resolves. A
    /// caller that would otherwise retry the system resolver must not do so
    /// for such a name: the system answer is exactly what the policy exists
    /// to bypass (a decoy for a subscription node, typically).
    pub fn uses_policy(&self, host: &str) -> bool {
        parse_name(host).is_ok_and(|name| {
            self.plan.aliases.contains(&name)
                || (self.plan.physical && super::physical::selected(&self.plan.default))
                || !matches!(self.select(&name), Ok(Selection::Default))
        })
    }

    pub(crate) fn has_alias(&self, name: &Name) -> bool {
        self.plan.aliases.contains(name)
    }

    pub(crate) fn query_budget(&self) -> Duration {
        Duration::from_millis(self.plan.query_budget_ms)
    }

    pub(crate) fn requires_empty_answer(&self, name: &Name) -> io::Result<bool> {
        if self.dispatch.empty_answers.is_empty() {
            return Ok(false);
        }
        Ok(self.dispatch.is_empty_answer(self.select(name)?))
    }

    fn alias_target(&self, name: Name, role: DnsRole) -> io::Result<(Name, Option<Arc<Plan>>)> {
        if !self.plan.aliases.contains(&name) {
            return Ok((name, None));
        }
        self.plan
            .aliases
            .target(name, |source| {
                matches!(self.select(source), Ok(Selection::Default))
                    && (role != DnsRole::ProxyServer
                        || self.proxy.as_ref().is_none_or(|proxy| {
                            matches!(proxy.select(source), Ok(Selection::Default))
                        }))
            })
            .map(|target| (target, Some(self.plan.clone())))
            .ok_or_else(|| io::Error::other("DNS alias overlaps a resolver policy"))
    }

    fn select(&self, name: &Name) -> io::Result<Selection> {
        let routes = self
            .plan
            .routes
            .as_ref()
            .ok_or_else(|| self.no_resolver(name))?;
        self.dispatch.select(name, routes)
    }

    pub(crate) fn bind_policy(&self, lookup: PolicyLookup) {
        if let Some(proxy) = &self.proxy {
            proxy.dispatch.bind(lookup.clone());
        }
        self.dispatch.bind(lookup);
    }

    /// Resolve `host` into addresses of a single family.
    ///
    /// Used by the netstack's client-facing responder, which has to answer an
    /// `A` query with `A` records: a mixed set would put `AAAA` addresses in an
    /// `A` answer, which is malformed and gets the whole response dropped by
    /// strict clients.
    pub fn resolve_ips(&self, host: &str, want_v6: bool) -> io::Result<Vec<IpAddr>> {
        self.address_answer(host, want_v6)
            .map(|answer| answer.addresses)
    }

    fn local_addresses(&self, name: &Name) -> Option<&[IpAddr]> {
        self.plan
            .hosts
            .lookup(name)
            .or_else(|| is_localhost(name).then_some(&LOOPBACK))
    }

    pub(crate) fn address_answer(&self, host: &str, want_v6: bool) -> io::Result<AddressAnswer> {
        self.address_answer_before(host, want_v6, None)
    }

    pub(crate) fn address_answer_before(
        &self,
        host: &str,
        want_v6: bool,
        deadline: Option<Instant>,
    ) -> io::Result<AddressAnswer> {
        on_current_network(|| self.address_answer_inner(host, want_v6, deadline))
    }

    fn address_answer_inner(
        &self,
        host: &str,
        want_v6: bool,
        deadline: Option<Instant>,
    ) -> io::Result<AddressAnswer> {
        if want_v6 && !self.plan.ipv6 {
            return Err(NegativeDnsAnswer::NoData.into_error());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if matches!(ip, IpAddr::V6(_)) == want_v6 {
                Ok(AddressAnswer::local(vec![ip]))
            } else {
                Err(NegativeDnsAnswer::NoData.into_error())
            };
        }

        let (name, owner) = self.alias_target(parse_name(host)?, DnsRole::General)?;
        let rr_type = if want_v6 { RrType::AAAA } else { RrType::A };
        if let Some(addresses) = self.local_addresses(&name) {
            let ips: Vec<_> = addresses
                .iter()
                .copied()
                .filter(|ip| ip.is_ipv6() == want_v6)
                .collect();
            return if ips.is_empty() {
                Err(NegativeDnsAnswer::NoData.into_error())
            } else {
                Ok(AddressAnswer::local(ips))
            };
        }
        if self.hosts_only() {
            let canonical = name.to_ascii();
            let host = canonical.trim_end_matches('.');
            if crate::dns::trusted::is_active() {
                return crate::dns::trusted::query(host, want_v6);
            }
            let addresses = if want_v6 {
                crate::common::socket::resolve_system_ips(host)?
                    .into_iter()
                    .filter(IpAddr::is_ipv6)
                    .collect()
            } else {
                crate::dns::system::ipv4(host)?
            };
            if addresses.is_empty() {
                return Err(NegativeDnsAnswer::NoData.into_error());
            }
            return Ok(AddressAnswer { addresses, ttl: 60 });
        }
        let mut answer = self
            .routed_query(name)?
            .with_alias_owner(owner)
            .family_before(rr_type, deadline)?;
        answer.ttl = answer.ttl.min(self.plan.cache.max_ttl_cap);
        Ok(answer)
    }

    /// Preserve DNSSEC and EDNS for native TUN queries that need no address synthesis.
    #[cfg(test)]
    pub(crate) fn answer_record(&self, request: &recurse_x::Message) -> recurse_x::Message {
        self.answer_record_before(request, None)
    }

    pub(crate) fn answer_record_before(
        &self,
        request: &recurse_x::Message,
        deadline: Option<Instant>,
    ) -> recurse_x::Message {
        let network = courierust::courierust_net::outbound::generation();
        let reply = self.plan.aliases.answer(
            request,
            |source| matches!(self.select(source), Ok(Selection::Default)),
            |query| self.answer_canonical_record(query, deadline),
        );
        if network != courierust::courierust_net::outbound::generation() {
            return request.error_response(Rcode::SERVFAIL);
        }
        reply
    }

    fn answer_canonical_record(
        &self,
        request: &recurse_x::Message,
        deadline: Option<Instant>,
    ) -> recurse_x::Message {
        let Some(question) = request.question() else {
            return request.error_response(Rcode::FORMERR);
        };
        let name = &question.qname;
        if (!self.plan.ipv6 && question.qtype == RrType::AAAA)
            || self.local_addresses(name).is_some()
        {
            return request.error_response(Rcode::NOERROR);
        }
        let route = match self.routed_query(name.clone()) {
            Ok(route) => route,
            Err(e) if negative_dns_answer(&e) == Some(NegativeDnsAnswer::NoData) => {
                return request.error_response(Rcode::NOERROR);
            }
            Err(_) => return request.error_response(Rcode::SERVFAIL),
        };
        let mut reply = route.answer(request, deadline);
        // RecurseX caps cached records, but a freshly forwarded RRset can carry the original TTL.
        let ttl = if reply.answers.is_empty() {
            self.plan.cache.negative_ttl_cap
        } else {
            self.plan.cache.max_ttl_cap
        };
        for record in reply
            .answers
            .iter_mut()
            .chain(&mut reply.authorities)
            .chain(&mut reply.additionals)
        {
            record.ttl = record.ttl.min(ttl);
        }
        reply
    }

    fn hosts_only(&self) -> bool {
        self.plan.routes.is_some() && self.plan.default.is_empty() && self.plan.policy.is_empty()
    }

    /// Resolve `host` to socket addresses in the enabled families.
    ///
    /// The two families are queried at the same time: they are independent
    /// lookups, and a caller that races addresses (`tcp-concurrent`) wants
    /// both families as candidates — returning only the v4 set would leave
    /// the race with nothing to race. v4 answers stay first, so a caller
    /// without racing still dials v4 first and falls back to v6.
    pub fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.resolve_socket(DnsRole::General, host, port)
    }

    fn resolve_socket(&self, role: DnsRole, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        on_current_network(|| self.resolve_name(role, host, port))
    }

    fn resolve_name(&self, role: DnsRole, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let (name, owner) = self.alias_target(parse_name(host)?, role)?;
        let scoped = || {
            if role != DnsRole::ProxyServer {
                return None;
            }
            self.proxy_hosts.as_ref()?.lookup(&name)
        };
        if let Some(addresses) = self.local_addresses(&name).or_else(scoped) {
            let addresses: Vec<_> = addresses
                .iter()
                .filter(|ip| self.plan.ipv6 || ip.is_ipv4())
                .map(|&ip| SocketAddr::new(ip, port))
                .collect();
            if addresses.is_empty() {
                return Err(NegativeDnsAnswer::NoData.into_error());
            }
            return Ok(addresses);
        }
        // A policy-only proxy plan inherits the ordinary resolver for a miss.
        // Select once, before any query, so a timeout or NXDOMAIN never retries
        // through a different upstream or leaks a private name to the system.
        let (selected, selection) = match role {
            DnsRole::Direct if let Some(direct) = self.direct.as_deref() => {
                let choice = if self.direct_follow_policy {
                    self.select(&name)?
                } else {
                    Selection::Default
                };
                if choice == Selection::Default {
                    (direct, direct.select(&name)?)
                } else {
                    (self, choice)
                }
            }
            DnsRole::ProxyServer if let Some(proxy) = self.proxy.as_deref() => {
                let choice = proxy.select(&name)?;
                if choice == Selection::Default && proxy.plan.default.is_empty() {
                    (self, self.select(&name)?)
                } else {
                    (proxy, choice)
                }
            }
            _ => (self, self.select(&name)?),
        };
        if selected.hosts_only() {
            let canonical = name.to_ascii();
            let host = canonical.trim_end_matches('.');
            let mut addresses = if selected.plan.ipv6 {
                crate::common::socket::resolve_system_ips(host)?
            } else {
                crate::dns::system::ipv4(host)?
            };
            if addresses.is_empty() {
                return Err(NegativeDnsAnswer::NoData.into_error());
            }
            addresses.sort_by_key(IpAddr::is_ipv6);
            return Ok(addresses
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect());
        }
        let (v4, v6) = selected
            .selected_query(name, selection)?
            .with_alias_owner(owner)
            .addresses(selected.plan.ipv6)?;
        Ok(crate::common::socket::unique_addresses(
            v4.into_iter().chain(v6).map(|ip| SocketAddr::new(ip, port)),
        ))
    }

    /// The resolver a client-facing listener should serve from.
    ///
    /// Returns `None` when the profile has no usable upstream or requires
    /// per-query selection by the managed listener.
    pub fn client_resolver(&self) -> Option<Arc<Resolver>> {
        if self.needs_client_dispatch() {
            return None;
        }
        let network = courierust::courierust_net::outbound::generation();
        let (primary, writer) = self.client_primary(network)?;
        if network != courierust::courierust_net::outbound::generation() {
            return None;
        }
        if let Some(writer) = writer {
            writer.follow(&primary);
        }
        Some(primary)
    }

    fn client_primary(&self, network: u64) -> Option<(Arc<Resolver>, Option<SnapshotWriter>)> {
        self.plan.routes.as_ref()?;
        let bootstrap =
            Bootstrap::build(&self.plan.bootstrap, &self.plan.validation, self.plan.ipv6);
        self.plan.build_client(Some(&bootstrap), network)
    }

    fn no_resolver(&self, host: &Name) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no engine DNS server could be reached to resolve '{host}'"),
        )
    }
}

// An in-flight answer can still reach a detached resolver, but it must never
// become the result of a new dial or a negative reply on the new network.
fn on_current_network<T>(lookup: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let network = courierust::courierust_net::outbound::generation();
    let result = lookup();
    if network != courierust::courierust_net::outbound::generation() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "network changed during DNS lookup",
        ));
    }
    result
}

/// A built resolver pair, plus the counts the log line needs.
struct Built {
    snapshots: Vec<SnapshotWriter>,
    primary: Arc<Resolver>,
    fallback: Option<Arc<Resolver>>,
    default_count: usize,
    policy_count: usize,
    fallback_count: usize,
}

impl Plan {
    /// Turn the plan into the engine's resolvers, resolving upstream hostnames.
    ///
    /// `None` when nothing usable came out — every upstream was either
    /// unreachable in name or unusable as a string.
    fn build_engine(&self, bootstrap: Option<&Bootstrap>, network: u64) -> Option<Built> {
        self.routes.as_ref()?;
        let groups = self.upstream_groups(bootstrap);
        let policy_count = groups.extra.len();
        let default_count = if self.proxied {
            self.default.len()
        } else {
            groups.default.len()
        };
        if default_count == 0 && policy_count == 0 {
            return None;
        }

        let fallback_count = groups.fallback.len();
        let mut config = self.resolver_config(Role::Engine, groups)?;
        let mut snapshots = Vec::new();
        snapshots.extend(SnapshotWriter::claim(&mut config.persist, network));
        // A Resolution carries no upstream identity. With GeoIP active, let
        // Corduit select fallback exactly once, including for a cache hit.
        let fallback = if self.country.is_some() {
            self.build_fallback(
                std::mem::take(&mut config.dns.upstreams.fallback),
                network,
                &mut snapshots,
            )
        } else {
            None
        };
        let primary = Arc::new(Resolver::new(config));

        Some(Built {
            snapshots,
            primary,
            fallback,
            default_count,
            policy_count,
            fallback_count,
        })
    }

    /// The resolver a client-facing listener answers from.
    ///
    /// Separate from the engine's because a listener and a dial ask different
    /// questions of the same configuration; [`Role`] is where that is written
    /// down.
    fn build_client(
        &self,
        bootstrap: Option<&Bootstrap>,
        network: u64,
    ) -> Option<(Arc<Resolver>, Option<SnapshotWriter>)> {
        self.routes.as_ref()?;
        let groups = self.upstream_groups(bootstrap);
        if !self.proxied && !self.physical && groups.default.is_empty() && groups.extra.is_empty() {
            return None;
        }
        if !self.fallback.is_empty() && groups.fallback.is_empty() {
            warn!("DNS listener cannot start: no configured fallback server could be resolved");
            return None;
        }

        let mut config = self.resolver_config(Role::Client, groups)?;
        let writer = SnapshotWriter::claim(&mut config.persist, network);
        Some((Arc::new(Resolver::new(config)), writer))
    }

    fn upstream_groups(&self, bootstrap: Option<&Bootstrap>) -> UpstreamGroups {
        UpstreamGroups {
            // Direct forwarders can also be used by maintenance and alias
            // lookups. Never give them a proxy-only destination.
            default: if self.proxied {
                Vec::new()
            } else {
                forwarders(&self.default, bootstrap, "nameservers")
            },
            fallback: forwarders(&self.fallback, bootstrap, "fallback"),
            extra: self
                .policy
                .iter()
                .enumerate()
                .map(|(index, servers)| {
                    let group = forwarders(servers, bootstrap, "nameserver-policy");
                    if !servers.is_empty() && group.is_empty() {
                        warn!(
                            index,
                            "DNS policy has no usable server; keeping a closed route"
                        );
                    }
                    group
                })
                .collect(),
        }
    }

    /// The listener and engine share policy, upstream and cache settings.
    fn resolver_config(&self, role: Role, groups: UpstreamGroups) -> Option<ResolverConfig> {
        let mut hosts = self.hosts.clone();
        if role == Role::Client && !self.pins_localhost_subtree {
            // An exact pin overrides this default only at the apex. Inserting
            // the same subtree twice would merge both sets of addresses.
            hosts.insert("+.localhost", &LOOPBACK).ok()?;
        }

        Some(ResolverConfig {
            cache: self.cache,
            persist: self.persistence(match role {
                Role::Engine => match self.role {
                    DnsRole::General => "engine",
                    DnsRole::Direct => "direct",
                    DnsRole::ProxyServer => "proxy-server",
                },
                Role::Client => "listener",
            }),
            dns: DnsPolicy {
                privacy: Default::default(),
                hosts,
                fake_ip: None,
                policy: self.routes.clone()?,
                fallback: self.fallback_filter()?,
                upstreams: groups,
            },
            engine: self.validation.engine(self.query_budget_ms),
            max_inflight: 256,
            // A background refresh on an idle resolver must never reuse a
            // router's DNS address after the device has changed networks.
            max_prefetch_per_tick: if self.physical { 0 } else { 4 },
            max_concurrent_refreshes: if self.physical { 0 } else { 2 },
            ..ResolverConfig::default()
        })
    }

    /// RecurseX's answer-quality filter, armed from the profile.
    ///
    /// RecurseX 0.2.7 natively handles name, CIDR and bogon signals. Country
    /// matching remains outside it because that release has no country database
    /// API, so it is applied only when a matcher is available.
    fn fallback_filter(&self) -> Option<FallbackFilter> {
        let mut ipcidr: Vec<String> = self
            .suspect
            .networks
            .iter()
            .map(|network| network.to_string())
            .collect();
        if self.suspect.bogus {
            ipcidr.extend(bogon::all_ranges().map(str::to_string));
        }

        let domains: Vec<String> = self
            .suspect
            .domains
            .iter()
            .map(ToString::to_string)
            .collect();
        match FallbackFilter::new(&domains, Some(&ipcidr), false) {
            Ok(filter) => Some(filter),
            Err(error) => {
                warn!(
                    "dns.fallback-filter could not be given to the DNS listener ({error}); the \
                     listener cannot start"
                );
                None
            }
        }
    }

    fn persistence(&self, role: &str) -> Option<recurse_x::cache::persist::PersistConfig> {
        self.snapshots.as_ref()?.config(role).map_err(|error| {
            warn!(role, kind = ?error.kind(), "DNS snapshot unavailable, retaining an in-memory cache");
        }).ok()
    }

    fn build_fallback(
        &self,
        forwarders: Vec<Forwarder>,
        network: u64,
        snapshots: &mut Vec<SnapshotWriter>,
    ) -> Option<Arc<Resolver>> {
        if forwarders.is_empty() {
            return None;
        }
        let mut config = ResolverConfig {
            cache: self.cache,
            dns: DnsPolicy {
                upstreams: UpstreamGroups {
                    default: forwarders,
                    fallback: Vec::new(),
                    extra: Vec::new(),
                },
                ..DnsPolicy::default()
            },
            engine: self.validation.engine(self.query_budget_ms),
            persist: self.persistence("fallback"),
            max_inflight: 256,
            max_prefetch_per_tick: 4,
            max_concurrent_refreshes: 2,
            ..ResolverConfig::default()
        };
        snapshots.extend(SnapshotWriter::claim(&mut config.persist, network));
        Some(Arc::new(Resolver::new(config)))
    }
}

/// Every encrypted DNS role uses the same verified system trust anchors.
/// RecurseX intentionally leaves its default store empty and fails closed.
fn forwarding_engine_config(query_budget_ms: u64) -> EngineConfig {
    EngineConfig {
        // RecurseX applies timeout_ms to the entire forwarding group, then
        // reserves a fraction for each upstream. Its iterative per-exchange
        // default (1.5 s) is too short for a group of cold TLS connections.
        // Share the existing end-to-end budget; do not extend the deadline.
        timeout_ms: query_budget_ms,
        query_budget_ms,
        // RecurseX 0.2.7 otherwise tries root servers for unmatched policy-only
        // queries. This limit applies to iterative walks, never to forwarders.
        max_total_attempts: 0,
        forwarder_roots: crate::common::roots::system_root_store().clone(),
        ..EngineConfig::default()
    }
}

/// Which resolver is being built, which is what says who owns the
/// answer-quality decision and where the fallback servers belong.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    /// The engine's own outbound dials, which Corduit gates.
    Engine,
    /// A client-facing listener, which RecurseX serves and therefore gates.
    Client,
}

impl Bootstrap {
    /// Where an upstream's own hostname gets resolved.
    ///
    /// Keep the upstream transport independent of the requested address family.
    fn build(upstreams: &[Upstream], validation: &Validation, ipv6: bool) -> Self {
        let forwarders = forwarders(upstreams, None, "default-nameserver");
        if forwarders.is_empty() {
            return if ipv6 {
                Bootstrap::System
            } else {
                Bootstrap::SystemIpv4
            };
        }
        let config = ResolverConfig {
            dns: DnsPolicy {
                upstreams: UpstreamGroups {
                    default: forwarders,
                    fallback: Vec::new(),
                    extra: Vec::new(),
                },
                ..DnsPolicy::default()
            },
            engine: validation.engine(BOOTSTRAP_BUDGET_MS),
            max_inflight: 256,
            max_prefetch_per_tick: 4,
            max_concurrent_refreshes: 2,
            ..ResolverConfig::default()
        };
        Bootstrap::Resolver(Arc::new(Resolver::new(config)), ipv6)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        for resolver in self.primary.iter().chain(&self.fallback) {
            resolver.shutdown();
        }
        for writer in self.writers.drain(..) {
            if writer.join().is_err() {
                warn!("DNS snapshot worker panicked during shutdown");
            }
        }
        self.snapshots.clear();
    }
}

fn is_tunnel(group: &[Upstream]) -> bool {
    group
        .first()
        .is_some_and(|u| u.protocol() == UpstreamProtocol::Masque)
}

fn valid_transport_group(group: &[Upstream]) -> bool {
    let tunnel = is_tunnel(group);
    group
        .iter()
        .all(|u| (u.protocol() == UpstreamProtocol::Masque) == tunnel)
}

/// The live pair, when a build has succeeded.
fn current(live: &Live) -> Option<(Arc<Resolver>, Option<Arc<Resolver>>)> {
    live.primary
        .as_ref()
        .map(|primary| (Arc::clone(primary), live.fallback.clone()))
}

/// Parse a list of upstream strings, warning about each one that is dropped.
fn parse_upstreams(servers: &[String], setting: &str) -> Vec<Upstream> {
    let mut parsed = Vec::with_capacity(servers.len());
    for (index, server) in servers.iter().enumerate() {
        match Upstream::parse(server) {
            Ok(upstream) => parsed.push(upstream),
            Err(error) => warn!("Ignoring dns.{setting}[{index}]: {error}"),
        }
    }
    parsed
}

/// Pin resolved addresses without serializing paths or credentials into logs.
fn forwarders(
    upstreams: &[Upstream],
    bootstrap: Option<&Bootstrap>,
    setting: &str,
) -> Vec<Forwarder> {
    let mut result = Vec::with_capacity(upstreams.len());
    for (index, upstream) in upstreams.iter().enumerate() {
        if upstream.protocol() == UpstreamProtocol::Physical {
            use recurse_x::upstream::{Endpoint, Proto};
            for addr in super::physical::servers() {
                if upstreams.iter().any(|other| {
                    other.protocol() == UpstreamProtocol::Udp
                        && other.port() == addr.port()
                        && other.host().parse() == Ok(addr.ip())
                }) {
                    continue;
                }
                result.push(Forwarder::plain(Endpoint::new(
                    addr.ip(),
                    addr.port(),
                    Proto::Udp,
                )));
            }
            continue;
        }
        let mut add = |address| match upstream.forwarder(address) {
            Ok(forwarder) => result.push(forwarder),
            Err(error) => warn!("Ignoring dns.{setting}[{index}] address: {error}"),
        };
        if let Ok(ip) = upstream.host().parse() {
            add(ip);
            continue;
        }
        let addresses = bootstrap
            .map(|bootstrap| bootstrap.resolve_all(upstream.host()))
            .unwrap_or_default();
        if addresses.is_empty() {
            warn!("No bootstrap addresses for dns.{setting}[{index}]");
        }
        for address in addresses {
            add(address);
        }
    }
    result
}

/// The servers used to resolve an upstream's own hostname, in order of intent.
///
/// 1. `default-nameserver`, because the operator named it for exactly this.
/// 2. The IP literals in `nameservers` and `fallback`. A profile that already
///    names a server by address does not need `/etc/resolv.conf` to find its own
///    servers, and without this a profile whose only upstream is
///    `https://dns.google/dns-query` would reach the system resolver even though
///    it named `8.8.8.8` two fields away.
/// 3. Nothing, and the caller then uses the system resolver — the documented
///    last resort.
///
/// An entry in `default-nameserver` that is *not* an IP literal is refused with
/// a warning rather than passed over silently, for a reason worth stating: a
/// bootstrap resolver named by a hostname could only itself be resolved by the
/// system resolver, which is the dependency
/// this list exists to remove. Accepting it would look like it worked while
/// changing nothing.
fn bootstrap_candidates(
    default_nameserver: &[String],
    default: &[Upstream],
    fallback: &[Upstream],
) -> Vec<Upstream> {
    let mut candidates: Vec<Upstream> = Vec::new();

    for (index, entry) in default_nameserver.iter().enumerate() {
        match Upstream::parse(entry) {
            Ok(upstream) if upstream.is_literal() => push_unique(&mut candidates, upstream),
            Ok(_) => warn!("Ignoring dns.default-nameserver[{index}]: expected an IP literal"),
            Err(error) => warn!("Ignoring dns.default-nameserver[{index}]: {error}"),
        }
    }

    // RecurseX may race group members. Never mix explicit bootstrap servers
    // with unrelated implicit ones, even if the former fail to respond.
    if !candidates.is_empty() {
        return candidates;
    }
    for upstream in default.iter().chain(fallback.iter()) {
        if upstream.is_literal()
            && (candidates.is_empty()
                || is_tunnel(&candidates) == (upstream.protocol() == UpstreamProtocol::Masque))
        {
            push_unique(&mut candidates, upstream.clone());
        }
    }

    candidates
}

/// Append `upstream` unless an identical one is already present.
///
/// Two entries that render to the same string are the same server, and a
/// bootstrap list that asks one server twice pays for it twice.
fn push_unique(into: &mut Vec<Upstream>, upstream: Upstream) {
    if !into.contains(&upstream) {
        into.push(upstream);
    }
}

fn hosts_table<'a>(
    hosts: &'a HashMap<String, IpAddr>,
    lists: impl Iterator<Item = (&'a String, &'a Vec<IpAddr>)>,
) -> (HostsTable, bool) {
    let mut table = HostsTable::default();
    let mut entries: Vec<_> = hosts
        .iter()
        .map(|(name, ip)| (super::pattern::host_key(name), std::slice::from_ref(ip)))
        .chain(lists.map(|(name, ips)| (super::pattern::host_key(name), ips.as_slice())))
        .collect();
    entries.sort_unstable();
    let mut pins_localhost_subtree = false;
    for (host, addresses) in entries {
        if let Err(error) = table.insert(&host, addresses) {
            warn!("dns.hosts entry '{host}' was rejected: {error}; entry ignored");
            continue;
        }
        pins_localhost_subtree |=
            matches!(host.as_str(), "+.localhost" | "*.localhost" | ".localhost");
    }
    (table, pins_localhost_subtree)
}

/// Keep other fallback signals active when a requested country is unavailable.
fn country_lookup(
    codes: &[String],
    manager: impl crate::geodata::geoip::CountryMatcher + 'static,
) -> Option<CountryLookup> {
    // A site-only installation reports is_loaded(), but cannot classify any
    // IP. Arming that matcher would retry every public address via fallback.
    for code in codes {
        if let Err(error) = manager.validate_geoip(code) {
            warn!(
                "dns.fallback-filter.geoip is inactive: {error}. Bogon, ipcidr and domain filtering still apply"
            );
            return None;
        }
    }
    Some(Arc::new(move |code: &str, ip: IpAddr| {
        manager.matches_country(code, ip)
    }))
}

/// RecurseX handles the optional root dot and escaped label separators.
fn parse_name(host: &str) -> io::Result<Name> {
    if host.is_empty() || host == "." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing DNS host",
        ));
    }
    Name::from_ascii(host).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{host}' is not a DNS name: {error}"),
        )
    })
}

/// The addresses in a resolution, in the order the resolver produced them.
fn addresses_of(resolution: &recurse_x::Resolution) -> Vec<IpAddr> {
    resolution
        .answers
        .iter()
        .filter_map(
            |record| match (resolution.rr_type, record.rr_type, &record.rdata) {
                (RrType::A, RrType::A, recurse_x::RData::A(address)) => Some(IpAddr::V4(*address)),
                (RrType::AAAA, RrType::AAAA, recurse_x::RData::Aaaa(address)) => {
                    Some(IpAddr::V6(*address))
                }
                _ => None,
            },
        )
        .collect()
}

/// Negative DNS replies are not transport failures. Preserve their meaning
/// through the dial API's io::Error without relying on error-message matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegativeDnsAnswer {
    NoData,
    NxDomain,
}

impl std::fmt::Display for NegativeDnsAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoData => "DNS name has no record of the requested address family",
            Self::NxDomain => "DNS name does not exist",
        })
    }
}
impl std::error::Error for NegativeDnsAnswer {}
impl NegativeDnsAnswer {
    fn into_error(self) -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, self)
    }
}
pub fn negative_dns_answer(error: &io::Error) -> Option<NegativeDnsAnswer> {
    error
        .get_ref()?
        .downcast_ref::<NegativeDnsAnswer>()
        .copied()
}

#[derive(Debug)]
pub(crate) struct AddressAnswer {
    pub(crate) addresses: Vec<IpAddr>,
    pub(crate) ttl: u32,
}

impl AddressAnswer {
    pub(crate) fn local(addresses: Vec<IpAddr>) -> Self {
        Self {
            addresses,
            ttl: recurse_x::hosts::DEFAULT_HOSTS_TTL,
        }
    }
}

/// Keep NODATA and NXDOMAIN distinct. A configured negative answer must not
/// trigger an unrelated resolver or become SERVFAIL in the VPN responder.
fn query(
    resolver: &Resolver,
    name: &Name,
    rr_type: RrType,
    aliases: Option<&super::Aliases>,
) -> io::Result<AddressAnswer> {
    match resolver.resolve(name, rr_type) {
        Ok(resolution) => address_result(name, &resolution, aliases),
        Err(error) => match error.kind() {
            ErrorKind::NoData => Err(NegativeDnsAnswer::NoData.into_error()),
            ErrorKind::NxDomain => Err(NegativeDnsAnswer::NxDomain.into_error()),
            ErrorKind::Timeout => Err(io::Error::new(io::ErrorKind::TimedOut, error)),
            ErrorKind::Refused | ErrorKind::Policy => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, error))
            }
            _ => Err(io::Error::other(error)),
        },
    }
}

fn address_result(
    name: &Name,
    resolution: &recurse_x::Resolution,
    aliases: Option<&super::Aliases>,
) -> io::Result<AddressAnswer> {
    if aliases.is_some_and(|aliases| aliases.reenters(&resolution.answers)) {
        return Err(io::Error::other(
            "upstream CNAME re-enters the local alias table",
        ));
    }
    if resolution.rcode == Rcode::NXDOMAIN {
        return Err(NegativeDnsAnswer::NxDomain.into_error());
    }
    if resolution.rcode != Rcode::NOERROR {
        return Err(io::Error::other(format!(
            "DNS reply for '{name}': {}",
            resolution.rcode
        )));
    }
    let addresses = addresses_of(resolution);
    if addresses.is_empty() {
        Err(NegativeDnsAnswer::NoData.into_error())
    } else {
        let ttl = if resolution.stale {
            0
        } else {
            resolution
                .answers
                .iter()
                .map(|r| r.ttl)
                .fold(resolution.ttl, u32::min)
        };
        Ok(AddressAnswer { addresses, ttl })
    }
}

fn retryable_dns_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<recurse_x::Error>())
        .is_some_and(|error| error.is_transient() || error.kind() == ErrorKind::Refused)
}

// ---------------------------------------------------------------------------
// Process-wide installation
// ---------------------------------------------------------------------------

/// Process-wide resolver, configured from the engine config.
static ENGINE_RESOLVER: RwLock<Option<Arc<EngineResolver>>> = RwLock::new(None);

/// Install an independently managed resolver. Call [`clear`] to release it.
pub fn configure(settings: EngineDnsSettings) {
    replace_resolver(build_resolver(settings), None);
}

/// A stale engine must never retire another engine's snapshot writers.
pub(crate) struct ResolverRegistration(Weak<EngineResolver>);

impl ResolverRegistration {
    pub(crate) fn install(
        settings: EngineDnsSettings,
        lookup: Option<PolicyLookup>,
        dial: proxied::DnsDial,
    ) -> Self {
        let next = build_resolver(settings);
        // Bind the owning manager before the process resolver becomes visible.
        // A second concurrent activation must never capture another owner's dialer.
        if let Some(resolver) = &next {
            resolver.bind_dns_dial(dial);
        }
        if let (Some(resolver), Some(lookup)) = (&next, lookup) {
            resolver.bind_policy(lookup);
        }
        let owner = next.as_ref().map(Arc::downgrade).unwrap_or_default();
        replace_resolver(next, None);
        Self(owner)
    }
}

impl Drop for ResolverRegistration {
    fn drop(&mut self) {
        if self.0.strong_count() != 0 {
            replace_resolver(None, Some(&self.0));
        }
    }
}

fn build_resolver(settings: EngineDnsSettings) -> Option<Arc<EngineResolver>> {
    super::transport::install();
    let summary = format!(
        "{} default servers, {} policy entries, {} fallback servers, {} host entries",
        settings.nameservers.len(),
        settings.policy.len(),
        settings.fallback.len(),
        settings.hosts.len() + settings.host_lists.len() + settings.aliases.len()
    );
    let replacement = EngineResolver::from_settings(settings).map(Arc::new);
    if replacement.is_some() {
        info!("Engine DNS resolver configured: {summary}");
    } else {
        debug!(
            "No engine DNS server configured ({summary}); outbound names use the system resolver"
        );
    }
    replacement
}

/// Release the process-owned cache and maintenance workers when the proxy stops.
pub fn clear() {
    replace_resolver(None, None);
}

fn replace_resolver(next: Option<Arc<EngineResolver>>, owner: Option<&Weak<EngineResolver>>) {
    crate::common::socket::register_default_resolver(|| {
        resolver().map(|resolver| resolver as Arc<dyn crate::common::socket::HostResolver>)
    });
    // Serialize final snapshots without holding the lookup lock across disk I/O.
    static REPLACE: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    let _guard = REPLACE.lock();
    let pending = next
        .as_ref()
        .filter(|engine| engine.plan.snapshots.is_some())
        .map(|engine| engine.live.write());
    let previous = {
        let mut current = ENGINE_RESOLVER.write();
        if let Some(owner) = owner
            && current.as_ref().map(Arc::as_ptr) != Some(owner.as_ptr())
        {
            return;
        }
        std::mem::replace(&mut *current, next.clone())
    };
    if let Some(previous) = previous {
        previous.retire_writers();
    }
    drop(pending);
}

/// The selected profile, including a resolver that has not been bootstrapped yet.
pub fn resolver() -> Option<Arc<EngineResolver>> {
    ENGINE_RESOLVER.read().clone()
}

/// Build the resolver a client-facing DNS listener should serve from.
///
/// Deliberately not the same object as [`resolver`]: the engine's resolver
/// answers dials and owns the country-aware gate, while a listener answers
/// clients through RecurseX's own server and filter. The two share the profile,
/// the upstreams and the cache sizing — `Plan::resolver_config` is what keeps
/// them from drifting — and differ only where they must.
///
/// `Err` carries the reason for the caller to log, because a listener that
/// cannot start is a warning rather than a reason to refuse to run a proxy.
pub fn client_resolver(settings: EngineDnsSettings) -> Result<Arc<Resolver>, String> {
    let resolver = EngineResolver::from_settings(settings)
        .ok_or_else(|| "no usable DNS server is configured".to_string())?;
    resolver
        .client_resolver()
        .ok_or_else(|| "no DNS server could be reached or resolved".to_string())
}

/// Resolve `host` into addresses of one family through the engine's DNS.
///
/// `None` means the engine has no DNS configuration, so the caller can fall
/// back to the system resolver.
pub fn resolve_ips(host: &str, want_v6: bool) -> Option<io::Result<Vec<IpAddr>>> {
    let resolver = resolver()?;
    Some(resolver.resolve_ips(host, want_v6))
}

/// Whether `host` is governed by a `nameserver-policy` entry.
///
/// Resolvers that fall back to the system resolver on failure must treat a
/// policy-covered name as authoritative: the policy names where the name is
/// resolved, and a second opinion is how a node domain ends up at a decoy.
pub fn domain_uses_policy(host: &str) -> bool {
    resolver()
        .map(|r| r.uses_policy(host) || r.has_fallback_policy())
        .unwrap_or(false)
}

/// Resolve `host` through the engine's configured DNS.
///
/// `None` means the engine has no DNS configuration — the caller falls back to
/// the system resolver. A configured lookup failure must remain an error.
pub fn resolve(host: &str, port: u16) -> Option<io::Result<Vec<SocketAddr>>> {
    let resolver = resolver()?;
    Some(resolver.resolve(host, port))
}

/// Fixtures shared by this module's tests and by [`crate::dns::server`]'s.
///
/// One implementation: a second fake DNS server would be a second thing to keep
/// right about a protocol this crate does not own.
#[cfg(test)]
pub(crate) mod testing {
    use recurse_x::{Message, Name, RData, Record, RrClass, RrType};
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::Duration;

    /// A loopback DNS server that answers `A` queries from `lookup`.
    ///
    /// Returns its port and its thread. The thread stops when the socket reports
    /// a timeout, so a test that finishes early simply detaches it; nothing here
    /// reaches the network beyond `127.0.0.1`.
    pub(crate) fn spawn_udp_server(
        mut lookup: impl FnMut(&Name) -> Option<Ipv4Addr> + Send + 'static,
    ) -> (u16, std::thread::JoinHandle<()>) {
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind a loopback UDP socket");
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("a read timeout, so the thread cannot outlive the test forever");
        let port = server.local_addr().expect("bound address").port();

        let handle = std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            while let Ok((len, peer)) = server.recv_from(&mut buf) {
                let Ok(query) = Message::parse(&buf[..len]) else {
                    continue;
                };
                let Some(question) = query.question() else {
                    continue;
                };

                let mut response = Message::new(query.id);
                response.flags.qr = true;
                response.flags.opcode = query.flags.opcode;
                response.flags.rd = query.flags.rd;
                response.flags.ra = true;
                response.questions.clone_from(&query.questions);

                if question.qclass == RrClass::IN
                    && question.qtype == RrType::A
                    && let Some(address) = lookup(&question.qname)
                {
                    response.answers.push(Record {
                        name: question.qname.clone(),
                        rr_type: RrType::A,
                        class: RrClass::IN,
                        ttl: 60,
                        rdata: RData::A(address),
                    });
                }

                if let Ok(bytes) = response.to_bytes() {
                    let _ = server.send_to(&bytes, peer);
                }
            }
        });

        (port, handle)
    }
}

#[cfg(test)]
#[path = "verification.rs"]
mod verification;

#[cfg(test)]
mod tests {
    use super::testing::spawn_udp_server;
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(address: &str) -> IpAddr {
        address.parse().expect("ipv4 literal")
    }

    #[test]
    fn negative_replies_preserve_nodata_and_nxdomain_without_fallback() {
        use recurse_x::Message;
        use std::net::UdpSocket;
        for code in [0u8, 3] {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let address = server.local_addr().unwrap();
            let worker = std::thread::spawn(move || {
                let mut bytes = [0u8; 2048];
                let (size, peer) = server.recv_from(&mut bytes).unwrap();
                let request = Message::parse(&bytes[..size]).unwrap();
                let mut response = Message::new(request.id);
                response.flags.qr = true;
                response.flags.ra = true;
                response.questions = request.questions;
                let mut packet = response.to_bytes().unwrap();
                packet[3] = (packet[3] & 0xf0) | code;
                server.send_to(&packet, peer).unwrap();
            });
            let resolver = EngineResolver::from_settings(EngineDnsSettings {
                nameservers: vec![address.to_string()],
                fallback: vec!["127.0.0.1:9".into()],
                ..EngineDnsSettings::default()
            })
            .unwrap();
            let error = resolver.resolve_ips("no-v6.example", true).unwrap_err();
            assert_eq!(
                negative_dns_answer(&error),
                Some(if code == 0 {
                    NegativeDnsAnswer::NoData
                } else {
                    NegativeDnsAnswer::NxDomain
                })
            );
            worker.join().unwrap();
        }
    }

    // -- the anti-poisoning gate -------------------------------------------

    #[test]
    fn policy_only_listener_never_sends_unmatched_names_to_roots() {
        let root = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        root.set_nonblocking(true).unwrap();
        let (port, _worker) = spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 11)));
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            policy: HashMap::from([("+.local.test".into(), vec![format!("127.0.0.1:{port}")])]),
            query_budget_ms: 500,
            ..Default::default()
        })
        .unwrap();
        let mut cfg = engine.client_resolver().unwrap().config().clone();
        cfg.engine.root_servers = vec![root.local_addr().unwrap()];
        let client = Resolver::new(cfg);
        let ask = |host| client.resolve(&Name::from_ascii(host).unwrap(), RrType::A);
        assert_eq!(ask("node.local.test").unwrap().answers.len(), 1);
        assert!(ask("outside.example").is_err());
        assert_eq!(
            root.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        client.shutdown();
    }

    #[test]
    fn invalid_low_level_policy_does_not_contact_bootstrap_or_default() {
        let capture = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        capture.set_nonblocking(true).unwrap();
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![capture.local_addr().unwrap().to_string()],
            policy: [("*".into(), vec!["https://unresolved.test".into()])].into(),
            ..Default::default()
        })
        .unwrap();
        assert!(engine.uses_policy("node.test"));
        assert!(engine.client_resolver().is_none());
        assert!(engine.resolve_ips("node.test", false).is_err());
        assert_eq!(
            capture.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn unresolved_policy_keeps_its_closed_route() {
        let settings = EngineDnsSettings {
            nameservers: vec!["127.0.0.1:5353".into()],
            policy: HashMap::from([(
                "+.private.test".into(),
                vec!["tls://unavailable.test:853".into()],
            )]),
            ..EngineDnsSettings::default()
        };
        let engine = EngineResolver::from_settings(settings).expect("valid plan");
        let groups = engine.plan.upstream_groups(None);
        assert_eq!(engine.plan.routes.as_ref().unwrap().len(), 1);
        assert_eq!(groups.extra.len(), 1);
        assert!(groups.extra[0].is_empty());
        let config = engine.plan.resolver_config(Role::Client, groups).unwrap();
        let resolver = Resolver::new(config);
        // An absent explicit route must fail before contacting default port 5353.
        let result = resolver.resolve(&Name::from_ascii("node.private.test").unwrap(), RrType::A);
        assert!(result.is_err());
        assert_eq!(resolver.stats_snapshot().upstream_queries, 0);
    }

    #[test]
    fn unusable_policy_servers_never_fall_through_to_default() {
        for servers in [Vec::new(), vec!["unsupported://127.0.0.1".into()]] {
            let engine = EngineResolver::from_settings(EngineDnsSettings {
                nameservers: vec!["127.0.0.1:9".into()],
                policy: HashMap::from([("+.private.test".into(), servers)]),
                ..EngineDnsSettings::default()
            })
            .unwrap();
            assert!(engine.uses_policy("node.private.test"));
            assert!(engine.resolve_ips("node.private.test", false).is_err());
            let (primary, _) = engine.live().unwrap();
            assert_eq!(primary.stats_snapshot().upstream_queries, 0);
            let client = engine.client_resolver().unwrap();
            assert!(
                client
                    .resolve(&Name::from_ascii("node.private.test").unwrap(), RrType::A)
                    .is_err()
            );
            assert_eq!(client.stats_snapshot().upstream_queries, 0);
            client.shutdown();
        }
    }

    #[test]
    fn unavailable_fallback_does_not_disable_listener_policy() {
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:9".into()],
            fallback: vec!["tls://unavailable.test".into()],
            fallback_domain: vec!["+.private.test".into()],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        let network = courierust::courierust_net::outbound::generation();
        assert!(engine.plan.build_client(None, network).is_none());
        // Engine dials retain their separate fallback gate even when only the
        // default group was built. No bootstrap or external lookup is needed.
        let built = engine.plan.build_engine(None, network).unwrap();
        {
            let mut live = engine.live.write();
            live.primary = Some(built.primary);
            live.fallback = built.fallback;
        }
        assert_eq!(
            engine
                .resolve_ips("node.private.test", false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let (primary, _) = engine.live().unwrap();
        assert_eq!(primary.stats_snapshot().upstream_queries, 0);
    }

    #[test]
    fn fallback_patterns_select_the_same_upstream_for_dials_and_clients() {
        let (primary_port, _primary) = spawn_udp_server(|_| Some(Ipv4Addr::new(8, 8, 8, 8)));
        let (fallback_port, _fallback) = spawn_udp_server(|_| Some(Ipv4Addr::new(1, 1, 1, 1)));
        for (pattern, host, forced) in [
            ("exact.test", "exact.test", true),
            ("exact.test", "child.exact.test", false),
            ("+.tree.test", "tree.test", true),
            ("+.tree.test", "child.tree.test", true),
            ("+.tree.test", "nottree.test", false),
            ("time.*.test", "time.node.test", true),
            ("time.*.test", "child.time.node.test", false),
            ("*.stun.*.*", "child.stun.node.test", true),
            ("*", "any.test", true),
        ] {
            let engine = EngineResolver::from_settings(EngineDnsSettings {
                nameservers: vec![format!("127.0.0.1:{primary_port}")],
                fallback: vec![format!("127.0.0.1:{fallback_port}")],
                fallback_domain: vec![pattern.into()],
                ..EngineDnsSettings::default()
            })
            .unwrap();
            let expected = vec![v4(if forced { "1.1.1.1" } else { "8.8.8.8" })];
            assert_eq!(
                engine.resolve_ips(host, false).unwrap(),
                expected,
                "dial: {pattern}, {host}"
            );
            let client = engine.client_resolver().unwrap();
            let answer = client
                .resolve(&Name::from_ascii(host).unwrap(), RrType::A)
                .unwrap();
            assert_eq!(
                addresses_of(&answer),
                expected,
                "listener: {pattern}, {host}"
            );
            client.shutdown();
        }
    }

    #[test]
    fn country_filter_requires_an_address_source_for_the_configured_code() {
        use crate::geodata::geoip::{
            GeoIpManager,
            tests::{geoip_fixture, geosite_fixture},
        };

        let manager = GeoIpManager::new();
        manager.load_database_from_bytes(geosite_fixture()).unwrap();
        assert!(manager.is_loaded());
        let codes = vec!["CN".to_owned()];
        assert!(country_lookup(&codes, manager.clone()).is_none());
        manager.load_database_from_bytes(geoip_fixture()).unwrap();
        assert!(country_lookup(&["US".into()], manager.clone()).is_none());

        let (primary, _primary) = spawn_udp_server(|name| {
            Some(if name.to_ascii() == "inside.test" {
                Ipv4Addr::new(36, 1, 2, 3)
            } else {
                Ipv4Addr::new(8, 8, 8, 8)
            })
        });
        let (fallback, _fallback) = spawn_udp_server(|_| Some(Ipv4Addr::new(1, 1, 1, 1)));
        let resolver = EngineResolver::with_country_lookup(
            EngineDnsSettings {
                nameservers: vec![format!("127.0.0.1:{primary}")],
                fallback: vec![format!("127.0.0.1:{fallback}")],
                geoip: true,
                geoip_code: "cn".into(),
                ..Default::default()
            },
            |requested| {
                assert_eq!(requested, codes);
                country_lookup(requested, manager)
            },
        )
        .unwrap();
        for _ in 0..2 {
            assert_eq!(
                resolver.resolve_ips("inside.test", false).unwrap(),
                [v4("36.1.2.3")]
            );
            assert_eq!(
                resolver.resolve_ips("outside.test", false).unwrap(),
                [v4("1.1.1.1")]
            );
        }
    }

    #[test]
    fn fallback_filters_are_inactive_without_fallback_servers() {
        let (port, _server) = spawn_udp_server(|_| Some(Ipv4Addr::new(10, 1, 2, 3)));
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("127.0.0.1:{port}")],
            fallback_domain: vec!["*".into()],
            fallback_ipcidr: vec!["10.0.0.0/8".into()],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        assert_eq!(
            engine.resolve_ips("private.test", false).unwrap(),
            vec![v4("10.1.2.3")]
        );
        let client = engine.client_resolver().unwrap();
        let answer = client
            .resolve(&Name::from_ascii("private.test").unwrap(), RrType::A)
            .unwrap();
        assert_eq!(addresses_of(&answer), vec![v4("10.1.2.3")]);
        client.shutdown();
    }

    #[test]
    fn bogus_addresses_are_suspect_and_public_ones_are_not() {
        let policy = SuspectPolicy {
            bogus: true,
            ..SuspectPolicy::default()
        };
        for bogus in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(
                policy.rejects_primary(&[v4(bogus)], None),
                "{bogus} should be suspect"
            );
        }

        assert!(!policy.rejects_primary(&[v4("93.184.216.34")], None));
        assert!(!policy.rejects_primary(&[v4("1.1.1.1")], None));
        // One bad address is enough, even beside a good one.
        assert!(policy.rejects_primary(&[v4("93.184.216.34"), v4("10.0.0.1")], None));
    }

    #[test]
    fn ipcidr_matches_on_network_boundaries() {
        let policy = SuspectPolicy {
            networks: vec![IpCidr::parse("203.0.113.0/24").expect("cidr")],
            ..SuspectPolicy::default()
        };
        assert!(policy.rejects_primary(&[v4("203.0.113.7")], None));
        assert!(!policy.rejects_primary(&[v4("203.0.114.7")], None));
    }

    /// Country filtering must stay inactive when no database is loaded, rather
    /// than rejecting every answer: a filter that quietly rejects everything is
    /// worse than no filter, because the operator believes it is working.
    #[test]
    fn country_filter_is_inert_without_a_matcher() {
        let policy = SuspectPolicy {
            countries: vec!["CN".to_string()],
            ..SuspectPolicy::default()
        };
        let address = [v4("93.184.216.34")];

        assert!(!policy.rejects_primary(&address, None));

        let matcher: CountryLookup = Arc::new(|_code: &str, _ip: IpAddr| true);
        assert!(!policy.rejects_primary(&address, Some(&matcher)));
        let outside: CountryLookup = Arc::new(|_code: &str, _ip: IpAddr| false);
        assert!(policy.rejects_primary(&address, Some(&outside)));
        assert!(!SuspectPolicy::default().rejects_primary(&address, Some(&outside)));
    }

    /// A `fallback` list is what arms the bogus-address signal: without servers
    /// to re-resolve through there is no policy, and the resolver must not
    /// claim otherwise.
    #[test]
    fn fallback_policy_requires_both_a_list_and_a_signal() {
        let with_list = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["udp://192.0.2.53:53".to_string()],
            fallback: vec!["udp://192.0.2.54:53".to_string()],
            ..EngineDnsSettings::default()
        })
        .expect("resolver");
        assert!(with_list.has_fallback_policy());

        let without_list = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["udp://192.0.2.53:53".to_string()],
            ..EngineDnsSettings::default()
        })
        .expect("resolver");
        assert!(!without_list.has_fallback_policy());
    }

    // -- plan → resolver mapping -------------------------------------------

    /// `cache-size` reaches the resolver rather than being ignored, and zero is
    /// clamped: a cache that can hold nothing would turn every lookup into a
    /// round trip without saying so.
    #[test]
    fn cache_size_reaches_the_resolver() {
        let sized = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:53".to_string()],
            cache_size: 2,
            ..EngineDnsSettings::default()
        })
        .expect("resolver");
        assert_eq!(sized.plan.cache.warm_capacity, 2);

        let clamped = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:53".to_string()],
            cache_size: 0,
            ..EngineDnsSettings::default()
        })
        .expect("resolver");
        assert_eq!(clamped.plan.cache.warm_capacity, 1);
    }

    /// RecurseX reserves group ids 0 and 1 for its default and fallback groups,
    /// so a policy group's id and the rule that names it have to be produced by
    /// the same walk — a gap between them would route a suffix to a group that
    /// does not exist.
    #[test]
    fn policy_group_ids_start_at_two_and_are_contiguous() {
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            policy: [
                ("a.test, +.private.test".into(), vec!["192.0.2.1".into()]),
                ("b.test".into(), vec!["https://unresolved.test".into()]),
                ("c.test".into(), vec!["[2001:db8::53]:5353".into()]),
            ]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let groups = engine.plan.upstream_groups(None);
        let routes = engine.plan.routes.as_ref().unwrap();
        for (name, id) in [
            ("a.test", 2),
            ("sub.private.test", 2),
            ("b.test", 3),
            ("c.test", 4),
        ] {
            assert_eq!(routes.route(&parse_name(name).unwrap()), Route::Group(id));
            assert!(engine.uses_policy(name));
        }
        assert!(!engine.uses_policy("sub.a.test"));
        assert!(groups.extra[1].is_empty());
        assert_eq!(groups.extra[2][0].endpoint.ip, v4("2001:db8::53"));
        assert_eq!(groups.extra[2][0].endpoint.port, 5353);
    }

    // -- what a profile cannot express -------------------------------------

    /// These entries have to be IPs: a hostname here could only be resolved by
    /// the system resolver, which is the dependency the list exists to remove.
    /// Accepting it would look like it worked.
    ///
    /// A profile that names no bootstrap server still does not need the system
    /// resolver if it already named a server *by address* — which is the second
    /// half of this test.
    #[test]
    fn bootstrap_refuses_hostnames_and_falls_back_to_literal_servers() {
        assert!(bootstrap_candidates(&[], &[], &[]).is_empty());

        assert!(
            bootstrap_candidates(&["https://named.test/dns-query".to_string()], &[], &[])
                .is_empty(),
            "a hostname-named bootstrap resolver cannot bootstrap anything"
        );
        assert!(
            bootstrap_candidates(&["not a dns server".to_string()], &[], &[]).is_empty(),
            "an unparseable entry must not become a resolver"
        );

        assert_eq!(
            bootstrap_candidates(&["223.5.5.5".to_string()], &[], &[]).len(),
            1,
            "an IP literal is exactly what this list is for"
        );
        assert_eq!(
            bootstrap_candidates(&["tls://223.5.5.5".to_string()], &[], &[]).len(),
            1,
            "an encrypted bootstrap resolver is still an IP literal"
        );

        // The implicit half: a literal `nameservers` entry bootstraps the
        // hostname-named one beside it, and a duplicate is not asked twice.
        let named = vec![
            Upstream::parse("8.8.8.8").expect("literal"),
            Upstream::parse("https://dns.google/dns-query").expect("named"),
        ];
        let candidates = bootstrap_candidates(&["8.8.8.8".to_string()], &named, &[]);
        assert_eq!(
            candidates.len(),
            1,
            "the explicit entry and the literal nameserver are the same server"
        );
        assert_eq!(candidates[0].host(), "8.8.8.8");

        let explicit = bootstrap_candidates(&["[::1]:5353".into()], &named, &[]);
        assert_eq!(explicit, [Upstream::parse("[::1]:5353").unwrap()]);

        let implicit = bootstrap_candidates(&[], &named, &[]);
        assert_eq!(implicit.len(), 1, "only the literal is usable");
        assert_eq!(implicit[0].host(), "8.8.8.8");
    }

    #[test]
    fn bootstrap_preserves_both_families_and_tls_identity() {
        let mut config = ResolverConfig::default();
        config
            .dns
            .hosts
            .insert("dns.test", &[v4("2001:db8::53"), v4("192.0.2.53")])
            .unwrap();
        let bootstrap = Bootstrap::Resolver(Arc::new(Resolver::new(config)), true);
        let upstream = Upstream::parse("https://dns.test/custom").unwrap();
        let group = forwarders(&[upstream], Some(&bootstrap), "nameservers");
        assert_eq!(
            group.iter().map(|f| f.endpoint.ip).collect::<Vec<_>>(),
            [v4("192.0.2.53"), v4("2001:db8::53")]
        );
        assert!(
            group
                .iter()
                .all(|f| f.host.as_deref() == Some("dns.test") && f.doh_path() == "/custom")
        );
        for scheme in ["https", "tls", "quic", "h3"] {
            let pinned = Upstream::parse(&format!("{scheme}://dns.test#2001:db8::53")).unwrap();
            let group = forwarders(&[pinned], Some(&bootstrap), "nameservers");
            assert_eq!(group.len(), 1);
            assert_eq!(group[0].endpoint.ip, v4("2001:db8::53"));
        }
    }

    #[test]
    fn hosts_without_upstreams_resolve_before_the_physical_network() {
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            hosts: [("*.lab.invalid".into(), v4("2001:db8::2"))].into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            resolver.resolve("node.lab.invalid", 443).unwrap(),
            ["[2001:db8::2]:443".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolver.resolve_ips("node.lab.invalid", true).unwrap(),
            [v4("2001:db8::2")]
        );
        assert!(resolver.resolve_ips("node.lab.invalid", false).is_err());
        assert!(
            resolver
                .resolve("localhost", 443)
                .unwrap()
                .iter()
                .all(|a| a.ip().is_loopback())
        );
        assert!(resolver.stats().is_none());
    }

    /// The convenience constructor rejects unusable input before any query.
    #[test]
    fn a_profile_without_usable_servers_is_not_a_resolver() {
        assert!(EngineResolver::new(&[], &HashMap::new()).is_none());
        assert!(EngineResolver::new(&["not a dns server".to_string()], &HashMap::new()).is_none());
        assert!(EngineResolver::new(&["8.8.8.8".to_string()], &HashMap::new()).is_some());
    }

    #[test]
    fn malformed_runtime_upstreams_never_enable_another_resolver() {
        let capture = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        capture.set_nonblocking(true).unwrap();
        let invalid = vec!["not a dns server".to_owned()];
        let dns = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: invalid.clone(),
            ..Default::default()
        })
        .unwrap();
        assert!(!dns.hosts_only());
        assert!(dns.client_resolver().is_none());
        assert!(dns.resolve("private.test", 443).is_err());
        let dns = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![capture.local_addr().unwrap().to_string()],
            direct_servers: invalid.clone(),
            proxy_servers: invalid,
            ..Default::default()
        })
        .unwrap();
        for role in [DnsRole::Direct, DnsRole::ProxyServer] {
            assert!(dns.resolve_socket(role, "private.test", 443).is_err());
        }
        assert_eq!(
            capture.recv(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    /// Building the resolver is deferred, and a literal upstream needs no
    /// lookup to get there: `from_settings` performs no I/O at all.
    #[test]
    fn configuration_never_touches_the_network() {
        let started = Instant::now();
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["https://dns.invalid/dns-query".to_string()],
            default_nameserver: vec!["192.0.2.53".to_string()],
            ..EngineDnsSettings::default()
        })
        .expect("a plan is validated, not built");
        assert!(!resolver.has_fallback_policy());
        assert!(
            started.elapsed() < Duration::from_millis(BOOTSTRAP_BUDGET_MS / 2),
            "configuration must not wait on a lookup"
        );
    }

    // -- runtime -----------------------------------------------------------

    #[test]
    fn ip_literals_bypass_dns_entirely() {
        let resolver =
            EngineResolver::new(&["127.0.0.1:5353".to_string()], &HashMap::new()).unwrap();
        let addrs = resolver.resolve("10.1.2.3", 443).unwrap();
        assert_eq!(addrs, vec!["10.1.2.3:443".parse().unwrap()]);

        // ...and asking for the wrong family of a literal is not a lookup.
        let error = resolver.resolve_ips("10.1.2.3", true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn address_lookups_reject_empty_labels_before_hosts_or_upstreams() {
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:9".into()],
            hosts: [("node.test".into(), v4("192.0.2.8"))].into(),
            ..Default::default()
        })
        .unwrap();
        for host in ["node.test..", "node..test", "", "."] {
            assert_eq!(
                resolver.resolve(host, 443).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                resolver.resolve_ips(host, false).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert!(resolver.stats().is_none());
    }

    #[test]
    fn localhost_uses_loopback_without_contacting_upstream_and_honors_hosts() {
        let requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::clone(&requests);
        let (port, _server) = spawn_udp_server(move |_| {
            observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(Ipv4Addr::new(192, 0, 2, 7))
        });
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://127.0.0.1:{port}")],
            hosts: HashMap::from([("pinned.localhost".into(), v4("127.0.0.42"))]),
            ..Default::default()
        })
        .unwrap();
        for host in ["localhost", "App.LoCaLhOsT.", r"app.\108ocalhost"] {
            assert_eq!(
                resolver.resolve(host, 443).unwrap(),
                [
                    SocketAddr::new(v4("127.0.0.1"), 443),
                    SocketAddr::new(v4("::1"), 443),
                ]
            );
            assert_eq!(
                resolver.resolve_ips(host, false).unwrap(),
                [v4("127.0.0.1")]
            );
            assert_eq!(
                resolver.resolve_ips(host, true).unwrap(),
                [IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)]
            );
        }
        assert_eq!(
            resolver.resolve_ips("pinned.localhost", false).unwrap(),
            [v4("127.0.0.42")]
        );
        assert_eq!(
            resolver.resolve("pinned.localhost", 80).unwrap(),
            [SocketAddr::new(v4("127.0.0.42"), 80)]
        );
        assert!(resolver.stats().is_none());
        assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            resolver.resolve_ips("notlocalhost.test", false).unwrap(),
            [v4("192.0.2.7")]
        );
    }

    /// `hosts` wins over every server, so it must answer without a query. The
    /// configured upstream points at a documentation address and is never
    /// contacted.
    #[test]
    fn hosts_answers_without_asking_anyone() {
        let mut hosts = HashMap::new();
        hosts.insert("node.example".to_string(), v4("203.0.113.9"));

        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["udp://192.0.2.53:53".to_string()],
            hosts,
            ..EngineDnsSettings::default()
        })
        .expect("resolver with a host entry");
        let addresses = resolver
            .resolve("NODE.example.", 443)
            .expect("hosts entry should answer");
        assert_eq!(addresses, vec!["203.0.113.9:443".parse().unwrap()]);
    }

    #[test]
    fn forwarding_allows_a_response_within_the_query_budget() {
        let (port, _server) = spawn_udp_server(|_| {
            std::thread::sleep(Duration::from_millis(1_800));
            Some(Ipv4Addr::new(10, 9, 8, 7))
        });
        let config = forwarding_engine_config(QUERY_BUDGET_MS);
        let mut forwarders = recurse_x::forward::ForwarderSet::new(config.forwarder_roots, true, 0);
        forwarders
            .add(recurse_x::config::parse_upstream(&format!("udp://127.0.0.1:{port}")).unwrap());
        let query = recurse_x::Message::query(
            123,
            recurse_x::Name::from_ascii("delayed.example").unwrap(),
            recurse_x::RrType::A,
            true,
        );
        // Exercise the actual forwarding deadline without the separate
        // loopback-recursion multiplier applied by Resolver::resolve.
        let answer = forwarders
            .exchange(&query, &query.to_bytes().unwrap(), config.timeout_ms)
            .expect("answer within five seconds");
        assert!(
            matches!(answer.answers[0].rdata, recurse_x::RData::A(address)
            if address == Ipv4Addr::new(10, 9, 8, 7))
        );
    }

    #[test]
    fn a_configured_upstream_answers_and_is_used_for_both_families() {
        let (port, handle) = spawn_udp_server(|_| Some(Ipv4Addr::new(10, 9, 8, 7)));
        let resolver = EngineResolver::new(&[format!("udp://127.0.0.1:{port}")], &HashMap::new())
            .expect("a literal upstream needs no bootstrap");

        assert_eq!(
            resolver.resolve("entry.node.test", 8443).expect("resolved"),
            vec!["10.9.8.7:8443".parse().unwrap()]
        );
        assert_eq!(
            resolver
                .resolve_ips("entry.node.test", false)
                .expect("resolved"),
            vec![v4("10.9.8.7")]
        );
        drop(handle);
    }

    /// `default-nameserver` is what resolves an upstream that is itself named by
    /// a hostname. Nothing on this machine can resolve `named.test`, so the query
    /// only reaches a server because the bootstrap answered first — which is the
    /// difference between the setting being consumed and merely parsed.
    ///
    /// One fake server plays both roles and answers by name rather than by
    /// arrival order, so the test does not depend on how many queries a resolver
    /// chooses to send or in what order.
    #[test]
    fn default_nameserver_resolves_a_hostname_named_upstream() {
        let (port, handle) = spawn_udp_server(|name| {
            if name.to_ascii() == "named.test" {
                // Where the upstream hostname actually lives.
                Some(Ipv4Addr::LOCALHOST)
            } else {
                // The address the caller is asking for.
                Some(Ipv4Addr::new(10, 9, 8, 7))
            }
        });

        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://named.test:{port}")],
            default_nameserver: vec![format!("127.0.0.1:{port}")],
            ..EngineDnsSettings::default()
        })
        .expect("resolver");

        let addresses = resolver.resolve("entry.example", 443).expect("resolved");
        assert_eq!(addresses, vec!["10.9.8.7:443".parse().unwrap()]);
        drop(handle);
    }

    #[test]
    fn network_change_rebuilds_volatile_dns_and_cancels_bootstrap_backoff() {
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:5353".into()],
            ..Default::default()
        })
        .unwrap();
        let (first, _) = resolver.live().unwrap();
        assert!(Arc::ptr_eq(&first, &resolver.live().unwrap().0));
        // Simulate an old network without disturbing other live test engines.
        {
            let mut live = resolver.live.write();
            live.network = live.network.wrapping_sub(1);
            live.next_attempt = Instant::now() + BUILD_RETRY;
        }
        let (second, _) = resolver.live().unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&second, &resolver.live().unwrap().0));
    }

    /// Without a bootstrap server the upstream hostname cannot be turned into an
    /// address. Keep the failed build's retry deadline across subsequent dials.
    #[test]
    fn a_hostname_upstream_without_a_bootstrap_fails_once_and_backs_off() {
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["udp://dns.invalid:53".to_string()],
            ..EngineDnsSettings::default()
        })
        .expect("a plan is validated, not built");

        let error = resolver
            .resolve("entry.example", 443)
            .expect_err("nothing can reach dns.invalid");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let next_attempt = resolver.live.read().next_attempt;
        assert!(next_attempt > Instant::now());
        assert!(resolver.resolve("entry.example", 443).is_err());
        // A failed rebuild assigns a fresh deadline. Keeping the same value
        // proves both address-family lookups respected the existing backoff,
        // without relying on scheduler latency under parallel CI load.
        assert_eq!(resolver.live.read().next_attempt, next_attempt);
    }
    #[test]
    fn suspect_answer_is_not_used_when_fallback_has_no_answer() {
        let (primary_port, _primary) = spawn_udp_server(|_| Some(Ipv4Addr::LOCALHOST));
        let (fallback_port, _fallback) = spawn_udp_server(|_| None);
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://127.0.0.1:{primary_port}")],
            fallback: vec![format!("udp://127.0.0.1:{fallback_port}")],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        assert!(resolver.resolve_ips("poison.test", false).is_err());
    }

    #[test]
    fn suspect_answer_is_replaced_by_usable_fallback() {
        let (primary_port, _primary) = spawn_udp_server(|_| Some(Ipv4Addr::LOCALHOST));
        let (fallback_port, _fallback) = spawn_udp_server(|_| Some(Ipv4Addr::new(1, 1, 1, 1)));
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://127.0.0.1:{primary_port}")],
            fallback: vec![format!("udp://127.0.0.1:{fallback_port}")],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        for _ in 0..2 {
            assert_eq!(
                resolver.resolve_ips("poison.test", false).unwrap(),
                [v4("1.1.1.1")]
            );
        }
        let (primary, extra) = resolver.live().unwrap();
        assert!(extra.is_none());
        let stats = primary.stats_snapshot();
        assert_eq!(stats.fallback_triggered, 1);
        assert_eq!(stats.cache_hits, 1);
    }

    #[test]
    fn unusable_final_fallback_is_rejected_even_on_cache_hit() {
        let (port, _server) = spawn_udp_server(|_| Some(Ipv4Addr::LOCALHOST));
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:9".into()],
            fallback: vec![format!("127.0.0.1:{port}")],
            fallback_domain: vec!["private.test".into()],
            ..Default::default()
        })
        .unwrap();
        for _ in 0..2 {
            let err = engine.resolve_ips("private.test", false).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn country_retry_and_forced_fallback_share_the_final_address_filter() {
        let (seen, primary_queries) = std::sync::mpsc::channel();
        let (primary, _primary) = spawn_udp_server(move |name| {
            let _ = seen.send(name.to_ascii());
            Some(Ipv4Addr::new(8, 8, 8, 8))
        });
        let (fallback, _fallback) = spawn_udp_server(|name| {
            Some(if name.to_ascii() == "reject.test" {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::new(1, 1, 1, 1)
            })
        });
        let mut engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("127.0.0.1:{primary}")],
            fallback: vec![format!("127.0.0.1:{fallback}")],
            fallback_domain: vec!["forced.test".into(), "reject.test".into()],
            ..Default::default()
        })
        .unwrap();
        let plan = Arc::get_mut(&mut engine.plan).unwrap();
        plan.suspect.countries = vec!["CN".into()];
        plan.country = Some(Arc::new(|_, _| false));
        for host in ["retry.test", "forced.test"] {
            assert_eq!(
                engine.resolve(host, 53).unwrap(),
                [SocketAddr::new(v4("1.1.1.1"), 53)]
            );
        }
        assert_eq!(
            engine.resolve("reject.test", 53).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            primary_queries.try_iter().collect::<Vec<_>>(),
            ["retry.test"]
        );
    }

    #[test]
    fn forced_fallback_never_queries_primary() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let queries = Arc::new(AtomicUsize::new(0));
        let observed = queries.clone();
        let (primary_port, _primary) = spawn_udp_server(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Some(Ipv4Addr::new(8, 8, 8, 8))
        });
        let (fallback_port, _fallback) = spawn_udp_server(|_| Some(Ipv4Addr::new(1, 1, 1, 1)));
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://127.0.0.1:{primary_port}")],
            fallback: vec![format!("udp://127.0.0.1:{fallback_port}")],
            fallback_domain: vec!["+.blocked.test".into()],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        assert_eq!(
            resolver.resolve_ips("a.blocked.test", false).unwrap(),
            vec![v4("1.1.1.1")]
        );
        assert_eq!(queries.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn explicit_hosts_and_policy_preserve_private_addresses() {
        let (port, _server) = spawn_udp_server(|_| Some(Ipv4Addr::new(10, 1, 2, 3)));
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("udp://127.0.0.1:{port}")],
            fallback: vec!["udp://127.0.0.1:9".into()],
            policy: HashMap::from([(
                "+.private.test".into(),
                vec![format!("udp://127.0.0.1:{port}")],
            )]),
            hosts: HashMap::from([("local.test".into(), v4("192.168.1.2"))]),
            fallback_domain: vec!["+.private.test".into(), "local.test".into()],
            ..EngineDnsSettings::default()
        })
        .unwrap();
        assert_eq!(
            resolver.resolve_ips("a.private.test", false).unwrap(),
            vec![v4("10.1.2.3")]
        );
        assert_eq!(
            resolver.resolve_ips("local.test", false).unwrap(),
            vec![v4("192.168.1.2")]
        );
    }

    #[test]
    fn profile_limits_reach_both_roles_and_stats_do_not_start_a_resolver() {
        let (port, _) = spawn_udp_server(|_| Some(Ipv4Addr::new(192, 0, 2, 2)));
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("127.0.0.1:{port}")],
            query_budget_ms: 1250,
            max_ttl_cap: 15,
            negative_ttl_cap: 12,
            stale_window_secs: 0,
            ..Default::default()
        })
        .unwrap();
        assert!(engine.stats().is_none());
        for _ in 0..2 {
            let answer = engine.address_answer("counter.test", false).unwrap();
            assert_eq!(answer.addresses, [v4("192.0.2.2")]);
            assert!((1..=15).contains(&answer.ttl));
        }
        let (stats, fallback) = engine.stats().unwrap();
        assert!(fallback.is_none());
        assert_eq!(stats.cache_hits, 1);
        for resolver in [engine.live().unwrap().0, engine.client_resolver().unwrap()] {
            let cfg = resolver.config();
            assert_eq!(cfg.engine.timeout_ms, 1250);
            assert_eq!(cfg.engine.query_budget_ms, 1250);
            assert_eq!(cfg.cache.max_ttl_cap, 15);
            assert_eq!(cfg.cache.negative_ttl_cap, 12);
            assert_eq!(cfg.cache.stale_window_secs, 0);
        }
    }

    #[test]
    fn capped_answer_expires_even_if_upstream_supplies_a_longer_ttl() {
        let mut n = 0;
        let (port, _) = spawn_udp_server(move |_| {
            n += 1;
            Some(Ipv4Addr::new(192, 0, 2, n))
        });
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec![format!("127.0.0.1:{port}")],
            max_ttl_cap: 1,
            stale_window_secs: 0,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            resolver.resolve_ips("expiry.test", false).unwrap(),
            [v4("192.0.2.1")]
        );
        std::thread::sleep(std::time::Duration::from_millis(1200));
        assert_eq!(
            resolver.resolve_ips("expiry.test", false).unwrap(),
            [v4("192.0.2.2")]
        );
        let stats = resolver.stats().unwrap().0;
        assert_eq!((stats.queries, stats.cache_misses), (2, 2));
    }

    #[test]
    fn all_cache_tiers_follow_the_configured_budget() {
        let resolver = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["127.0.0.1:53".into()],
            cache_size: 1024,
            ..EngineDnsSettings::default()
        })
        .unwrap();
        let cache = resolver.plan.cache;
        assert_eq!(cache.warm_capacity, 1024);
        assert!(cache.hot_capacity + cache.cold_capacity + cache.nx_capacity <= 1024);
    }
}
