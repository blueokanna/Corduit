//! DNS handling with Fake-IP support

mod wire;

pub(super) use self::wire::MAX_QUERY;
use self::wire::Request;
use crate::common::domain::{HOST_GLOB, filter_glob, host_matches};
use crate::common::lru::LruCache;
use crate::dns::engine_resolver::{
    AddressAnswer, EngineResolver, NegativeDnsAnswer, negative_dns_answer, resolver,
};
use crate::dns::pattern::{
    LOCAL_HOSTNAME_SUFFIXES, any_suffix_matches, normalize_suffix, suffix_matches,
};
use crate::netstack::solidtcp::error::{Result, SolidTcpError};
pub(super) use crate::tun_config::{DEFAULT_DNS_PORT, Transport};
pub use crate::tun_config::{
    DnsInterception, FakeIpConfig, PreMatcher, PreRejection, validate_interception,
};
use crate::tun_config::{FakeIpFilterMode, REJECT_ADDRESS};
use alloc::borrow::Cow;
use alloc::collections::{BTreeSet, VecDeque};
use parking_lot::{Mutex, RwLock};
use recurse_x::hosts::HostsTable;
use recurse_x::pattern::DomainPattern;
use recurse_x::wire::WireBytes;
use recurse_x::{Rcode, RrClass};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::warn;

enum ClientDnsAnswer {
    Addresses(AddressAnswer),
    NoData,
    NxDomain,
}

/// TTL of a fake-IP answer, in seconds.
///
/// Deliberately tiny. The mapping behind a fake address lives only in this
/// process, while the client may keep dialling the address for as long as its
/// resolver honours the TTL. After a restart — or an explicit pool reset —
/// every previously handed-out address is unmappable, so the window in which a
/// client can still hold a stale one has to stay short enough to matter less
/// than the re-resolution it costs.
pub const FAKE_IP_TTL_SECS: u32 = 10;
const FIRST_FAKE_IP_OFFSET: u32 = 3;

/// Fake-IP entry
#[derive(Debug, Clone)]
pub struct FakeIpEntry {
    pub ip: Ipv4Addr,
    pub domain: String,
    pub expires: Instant,
}

/// Both indexes change under one lock. Reverse lookups never renew a DNS lease.
/// RecurseX 0.2.7 allocates from offset 1 and refreshes idle time on lookup.
/// TUN reserves offsets 1 and 2 and only renews leases on DNS requests.
pub struct FakeIpPool {
    config: PoolConfig,
    leases: RwLock<Leases>,
}

// The adapter and the synthetic prefix can differ. A directed broadcast on
// either network must never become a DNS lease or a recoverable stale name.
struct PoolConfig {
    range_start: Ipv4Addr,
    pool_size: u32,
    ttl: Duration,
    broadcasts: [Ipv4Addr; 2],
}

impl PoolConfig {
    fn new(config: FakeIpConfig, adapter_broadcast: Option<Ipv4Addr>) -> Self {
        let FakeIpConfig {
            range_start,
            pool_size,
            ttl,
        } = config;
        // Only aligned profile CIDRs (/16 through /24) imply a subnet.
        // The low-level API also accepts arbitrary, smaller lease counts.
        let broadcast = if (256..=65536).contains(&pool_size)
            && pool_size.is_power_of_two()
            && u32::from(range_start).is_multiple_of(pool_size)
        {
            Ipv4Addr::from(u32::from(range_start) | (pool_size - 1))
        } else {
            Ipv4Addr::BROADCAST
        };
        Self {
            range_start,
            pool_size,
            ttl,
            broadcasts: [broadcast, adapter_broadcast.unwrap_or(Ipv4Addr::BROADCAST)],
        }
    }

    fn in_lease_range(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(u32::from(self.range_start))
            .is_some_and(|n| (FIRST_FAKE_IP_OFFSET..self.pool_size).contains(&n))
    }

    fn reserved(&self, ip: Ipv4Addr) -> bool {
        ip == REJECT_ADDRESS || ip.is_broadcast() || self.broadcasts.contains(&ip)
    }
}

struct Lease {
    domain: Arc<str>,
    expires: Instant,
    advertised_until: Instant,
}

struct Leases {
    names: HashMap<Arc<str>, Ipv4Addr>,
    addresses: LruCache<Ipv4Addr, Lease>,
    next: u32,
    unused: u32,
    recycled: VecDeque<Ipv4Addr>,
    // Reset forgets names immediately, but clients may still cache the address.
    held: BTreeSet<(Instant, Ipv4Addr)>,
}

impl Leases {
    fn new(config: &PoolConfig, next: u32) -> Self {
        // Count overlapping reservations only once, so a full pool cannot
        // wrap around and replace a live lease.
        let [pool, adapter] = config.broadcasts;
        let reserved = [REJECT_ADDRESS, Ipv4Addr::BROADCAST, pool, adapter];
        let mut unused = config.pool_size.saturating_sub(FIRST_FAKE_IP_OFFSET);
        for (i, ip) in reserved.iter().enumerate() {
            if config.in_lease_range(*ip) && !reserved[..i].contains(ip) {
                unused -= 1;
            }
        }
        Self {
            names: HashMap::new(),
            addresses: LruCache::new(
                NonZeroUsize::new(unused as usize).unwrap_or(NonZeroUsize::MIN),
            ),
            next,
            unused,
            recycled: VecDeque::new(),
            held: BTreeSet::new(),
        }
    }

    // Only DNS requests promote entries. The common lifetime keeps the tail
    // ordered by expiry, even when a frequently queried name is renewed.
    fn expire_one(&mut self, now: Instant) -> bool {
        if self
            .addresses
            .peek_lru()
            .is_none_or(|(_, lease)| lease.expires > now)
        {
            return false;
        }
        let (ip, lease) = self.addresses.pop_lru().unwrap();
        self.names.remove(&lease.domain);
        self.recycled.push_back(ip);
        true
    }

    fn clear(&mut self, now: Instant) {
        self.names = HashMap::new();
        while let Some((ip, lease)) = self.addresses.pop_lru() {
            if lease.advertised_until > now {
                self.held.insert((lease.advertised_until, ip));
            } else {
                self.recycled.push_back(ip);
            }
        }
    }

    fn allocate(
        &mut self,
        config: &PoolConfig,
        domain: &str,
        now: Instant,
        advertised: Duration,
    ) -> Result<Ipv4Addr> {
        let expires = now.checked_add(config.ttl).ok_or_else(|| {
            SolidTcpError::DnsError("Fake-IP lease lifetime exceeds the system clock range".into())
        })?;
        let advertised_until = now + advertised.min(config.ttl);
        if let Some(&ip) = self.names.get(domain) {
            let lease = self.addresses.get_mut(&ip).unwrap();
            lease.expires = expires;
            lease.advertised_until = lease.advertised_until.max(advertised_until);
            return Ok(ip);
        }
        let ip = if self.unused > 0 {
            let addr = loop {
                let addr = u32::from(config.range_start)
                    .checked_add(self.next)
                    .ok_or(SolidTcpError::FakeIpPoolExhausted)?;
                self.next += 1;
                if self.next == config.pool_size {
                    self.next = FIRST_FAKE_IP_OFFSET;
                }
                if !config.reserved(Ipv4Addr::from(addr)) {
                    break addr;
                }
            };
            self.unused -= 1;
            Ipv4Addr::from(addr)
        } else {
            if self.recycled.is_empty() && self.held.first().is_some_and(|(until, _)| *until <= now)
            {
                let (_, ip) = self.held.pop_first().unwrap();
                self.recycled.push_back(ip);
            }
            if self.recycled.is_empty() {
                self.expire_one(now);
            }
            self.recycled
                .pop_front()
                .ok_or(SolidTcpError::FakeIpPoolExhausted)?
        };
        let domain: Arc<str> = Arc::from(domain);
        self.names.insert(Arc::clone(&domain), ip);
        self.addresses.put(
            ip,
            Lease {
                domain,
                expires,
                advertised_until,
            },
        );
        Ok(ip)
    }
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self::with_config(FakeIpConfig::default())
    }

    pub fn with_config(config: FakeIpConfig) -> Self {
        Self::with_offset(config, 0, None)
    }

    /// Avoid systematically assigning the first cached addresses of a previous
    /// TUN session to unrelated names on startup. This is not persistence.
    pub(super) fn for_tun(config: FakeIpConfig, broadcast: Option<Ipv4Addr>) -> Result<Self> {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes)
            .map_err(|_| SolidTcpError::DnsError("could not initialize Fake-IP cursor".into()))?;
        Ok(Self::with_offset(
            config,
            u32::from_ne_bytes(bytes),
            broadcast,
        ))
    }

    fn with_offset(config: FakeIpConfig, offset: u32, broadcast: Option<Ipv4Addr>) -> Self {
        let config = PoolConfig::new(config, broadcast);
        let count = config.pool_size.saturating_sub(FIRST_FAKE_IP_OFFSET);
        let next = FIRST_FAKE_IP_OFFSET + offset % count.max(1);
        Self {
            leases: RwLock::new(Leases::new(&config, next)),
            config,
        }
    }

    pub fn allocate(&self, domain: &str) -> Result<Ipv4Addr> {
        self.allocate_for(domain, Duration::ZERO)
    }

    fn allocate_for(&self, domain: &str, advertised: Duration) -> Result<Ipv4Addr> {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if domain.is_empty() || domain.ends_with('.') {
            return Err(SolidTcpError::DnsError("invalid Fake-IP name".into()));
        }
        let domain = if domain
            .bytes()
            .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
        {
            Cow::Owned(domain.to_lowercase())
        } else {
            Cow::Borrowed(domain)
        };
        let mut leases = self.leases.write();
        leases.allocate(&self.config, &domain, Instant::now(), advertised)
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.lookup_shared(ip).map(|name| name.to_string())
    }

    pub(super) fn lookup_shared(&self, ip: Ipv4Addr) -> Option<Arc<str>> {
        let leases = self.leases.read();
        let lease = leases.addresses.peek(&ip)?;
        (lease.expires > Instant::now()).then(|| Arc::clone(&lease.domain))
    }

    pub fn is_fake_ip(&self, ip: Ipv4Addr) -> bool {
        let start = u64::from(u32::from(self.config.range_start));
        let val = u64::from(u32::from(ip));
        let end = start + u64::from(self.config.pool_size);
        val >= start && val < end
    }

    /// Reserved offsets can never be stale DNS answers.
    pub(super) fn is_allocatable(&self, ip: Ipv4Addr) -> bool {
        self.config.in_lease_range(ip) && !self.config.reserved(ip)
    }

    pub(super) fn is_broadcast(&self, ip: Ipv4Addr) -> bool {
        ip.is_broadcast() || self.config.broadcasts.contains(&ip)
    }

    pub fn cleanup(&self) {
        let mut leases = self.leases.write();
        let now = Instant::now();
        while leases.expire_one(now) {}
    }

    pub fn cleanup_expired(&self) {
        self.cleanup();
    }

    pub fn size(&self) -> usize {
        self.leases.read().names.len()
    }

    pub fn clear(&self) {
        let mut leases = self.leases.write();
        leases.clear(Instant::now());
    }
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

/// DNS query type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum DnsQueryType {
    A = 1,
    AAAA = 28,
    CNAME = 5,
    Other = 0,
}

impl DnsQueryType {
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            28 => Self::AAAA,
            5 => Self::CNAME,
            _ => Self::Other,
        }
    }
    pub fn to_u16(self) -> u16 {
        self as u16
    }
}

/// Parsed DNS query
#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub id: u16,
    pub domain: String,
    pub qtype: DnsQueryType,
    pub qclass: u16,
}

/// Upper bound for upstream answers. OS lookups expose no TTL and use this value.
pub const REAL_ANSWER_TTL_SECS: u32 = 60;

/// TTL of a static `hosts` answer. A literal in a profile does not expire.
pub const HOSTS_TTL_SECS: u32 = recurse_x::hosts::DEFAULT_HOSTS_TTL;

/// How the client-facing responder answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientDnsMode {
    /// Hand out an address from the fake pool and let the router resolve the
    /// real one by domain. The client never sees or caches the real address, and
    /// every connection stays routable by name.
    FakeIp,
    /// Resolve for real and return the address.
    Normal,
}

impl ClientDnsMode {
    /// Read the mode from a profile's `enhanced-mode`.
    ///
    /// `redir-host` maps to [`ClientDnsMode::Normal`]: this responder answers
    /// with the real address and routes on the resolved IP, which is what the
    /// client gets either way. An unrecognised value falls back to normal,
    /// because resolving for real is the mode that cannot silently lose the
    /// domain a connection was made to.
    pub fn from_profile(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "fake-ip" | "fakeip" | "fake_ip" => Self::FakeIp,
            _ => Self::Normal,
        }
    }
}

/// Client-facing DNS behaviour, taken from the profile's `dns` section.
///
/// Everything a query needs is normalized here, once, so the per-query path is
/// comparisons rather than parsing.
#[derive(Debug, Clone)]
pub struct ClientDnsSettings {
    /// Consult the current rule table without keeping an obsolete engine alive.
    pub pre_match: Option<std::sync::Weak<dyn PreMatcher>>,
    pub mode: ClientDnsMode,
    /// Which TUN destinations are handled locally and whether to force real answers.
    pub interception: DnsInterception,
    pub fake_ip: FakeIpConfig,
    /// `fake-ip-filter` suffixes, label patterns and explicit whole-host globs.
    pub filter: Vec<String>,
    pub filter_mode: FakeIpFilterMode,
    pub always_real_ip: Vec<String>,
    /// `hosts`: name to addresses, keys lower-cased.
    pub hosts: Vec<(String, Vec<IpAddr>)>,
    /// Alias owners require actual resolution even when the default is Fake-IP.
    pub aliases: std::collections::HashSet<recurse_x::Name>,
    /// Resolve and answer `AAAA` queries. When false every `AAAA` query gets an
    /// empty answer, which makes a client fall back to `A` instead of stalling
    /// on a v6 path the tunnel may not carry; that is why it defaults to false.
    pub ipv6: bool,
    /// TTL handed to the client for a fake address.
    pub fake_ip_ttl: u32,
}

impl Default for ClientDnsSettings {
    fn default() -> Self {
        Self {
            pre_match: None,
            mode: ClientDnsMode::FakeIp,
            interception: DnsInterception::default(),
            fake_ip: FakeIpConfig::default(),
            filter: Vec::new(),
            filter_mode: FakeIpFilterMode::default(),
            always_real_ip: Vec::new(),
            hosts: Vec::new(),
            aliases: Default::default(),
            ipv6: false,
            fake_ip_ttl: FAKE_IP_TTL_SECS,
        }
    }
}

impl ClientDnsSettings {
    /// Build from profile values.
    pub fn from_parts(
        mode: ClientDnsMode,
        fake_ip_range: &str,
        filter: &[String],
        hosts: &[(String, Vec<IpAddr>)],
    ) -> std::result::Result<Self, String> {
        Self::from_filter_entries(
            mode,
            fake_ip_range,
            filter.iter().map(String::as_str),
            hosts,
        )
    }

    pub(crate) fn from_filter_entries<'a>(
        mode: ClientDnsMode,
        fake_ip_range: &str,
        filter: impl Iterator<Item = &'a str>,
        hosts: &[(String, Vec<IpAddr>)],
    ) -> std::result::Result<Self, String> {
        let mut normalized = Vec::with_capacity(filter.size_hint().0);
        let mut globs = 0;
        for entry in filter.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(pattern) = filter_glob(entry, &mut globs)? {
                normalized.push(format!("{HOST_GLOB}{pattern}"));
                continue;
            }
            let pattern = DomainPattern::parse(entry).map_err(|e| e.to_string())?;
            normalized.push(match pattern {
                DomainPattern::Any | DomainPattern::Wildcard(_) => entry.to_ascii_lowercase(),
                _ => normalize_suffix(entry),
            });
        }
        normalized.sort();
        normalized.dedup();

        let mut static_hosts = Vec::with_capacity(hosts.len());
        for (name, addresses) in hosts {
            if addresses.is_empty()
                || !matches!(DomainPattern::parse(name), Ok(p) if p != DomainPattern::Any)
            {
                return Err("invalid static DNS pattern or missing address".into());
            }
            static_hosts.push((crate::dns::pattern::host_key(name), addresses.clone()));
        }
        static_hosts.sort_unstable();

        Ok(Self {
            mode,
            pre_match: None,
            interception: DnsInterception::default(),
            fake_ip: FakeIpConfig::from_cidr(fake_ip_range)?,
            filter: normalized,
            filter_mode: FakeIpFilterMode::default(),
            always_real_ip: Vec::new(),
            hosts: static_hosts,
            aliases: Default::default(),
            ipv6: false,
            fake_ip_ttl: FAKE_IP_TTL_SECS,
        })
    }

    /// `auto` defaults to UDP/53 and includes TCP/53 with Fake-IP.
    /// `native` and `hijack` both default to UDP and TCP/53.
    /// Explicit destinations replace those defaults. A bare destination matches both
    /// transports. `disabled` bypasses the local responder even with selectors.
    pub fn with_interception(
        mut self,
        mode: &str,
        selectors: &[String],
    ) -> std::result::Result<Self, String> {
        self.interception = DnsInterception::parse(mode, selectors)?;
        Ok(self)
    }

    /// Whether this policy intercepts UDP queries to the given DNS server.
    pub fn intercepts_udp(&self, dst: std::net::SocketAddr) -> bool {
        self.interception.matches(Transport::Udp, dst)
    }

    /// Whether `AAAA` queries are answered.
    pub fn with_ipv6(mut self, ipv6: bool) -> Self {
        self.ipv6 = ipv6;
        self
    }

    /// TTL to hand out for a fake address.
    ///
    /// A zero TTL would be a client that re-resolves on every connection while
    /// gaining nothing, so it is treated as "use the default".
    pub fn with_fake_ip_ttl(mut self, ttl: u32) -> Self {
        if ttl > 0 {
            self.fake_ip_ttl = ttl;
        }
        self
    }
}

/// The part of [`ClientDnsSettings`] the responder itself needs.
///
/// The pool owns the range; this owns how a name is answered. Keeping them apart
/// means there is exactly one owner for each fact and no way for two copies to
/// disagree.
struct AnswerPolicy {
    pre_match: Option<std::sync::Weak<dyn PreMatcher>>,
    mode: ClientDnsMode,
    interception: DnsInterception,
    filter: Vec<String>,
    filter_mode: FakeIpFilterMode,
    always_real_ip: Vec<String>,
    patterns: Vec<DomainPattern>,
    host_globs: Vec<String>,
    rule_filter: Option<crate::tun_config::FakeIpMatcher>,
    hosts: HostsTable,
    aliases: std::collections::HashSet<recurse_x::Name>,
    ipv6: bool,
    fake_ip_ttl: u32,
}

impl AnswerPolicy {
    fn from_settings(mut settings: ClientDnsSettings) -> Self {
        let mut hosts = HostsTable::new(HOSTS_TTL_SECS);
        settings.hosts.sort_unstable();
        for (name, addresses) in settings.hosts {
            if let Err(error) = hosts.insert(&name, &addresses) {
                warn!(%error, "Invalid static DNS mapping");
            }
        }
        let mut patterns = Vec::new();
        let mut host_globs = Vec::new();
        let mut globs = 0;
        let mut filter = Vec::new();
        for entry in settings.filter {
            match filter_glob(&entry, &mut globs) {
                Ok(Some(pattern)) => {
                    host_globs.push(pattern);
                    continue;
                }
                Err(error) => {
                    warn!(%error, "Invalid Fake-IP host glob");
                    continue;
                }
                Ok(None) => (),
            }
            match DomainPattern::parse(&entry) {
                Ok(pattern @ (DomainPattern::Any | DomainPattern::Wildcard(_))) => {
                    patterns.push(pattern)
                }
                Ok(_) => filter.push(normalize_suffix(&entry)),
                Err(error) => warn!(%error, "Invalid Fake-IP filter"),
            }
        }
        filter.sort_unstable();
        filter.dedup();
        let interception = if settings.mode == ClientDnsMode::FakeIp {
            settings.interception.for_fake_ip()
        } else {
            settings.interception
        };
        Self {
            pre_match: settings.pre_match,
            mode: if interception.native() {
                ClientDnsMode::Normal
            } else {
                settings.mode
            },
            interception,
            filter,
            filter_mode: settings.filter_mode,
            always_real_ip: settings
                .always_real_ip
                .iter()
                .map(|p| crate::common::domain::host_key(p))
                .collect(),
            patterns,
            host_globs,
            rule_filter: None,
            hosts,
            aliases: settings.aliases,
            ipv6: settings.ipv6,
            fake_ip_ttl: settings.fake_ip_ttl,
        }
    }

    /// Must this name be resolved for real?
    fn is_filtered(&self, domain: &str, name: &recurse_x::Name) -> bool {
        self.filtered_by(domain, || {
            self.patterns.iter().any(|pattern| pattern.matches(name))
        })
    }

    fn filtered_by(&self, domain: &str, patterns: impl FnOnce() -> bool) -> bool {
        if !domain.contains('.') {
            return true;
        }
        if any_suffix_matches(domain, LOCAL_HOSTNAME_SUFFIXES) || suffix_matches(domain, "arpa") {
            return true;
        }
        if Self::matches_globs(&self.always_real_ip, domain) {
            return true;
        }
        let matched = patterns() || self.matches_filter(domain);
        match self.filter_mode {
            FakeIpFilterMode::Blacklist => matched,
            FakeIpFilterMode::Whitelist => !matched,
        }
    }

    fn matches_globs(patterns: &[String], domain: &str) -> bool {
        if !patterns.is_empty() && domain.is_ascii() {
            let host = domain.strip_suffix('.').unwrap_or(domain);
            let lower;
            let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
                lower = host.to_ascii_lowercase();
                &lower
            } else {
                host
            };
            return patterns.iter().any(|pattern| host_matches(pattern, host));
        }
        false
    }

    fn matches_filter(&self, domain: &str) -> bool {
        if self.rule_filter.as_ref().is_some_and(|rule| rule(domain))
            || Self::matches_globs(&self.host_globs, domain)
        {
            return true;
        }
        if self.filter.is_empty() {
            return false;
        }
        let mut suffix = domain.trim_end_matches('.');
        loop {
            if self
                .filter
                .binary_search_by(|key| {
                    key.bytes()
                        .cmp(suffix.bytes().map(|b| b.to_ascii_lowercase()))
                })
                .is_ok()
            {
                return true;
            }
            let Some((_, rest)) = suffix.split_once('.') else {
                return false;
            };
            suffix = rest;
        }
    }
}

/// What the responder wants done with a query.
#[derive(Debug)]
pub enum DnsVerdict {
    /// Consume this question without writing a response or forwarding it.
    Drop,
    /// Send these bytes back to the client. `faked_domain` is set when a fake
    /// address was allocated, for stats and for the reverse mapping.
    Answer {
        bytes: Vec<u8>,
        faked_domain: Option<String>,
    },
    /// Use ordinary UDP routing for the unconfigured normal-mode responder.
    Forward,
}

pub(super) enum DnsWork {
    Local(DnsVerdict),
    Upstream(DnsLookup),
}

pub(super) struct DnsLookup {
    request: Request,
    upstream: Upstream,
}

enum Upstream {
    Record(Arc<EngineResolver>),
    Address {
        engine: Option<Arc<EngineResolver>>,
        trusted: bool,
    },
}

impl DnsLookup {
    pub(super) fn budget(&self) -> Duration {
        match &self.upstream {
            Upstream::Record(engine) => engine.query_budget(),
            Upstream::Address {
                engine: Some(engine),
                ..
            } => engine.query_budget(),
            _ => Duration::from_millis(crate::dns::engine_resolver::default_query_budget_ms()),
        }
    }

    pub(super) fn failure(&self) -> Result<DnsVerdict> {
        self.request.local_answer(Rcode::SERVFAIL, &[], 0)
    }

    pub(super) fn resolve(
        &self,
        handler: &DnsHandler,
        deadline: Option<Instant>,
    ) -> Result<DnsVerdict> {
        let request = &self.request;
        let expired = || deadline.is_some_and(|end| Instant::now() >= end);
        if expired() || request.network != courierust::courierust_net::outbound::generation() {
            return self.failure();
        }
        let bytes = match &self.upstream {
            Upstream::Record(engine) => request.native_record(engine, deadline)?,
            Upstream::Address { engine, trusted } => {
                let answer =
                    DnsHandler::resolve_real(request, engine.as_deref(), *trusted, deadline);
                if expired() {
                    return self.failure();
                }
                handler.build_real_answer(request, answer)?
            }
        };
        Ok(DnsVerdict::Answer {
            bytes,
            faked_domain: None,
        })
    }
}

/// Only client DNS answers create an observation. Shared CDN addresses are
/// deliberately ambiguous; guessing a hostname would select the wrong rule.
struct ObservedDomain {
    network: u64,
    name: Option<Arc<str>>,
    expires: Instant,
}

/// DNS handler
pub struct DnsHandler {
    fake_ip_pool: Arc<FakeIpPool>,
    policy: AnswerPolicy,
    observed: Mutex<LruCache<IpAddr, ObservedDomain>>,
}

impl DnsHandler {
    pub fn new(pool: Arc<FakeIpPool>, settings: &ClientDnsSettings) -> Self {
        Self::from_owned(pool, settings.clone(), None)
    }

    pub(super) fn from_owned(
        pool: Arc<FakeIpPool>,
        mut settings: ClientDnsSettings,
        rule_filter: Option<crate::tun_config::FakeIpMatcher>,
    ) -> Self {
        settings.fake_ip_ttl =
            u64::from(settings.fake_ip_ttl).min(pool.config.ttl.as_secs()) as u32;
        let mut policy = AnswerPolicy::from_settings(settings);
        policy.rule_filter = rule_filter;
        Self {
            fake_ip_pool: pool,
            policy,
            observed: Mutex::new(LruCache::new(NonZeroUsize::new(4096).unwrap())),
        }
    }

    fn observe(&self, domain: &str, addresses: &[IpAddr], ttl: u32, network: u64) {
        let now = Instant::now();
        let expires = now + Duration::from_secs(u64::from(ttl));
        let domain = domain.trim_end_matches('.');
        let mut name = None;
        let mut observed = self.observed.lock();
        if network != courierust::courierust_net::outbound::generation() {
            return;
        }
        for ip in addresses {
            if let Some(previous) = observed.get_mut(ip)
                && previous.network == network
                && previous.expires > now
            {
                if !previous
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(domain))
                {
                    previous.name = None;
                }
                previous.expires = previous.expires.max(expires);
                continue;
            }
            let name = name.get_or_insert_with(|| {
                let mut name: Arc<str> = Arc::from(domain);
                Arc::get_mut(&mut name).unwrap().make_ascii_lowercase();
                name
            });
            observed.put(
                *ip,
                ObservedDomain {
                    network,
                    name: Some(Arc::clone(name)),
                    expires,
                },
            );
        }
    }

    /// A recent, unambiguous name actually answered to the client. This is not
    /// PTR resolution and makes no claim about names hidden inside encrypted DNS.
    pub fn observed_domain(&self, ip: IpAddr) -> Option<String> {
        self.observed_shared(ip).map(|name| name.to_string())
    }

    pub(super) fn observed_shared(&self, ip: IpAddr) -> Option<Arc<str>> {
        let mut observed = self.observed.lock();
        let entry = observed.get(&ip)?;
        if entry.expires <= Instant::now()
            || entry.network != courierust::courierust_net::outbound::generation()
        {
            observed.pop(&ip);
            return None;
        }
        entry.name.clone()
    }

    pub(super) fn intercepts(&self, transport: Transport, dst: std::net::SocketAddr) -> bool {
        self.policy.interception.matches(transport, dst)
    }

    /// The mode in effect, for diagnostics.
    pub fn mode(&self) -> ClientDnsMode {
        self.policy.mode
    }

    pub fn parse_query(&self, data: &[u8]) -> Result<DnsQuery> {
        Ok(Request::parse(data)?.query)
    }

    pub fn build_response(&self, query: &DnsQuery, ip: Ipv4Addr) -> Vec<u8> {
        match (RrClass(query.qclass), query.qtype) {
            (RrClass::IN, DnsQueryType::A) => wire::build(
                query,
                Rcode::NOERROR,
                &[IpAddr::V4(ip)],
                self.policy.fake_ip_ttl,
            ),
            (RrClass::IN, DnsQueryType::AAAA) => self.build_empty_response(query),
            _ => wire::build(query, Rcode::NOTIMP, &[], 0),
        }
    }

    pub fn build_nxdomain(&self, query: &DnsQuery) -> Vec<u8> {
        wire::build(query, Rcode::NXDOMAIN, &[], 0)
    }

    /// Decide the answer for one query.
    ///
    /// Static entries own both address families. A missing family yields NODATA.
    pub fn handle_query(&self, data: &[u8]) -> Result<DnsVerdict> {
        self.handle_query_for(data, Transport::Udp)
    }

    pub(super) fn pre_matcher(&self) -> Option<Arc<dyn PreMatcher>> {
        self.policy.pre_match.as_ref()?.upgrade()
    }

    pub(super) fn handle_query_for(&self, data: &[u8], transport: Transport) -> Result<DnsVerdict> {
        if let Some(local) = self.simple_local(data, |bytes, faked_domain| {
            Ok(DnsVerdict::Answer {
                bytes: bytes.to_vec(),
                faked_domain: faked_domain.map(str::to_owned),
            })
        })? {
            return Ok(local);
        }
        match self.prepare_full(data, transport)? {
            DnsWork::Local(verdict) => Ok(verdict),
            DnsWork::Upstream(lookup) => lookup.resolve(self, None),
        }
    }

    // The UDP stack consumes both slices before returning. Only an API caller
    // asking for an owned verdict needs to allocate a copy of either one.
    pub(super) fn simple_local<T>(
        &self,
        data: &[u8],
        reply: impl FnOnce(&[u8], Option<&str>) -> Result<T>,
    ) -> Result<Option<T>> {
        let policy = &self.policy;
        if policy.mode != ClientDnsMode::FakeIp
            || policy.pre_match.is_some()
            || policy.rule_filter.is_some()
            || !policy.hosts.is_empty()
            || !policy.aliases.is_empty()
            || !policy.patterns.is_empty()
        {
            return Ok(None);
        }
        let mut name = [0; wire::MAX_SPELLING];
        let Some((domain, v6)) = wire::simple_question(data, &mut name) else {
            return Ok(None);
        };
        // The engine can require an empty answer after a policy reload. Let
        // the full decoder evaluate that rule before creating a lease.
        if (!v6 && resolver().is_some())
            || ((policy.ipv6 || !v6) && policy.filtered_by(domain, || false))
        {
            return Ok(None);
        }
        let ttl = policy.fake_ip_ttl;
        let ip = if v6 {
            None
        } else {
            match self
                .fake_ip_pool
                .allocate_for(domain, Duration::from_secs(ttl.into()))
            {
                Ok(ip) => Some(ip),
                Err(SolidTcpError::FakeIpPoolExhausted) => return Ok(None),
                Err(error) => return Err(error),
            }
        };
        let mut scratch = [0; wire::MAX_SIMPLE];
        let bytes = wire::simple_answer(data, ip, ttl, &mut scratch);
        reply(bytes, ip.map(|_| domain)).map(Some)
    }

    pub(super) fn prepare_full(&self, data: &[u8], transport: Transport) -> Result<DnsWork> {
        let request = Request::parse_for(data, transport)?;
        let local = |verdict| Ok(DnsWork::Local(verdict));
        let query = &request.query;
        if query.qclass == RrClass::IN.to_u16()
            && !query.domain.is_empty()
            && !request.unsupported_edns()
            && let Some(policy) = self
                .pre_matcher()
                .and_then(|rules| rules.reject_dns(&query.domain))
        {
            let addresses: &[IpAddr] = match policy {
                PreRejection::Drop => return local(DnsVerdict::Drop),
                PreRejection::NoDrop if query.qtype == DnsQueryType::A => {
                    &[IpAddr::V4(REJECT_ADDRESS)]
                }
                _ => &[],
            };
            return local(request.local_answer(Rcode::NOERROR, addresses, 0)?);
        }
        let supported = query.qclass == RrClass::IN.to_u16()
            && matches!(query.qtype, DnsQueryType::A | DnsQueryType::AAAA);
        let alias = self.policy.aliases.contains(request.name());
        let want_v6 = query.qtype == DnsQueryType::AAAA;
        let bytes = if request.unsupported_edns() {
            request.answer(Rcode::BADVERS, &[], 0)?
        } else if !supported {
            return self.prepare_record(request, alias, resolver());
        } else if query.domain.is_empty() || (want_v6 && !self.policy.ipv6) {
            request.answer(Rcode::NOERROR, &[], 0)?
        } else if let Some(addresses) = self.policy.hosts.lookup(request.name()) {
            self.build_address_response(&request, addresses, HOSTS_TTL_SECS)?
        } else if alias
            || self.policy.mode == ClientDnsMode::Normal
            || self.policy.is_filtered(&query.domain, request.name())
        {
            let engine = resolver();
            if alias
                && !engine
                    .as_ref()
                    .is_some_and(|engine| engine.has_alias(request.name()))
            {
                return local(request.local_answer(Rcode::SERVFAIL, &[], 0)?);
            }
            let trusted = engine.is_none() && crate::dns::trusted::is_active();
            return Ok(DnsWork::Upstream(DnsLookup {
                request,
                upstream: Upstream::Address { engine, trusted },
            }));
        } else if want_v6 {
            request.answer(Rcode::NOERROR, &[], 0)?
        } else {
            return local(self.synthetic_answer(request, resolver().as_deref())?);
        };
        local(DnsVerdict::Answer {
            bytes,
            faked_domain: None,
        })
    }

    fn prepare_record(
        &self,
        request: Request,
        alias: bool,
        engine: Option<Arc<EngineResolver>>,
    ) -> Result<DnsWork> {
        let internet = request.query.qclass == RrClass::IN.to_u16();
        let rcode = match engine {
            Some(engine) if internet && (!alias || engine.has_alias(request.name())) => {
                return Ok(DnsWork::Upstream(DnsLookup {
                    request,
                    upstream: Upstream::Record(engine),
                }));
            }
            // Only the unconfigured, normal-mode automatic responder can
            // leave a datagram to ordinary UDP routing.
            None if !alias
                && request.transport == Transport::Udp
                && self.policy.interception.automatic() =>
            {
                return Ok(DnsWork::Local(DnsVerdict::Forward));
            }
            _ if internet && (alias || self.policy.mode == ClientDnsMode::FakeIp) => {
                Rcode::SERVFAIL
            }
            _ => Rcode::NOTIMP,
        };
        Ok(DnsWork::Local(request.local_answer(rcode, &[], 0)?))
    }

    fn synthetic_answer(
        &self,
        request: Request,
        engine: Option<&EngineResolver>,
    ) -> Result<DnsVerdict> {
        let empty = |rcode| request.local_answer(rcode, &[], 0);
        // A policy reload may introduce an empty-answer rule without changing
        // the TUN filter. An unavailable rule source cannot authorize synthesis.
        if let Some(engine) = engine {
            match engine.requires_empty_answer(request.name()) {
                Ok(false) => (),
                Ok(true) => return empty(Rcode::NOERROR),
                Err(_) => return empty(Rcode::SERVFAIL),
            }
        }
        let ttl = Duration::from_secs(self.policy.fake_ip_ttl.into());
        let ip = match self.fake_ip_pool.allocate_for(&request.query.domain, ttl) {
            Ok(ip) => ip,
            Err(SolidTcpError::FakeIpPoolExhausted) => return empty(Rcode::SERVFAIL),
            Err(error) => return Err(error),
        };
        Ok(DnsVerdict::Answer {
            bytes: request.fake_ip_a(ip, self.policy.fake_ip_ttl)?,
            faked_domain: Some(request.query.domain),
        })
    }

    fn build_real_answer(
        &self,
        request: &Request,
        answer: std::result::Result<ClientDnsAnswer, String>,
    ) -> Result<Vec<u8>> {
        let query = &request.query;
        if request.network != courierust::courierust_net::outbound::generation() {
            return request.answer(Rcode::SERVFAIL, &[], 0);
        }
        match answer {
            Ok(ClientDnsAnswer::Addresses(AddressAnswer { addresses, ttl })) => {
                tracing::debug!(
                    "DNS {} query: {} -> {} resolved addresses",
                    query.qtype.to_u16(),
                    query.domain,
                    addresses.len()
                );
                self.build_address_response(request, &addresses, ttl.min(REAL_ANSWER_TTL_SECS))
            }
            Ok(ClientDnsAnswer::NxDomain) => request.answer(Rcode::NXDOMAIN, &[], 0),
            Ok(ClientDnsAnswer::NoData) => request.answer(Rcode::NOERROR, &[], 0),
            Err(error) => {
                warn!(
                    "DNS: could not resolve {} for a client query: {error}",
                    query.domain
                );
                request.answer(Rcode::SERVFAIL, &[], 0)
            }
        }
    }

    /// A configured resolver owns both positive and negative outcomes. Only
    /// an absent resolver permits the system path; errors cannot bypass policy.
    fn resolve_real(
        request: &Request,
        active: Option<&EngineResolver>,
        trusted: bool,
        deadline: Option<Instant>,
    ) -> std::result::Result<ClientDnsAnswer, String> {
        let domain = &request.query.domain;
        let want_v6 = request.query.qtype == DnsQueryType::AAAA;
        let engine = active
            .map(|engine| engine.address_answer_before(domain, want_v6, deadline))
            .or_else(|| trusted.then(|| crate::dns::trusted::query(domain, want_v6)));
        if let Some(Err(error)) = &engine {
            match negative_dns_answer(error) {
                Some(NegativeDnsAnswer::NoData) => return Ok(ClientDnsAnswer::NoData),
                Some(NegativeDnsAnswer::NxDomain) => return Ok(ClientDnsAnswer::NxDomain),
                None => {}
            }
        }
        if matches!(&engine, Some(Ok(answer)) if answer.addresses.is_empty()) {
            return Ok(ClientDnsAnswer::NoData);
        }
        with_system_fallback(domain, engine, || system_lookup(domain, want_v6))
            .map(ClientDnsAnswer::Addresses)
    }

    fn build_address_response(
        &self,
        request: &Request,
        addresses: &[IpAddr],
        ttl: u32,
    ) -> Result<Vec<u8>> {
        let query = &request.query;
        let wanted = select_family(addresses, query.qtype, request.answer_limit());
        let bytes = request.answer(Rcode::NOERROR, &wanted, ttl)?;
        if bytes.u16_at(6).is_ok_and(|count| count > 0) {
            self.observe(&query.domain, &wanted, ttl, request.network);
        }
        Ok(bytes)
    }

    /// A `SERVFAIL` response.
    ///
    /// Used instead of `NXDOMAIN` when a lookup failed for a reason that is not
    /// "this name has no record": claiming a name does not exist is a statement
    /// about the name, and clients act on it by giving up.
    pub fn build_servfail(&self, query: &DnsQuery) -> Vec<u8> {
        wire::build(query, Rcode::SERVFAIL, &[], 0)
    }

    pub fn build_empty_response(&self, query: &DnsQuery) -> Vec<u8> {
        wire::build(query, Rcode::NOERROR, &[], 0)
    }

    pub fn pool(&self) -> &Arc<FakeIpPool> {
        &self.fake_ip_pool
    }
}

/// Keep the addresses a client asked for.
///
/// An answer that mixes families is rejected by strict clients and defeats
/// happy-eyeballs, so a query for `A` gets the IPv4 addresses and an `AAAA`
/// query gets the IPv6 ones.
fn select_family(addresses: &[IpAddr], qtype: DnsQueryType, limit: usize) -> Cow<'_, [IpAddr]> {
    let wanted = |ip: &IpAddr| ip.is_ipv6() == (qtype == DnsQueryType::AAAA);
    let prefix = &addresses[..addresses.len().min(limit)];
    if prefix.iter().all(wanted) {
        Cow::Borrowed(prefix)
    } else {
        Cow::Owned(
            addresses
                .iter()
                .copied()
                .filter(wanted)
                .take(limit)
                .collect(),
        )
    }
}

/// A configured DNS failure must not escape to an unconfigured resolver.
fn with_system_fallback(
    domain: &str,
    engine: Option<std::io::Result<AddressAnswer>>,
    system: impl FnOnce() -> std::result::Result<Vec<IpAddr>, String>,
) -> std::result::Result<AddressAnswer, String> {
    match engine {
        Some(Ok(answer)) if !answer.addresses.is_empty() => Ok(answer),
        Some(Ok(_)) => Err(format!("configured DNS returned no address for {domain}")),
        Some(Err(error)) => Err(format!("configured DNS failed for {domain}: {error}")),
        None => system().map(|addresses| AddressAnswer {
            addresses,
            ttl: REAL_ANSWER_TTL_SECS,
        }),
    }
}

/// One system-resolver lookup, restricted to the requested family.
fn system_lookup(domain: &str, want_v6: bool) -> std::result::Result<Vec<IpAddr>, String> {
    // Match EngineResolver's literal handling. Some AF_INET implementations
    // unwrap IPv4-mapped IPv6 literals, silently changing the requested family.
    if let Ok(ip) = domain.parse::<IpAddr>() {
        return Ok(if ip.is_ipv6() == want_v6 {
            vec![ip]
        } else {
            Vec::new()
        });
    }
    let mut wanted = if want_v6 {
        crate::common::socket::resolve_system_ips(domain)
    } else {
        crate::dns::system::ipv4(domain)
    }
    .map_err(|error| error.to_string())?;
    wanted.retain(|ip| ip.is_ipv6() == want_v6);
    if wanted.is_empty() {
        Err("no address of the requested family".to_string())
    } else {
        Ok(wanted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recurse_x::{Message, RData, RrType};

    /// A query in wire form, which is what the handler is handed.
    fn query_bytes(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut query = Vec::new();
        query.extend_from_slice(&id.to_be_bytes());
        query.extend_from_slice(&0x0100u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        query.extend_from_slice(&0u16.to_be_bytes());
        for label in domain.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&qtype.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query
    }

    fn handler(settings: ClientDnsSettings) -> (DnsHandler, Arc<FakeIpPool>) {
        let pool = Arc::new(FakeIpPool::with_config(settings.fake_ip.clone()));
        (DnsHandler::new(pool.clone(), &settings), pool)
    }

    /// A 14-byte datagram whose name is a pointer to itself used to spin the
    /// parser forever on the TUN packet thread.
    #[test]
    fn self_referencing_compression_pointer_is_rejected() {
        let (handler, _pool) = handler(normal_mode());
        let mut query = vec![0u8; 12];
        query[0] = 0x12;
        query[1] = 0x34;
        query[2] = 0x01;
        query[5] = 1;
        query.extend_from_slice(&[0xC0, 0x0C]);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        assert!(
            handler.parse_query(&query).is_err(),
            "a self-referencing pointer must be rejected"
        );
    }

    /// A pointer loop through a real label must hit the expanded name limit.
    #[test]
    fn compression_pointer_loop_through_labels_is_rejected() {
        let (handler, _pool) = handler(normal_mode());
        let mut query = vec![0u8; 12];
        query[0] = 0x12;
        query[1] = 0x34;
        query[2] = 0x01;
        query[5] = 1;
        // offset 12: label "a", then a pointer back to offset 12
        query.extend_from_slice(&[0x01, b'a', 0xC0, 0x0C]);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        assert!(
            handler.parse_query(&query).is_err(),
            "a pointer loop must be rejected"
        );
    }

    fn fake_ip_mode() -> ClientDnsSettings {
        ClientDnsSettings::default()
    }

    fn normal_mode() -> ClientDnsSettings {
        ClientDnsSettings {
            mode: ClientDnsMode::Normal,
            ..ClientDnsSettings::default()
        }
    }

    #[test]
    fn concurrent_lease_requests_share_one_address_and_preserve_capacity() {
        let pool = FakeIpPool::with_config(FakeIpConfig {
            pool_size: 5,
            ..Default::default()
        });
        let start = std::sync::Barrier::new(8);
        let ip = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|i| {
                    scope.spawn({
                        let pool = &pool;
                        let start = &start;
                        move || {
                            start.wait();
                            pool.allocate(if i % 2 == 0 { "A.test" } else { "a.test" })
                                .unwrap()
                        }
                    })
                })
                .collect();
            let mut results = threads.into_iter().map(|task| task.join().unwrap());
            let first = results.next().unwrap();
            assert!(results.all(|ip| ip == first));
            first
        });
        let other = pool.allocate("b.test").unwrap();
        assert_ne!(ip, other);
        assert!(matches!(
            pool.allocate("c.test"),
            Err(SolidTcpError::FakeIpPoolExhausted)
        ));
        assert_eq!(pool.lookup(ip).as_deref(), Some("a.test"));
        assert_eq!(pool.lookup(other).as_deref(), Some("b.test"));
        pool.clear();
        assert_eq!(pool.lookup(ip), None);
        assert_eq!(pool.lookup(other), None);
    }

    #[test]
    fn fake_ip_cursor_wraps_without_duplicating_or_leasing_reserved_addresses() {
        for offset in [0, 240, 241, 252, u32::MAX] {
            let pool = FakeIpPool::with_offset(
                FakeIpConfig {
                    pool_size: 256,
                    ..Default::default()
                },
                offset,
                Some(Ipv4Addr::new(198, 18, 0, 255)),
            );
            let mut seen = BTreeSet::new();
            for i in 0..251 {
                let address = pool.allocate(&format!("{i}.example")).unwrap();
                assert_ne!(address, Ipv4Addr::new(198, 18, 0, 255));
                assert!(pool.is_allocatable(address) && seen.insert(address));
            }
            assert!(matches!(
                pool.allocate("full.test"),
                Err(SolidTcpError::FakeIpPoolExhausted)
            ));
        }
    }

    #[test]
    fn fake_ip_excludes_only_the_actual_broadcast_addresses() {
        let adapter = Ipv4Addr::new(198, 18, 0, 255);
        let config = FakeIpConfig::from_cidr("198.18.0.0/22").unwrap();
        let pool = FakeIpPool::with_offset(config, 252, Some(adapter));
        assert_eq!(
            pool.allocate("first.test").unwrap(),
            Ipv4Addr::new(198, 18, 1, 0)
        );
        for ip in [adapter, Ipv4Addr::new(198, 18, 3, 255)] {
            assert!(pool.is_broadcast(ip) && pool.is_fake_ip(ip) && !pool.is_allocatable(ip));
        }
        assert!(pool.is_allocatable(Ipv4Addr::new(198, 18, 1, 255)));
        assert_eq!(pool.leases.read().unused, 1024 - 3 - 3 - 1);
    }

    #[test]
    fn reset_protects_advertised_addresses_until_dns_ttl_and_exhaustion_answers_servfail() {
        let mut settings = fake_ip_mode();
        settings.fake_ip.pool_size = FIRST_FAKE_IP_OFFSET + 1;
        let (handler, pool) = handler(settings);
        let query = |host| handler.handle_query(&query_bytes(42, host, 1)).unwrap();
        assert!(matches!(
            query("a.test"),
            DnsVerdict::Answer {
                faked_domain: Some(_),
                ..
            }
        ));
        let address = pool.allocate("A.test.").unwrap();
        assert_eq!(pool.lookup(address).as_deref(), Some("a.test"));
        pool.clear();
        pool.clear();
        assert_eq!(pool.lookup(address), None);
        let DnsVerdict::Answer {
            bytes,
            faked_domain,
        } = query("b.test")
        else {
            panic!()
        };
        assert!(faked_domain.is_none());
        assert_eq!(&bytes[..2], &42u16.to_be_bytes());
        assert_eq!(bytes[3] & 15, 2);
        assert_eq!(&bytes[6..8], &[0, 0]);
        let mut leases = pool.leases.write();
        let until = leases.held.first().unwrap().0;
        assert!(
            leases
                .allocate(
                    &pool.config,
                    "b.test",
                    until - Duration::from_nanos(1),
                    Duration::ZERO
                )
                .is_err()
        );
        assert_eq!(
            leases
                .allocate(&pool.config, "b.test", until, Duration::ZERO)
                .unwrap(),
            address
        );
    }

    #[test]
    fn renewing_a_lease_recycles_only_the_expired_address() {
        let config = PoolConfig::new(
            FakeIpConfig {
                pool_size: 5,
                ttl: Duration::from_secs(10),
                ..Default::default()
            },
            None,
        );
        let mut leases = Leases::new(&config, FIRST_FAKE_IP_OFFSET);
        let now = Instant::now();
        let a = leases
            .allocate(&config, "a.test", now, Duration::ZERO)
            .unwrap();
        let b = leases
            .allocate(&config, "b.test", now, Duration::ZERO)
            .unwrap();
        assert_eq!(
            leases
                .allocate(
                    &config,
                    "a.test",
                    now + Duration::from_secs(5),
                    Duration::ZERO
                )
                .unwrap(),
            a
        );
        assert_eq!(
            leases
                .allocate(&config, "c.test", now + config.ttl, Duration::ZERO)
                .unwrap(),
            b
        );
        assert!(!leases.names.contains_key("b.test"));
        assert!(!leases.expire_one(now + config.ttl));
        assert!(leases.expire_one(now + Duration::from_secs(15)));
        assert_eq!(leases.names.get("c.test"), Some(&b));
        assert!(!leases.addresses.contains(&a));
    }

    #[test]
    fn expired_addresses_are_invisible_before_cleanup_and_small_pools_never_wrap() {
        let pool = FakeIpPool::with_config(FakeIpConfig {
            ttl: Duration::ZERO,
            ..Default::default()
        });
        let first = pool.allocate("first.test").unwrap();
        assert_eq!(pool.lookup(first), None);
        pool.cleanup();
        assert_eq!(pool.size(), 0);
        for pool_size in 0..=FIRST_FAKE_IP_OFFSET {
            let pool = FakeIpPool::with_config(FakeIpConfig {
                pool_size,
                ..Default::default()
            });
            assert!(matches!(
                pool.allocate("a.test"),
                Err(SolidTcpError::FakeIpPoolExhausted)
            ));
        }
    }

    #[test]
    fn fake_ip_mode_allocates_for_an_ordinary_name() {
        let (handler, pool) = handler(fake_ip_mode());
        let verdict = handler
            .handle_query(&query_bytes(0x1234, "node.example.com", 1))
            .expect("query");

        let DnsVerdict::Answer {
            bytes,
            faked_domain,
        } = verdict
        else {
            panic!("fake-ip mode must answer an A query, not forward it");
        };
        assert_eq!(faked_domain.as_deref(), Some("node.example.com"));
        assert_eq!(pool.size(), 1);
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 1, "one answer");

        let first = Ipv4Addr::new(198, 18, 0, 3);
        assert_eq!(pool.lookup(first).as_deref(), Some("node.example.com"));
        assert!(
            bytes
                .windows(4)
                .any(|window| window == first.octets().as_slice()),
            "the answer must carry the allocated address"
        );
    }

    #[test]
    fn fake_ip_echoes_the_exact_question_and_reuses_the_reverse_lease() {
        let (handler, pool) = handler(fake_ip_mode());
        for name in ["0aBc.TeST", "0abc.test"] {
            let packet = query_bytes(0x0abc, name, 1);
            let DnsVerdict::Answer {
                bytes,
                faked_domain,
            } = handler.handle_query(&packet).unwrap()
            else {
                panic!("expected a synthetic answer");
            };
            assert_eq!(faked_domain.as_deref(), Some(name));
            assert_eq!(
                &bytes[..12],
                &[0x0a, 0xbc, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
            );
            assert_eq!(&bytes[12..packet.len()], &packet[12..]);
            assert_eq!(
                &bytes[packet.len()..],
                &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 198, 18, 0, 3]
            );
            let parsed = handler.parse_query(&packet).unwrap();
            assert_eq!(
                handler.build_response(&parsed, Ipv4Addr::new(198, 18, 0, 3)),
                bytes
            );
        }
        assert_eq!(pool.size(), 1);
        assert_eq!(
            pool.lookup(Ipv4Addr::new(198, 18, 0, 3)).as_deref(),
            Some("0abc.test")
        );
    }

    /// The bug this replaced: `normal` mode was ignored entirely and every `A`
    /// query got a fake address anyway.
    #[test]
    fn normal_mode_never_allocates_a_fake_address() {
        let (handler, pool) = handler(normal_mode());
        // An IPv4-mapped IPv6 literal is still an IPv6 address.
        let verdict = handler
            .handle_query(&query_bytes(0x0001, "::ffff:192.0.2.1", 1))
            .expect("query");

        match verdict {
            DnsVerdict::Answer {
                bytes,
                faked_domain,
            } => {
                assert!(faked_domain.is_none());
                assert_eq!(Message::parse(&bytes).unwrap().flags.rcode, Rcode::NOERROR);
                assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0);
            }
            DnsVerdict::Forward | DnsVerdict::Drop => panic!("expected an A response"),
        }
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn system_fallback_preserves_literal_address_families() {
        for text in ["192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1"] {
            let ip = text.parse::<IpAddr>().unwrap();
            assert_eq!(system_lookup(text, ip.is_ipv6()).unwrap(), [ip]);
            assert!(system_lookup(text, !ip.is_ipv6()).unwrap().is_empty());
        }
    }

    fn filtered(policy: &AnswerPolicy, host: &str) -> bool {
        policy.is_filtered(host, &recurse_x::Name::from_ascii(host).unwrap())
    }

    #[test]
    fn fake_ip_honors_empty_answers_before_leasing_an_address() {
        use crate::dns::engine_resolver::EngineDnsSettings;
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            nameservers: vec!["192.0.2.1".into()],
            policy: [("rule-set:block".into(), vec!["rcode://success".into()])].into(),
            ..Default::default()
        })
        .unwrap();
        let (handler, pool) = handler(fake_ip_mode());
        let ask = |host| {
            let wire = query_bytes(45, host, 1);
            let request = Request::parse_for(&wire, Transport::Udp).unwrap();
            let DnsVerdict::Answer {
                bytes,
                faked_domain,
            } = handler.synthetic_answer(request, Some(&engine)).unwrap()
            else {
                panic!()
            };
            let reply = Message::parse(&bytes).unwrap();
            (reply.flags.rcode, reply.answers.len(), faked_domain)
        };
        assert_eq!(ask("block.test"), (Rcode::SERVFAIL, 0, None));
        engine.bind_policy(Arc::new(|_, name| Some(name == "block.test")));
        assert_eq!(ask("block.test"), (Rcode::NOERROR, 0, None));
        assert_eq!(pool.size(), 0);
        assert_eq!(
            ask("open.test"),
            (Rcode::NOERROR, 1, Some("open.test".into()))
        );
        assert_eq!(pool.size(), 1);
    }

    #[test]
    fn fake_ip_whitelist_keeps_local_names_real_and_inverts_only_configured_selectors() {
        let mut policy = AnswerPolicy::from_settings(ClientDnsSettings {
            filter_mode: FakeIpFilterMode::Whitelist,
            always_real_ip: vec!["PRIVATE.edge.example".into()],
            filter: vec![
                "+.edge.example".into(),
                "host-glob:api?.example".into(),
                "+.lan".into(),
            ],
            ..fake_ip_mode()
        });
        policy.rule_filter = Some(Box::new(|name| name == "dynamic.example"));
        for name in ["foo.edge.example", "api3.example", "dynamic.example"] {
            assert!(!filtered(&policy, name));
        }
        for name in [
            "private.edge.example",
            "printer.lan",
            "localhost",
            "unrelated.example",
            "api12.example",
        ] {
            assert!(filtered(&policy, name));
        }
    }

    #[test]
    fn wildcard_hosts_and_label_filters_apply_before_fake_ip_allocation() {
        let settings = ClientDnsSettings::from_parts(
            ClientDnsMode::FakeIp,
            "198.18.0.0/16",
            &["time.*.test".into(), "*.stun.*.*".into()],
            &[
                ("+.lab.test".into(), vec!["192.0.2.3".parse().unwrap()]),
                ("db.lab.test".into(), vec!["192.0.2.4".parse().unwrap()]),
            ],
        )
        .unwrap();
        let (handler, pool) = handler(settings);
        for (name, last) in [("db.lab.test", 4), ("WEB.lab.test", 3), ("lab.test", 3)] {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = handler.handle_query(&query_bytes(1, name, 1)).unwrap()
            else {
                panic!()
            };
            assert!(bytes.ends_with(&[192, 0, 2, last]));
        }
        assert_eq!(pool.size(), 0);
        assert!(filtered(&handler.policy, "time.a.test"));
        assert!(!filtered(&handler.policy, "other.time.a.test"));
        assert!(filtered(&handler.policy, "node.stun.a.b"));
        assert!(filtered(&handler.policy, "stun.a.b"));
        assert!(!filtered(&handler.policy, "stun.b"));
        let all_real = AnswerPolicy::from_settings(ClientDnsSettings {
            filter: vec!["*".into()],
            ..fake_ip_mode()
        });
        assert!(filtered(&all_real, "www.example.test"));
    }

    /// Names that only exist on the local network must never be faked, in any
    /// mode: nothing public resolves them, so a fake address is a guaranteed
    /// failure with no diagnostic.
    #[test]
    fn local_names_are_never_faked() {
        let policy = AnswerPolicy::from_settings(fake_ip_mode());
        for name in [
            "nas",
            "printer",
            "router.lan",
            "host.local",
            "thing.localdomain",
            "gateway.home.arpa",
        ] {
            assert!(filtered(&policy, name), "{name} must resolve for real");
        }
        for name in ["example.com", "node.example.com", "a.b.c.example.org"] {
            assert!(!filtered(&policy, name), "{name} may be faked");
        }
        // Label boundary: a public name that merely ends in the same letters.
        assert!(!filtered(&policy, "notlocal.example"));
    }

    #[test]
    #[ignore = "installs the process DNS resolver, run serially"]
    fn imported_dns_qx_alias_in_fake_ip_mode_keeps_the_original_observation() {
        use crate::dns::engine_resolver::{EngineDnsSettings, clear, configure};
        let source = "app.example";
        let target = "pinned.example";
        let ip = Ipv4Addr::new(192, 0, 2, 42);
        configure(EngineDnsSettings {
            aliases: [(source.into(), target.into())].into(),
            hosts: [(target.into(), ip.into())].into(),
            ..Default::default()
        });
        let (handler, pool) = handler(ClientDnsSettings {
            aliases: [recurse_x::Name::from_ascii(source).unwrap()].into(),
            ..fake_ip_mode()
        });
        let ask = |kind, transport| {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = handler
                .handle_query_for(&query_bytes(44, source, kind), transport)
                .unwrap()
            else {
                panic!("unexpected fake address")
            };
            Message::parse(&bytes).unwrap()
        };
        for transport in [Transport::Tcp, Transport::Udp] {
            assert_eq!(ask(1, transport).answers[0].rdata, RData::A(ip));
            assert_eq!(
                ask(5, transport).answers[0].rdata,
                RData::Cname(recurse_x::Name::from_ascii(target).unwrap())
            );
            assert_eq!(handler.observed_domain(ip.into()).as_deref(), Some(source));
        }
        clear();
        assert_eq!(ask(1, Transport::Udp).flags.rcode, Rcode::SERVFAIL);
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn imported_real_ip_filters_are_anchored_before_fake_ip_allocation() {
        use crate::engine::{Config, ProfileEdits};
        let profile =
            Config::import_yaml("mixed-port: 17890\ndns: {fake-ip-filter: [existing.test]}")
                .unwrap();
        let (edits, _) = ProfileEdits::parse_module(
            "[General]\nalways-real-ip = %APPEND% *-update.xoyocdn.com, xg-flow.xoyo.com, ?.box.test, *.only.test, 192.0.2.?, DC._msDCS.*.*",
            &Default::default(),
        ).unwrap();
        let (profile, report) = edits.apply(profile).unwrap();
        assert_eq!(report.real_ip_hosts, 6);
        let profile = Config::import_yaml(&profile.to_yaml().unwrap()).unwrap();
        let settings = ClientDnsSettings::from_parts(
            ClientDnsMode::FakeIp,
            "198.18.0.0/16",
            &profile.config.dns.fake_ip_filter,
            &[],
        )
        .unwrap()
        .with_interception("hijack", &[])
        .unwrap();
        let (handler, pool) = handler(settings);
        for host in [
            "foo-update.xoyocdn.com",
            "FOO.BAR-Update.XoyoCDN.COM.",
            "xg-flow.xoyo.com",
            "A.box.test",
            "a.b.only.test",
            "child.existing.test",
            "dc._msdcs.example.test",
        ] {
            assert!(filtered(&handler.policy, host), "{host}");
        }
        for host in [
            "update.xoyocdn.com",
            "xg-flow.xoyo.com.evil",
            "child.xg-flow.xoyo.com",
            "ab.box.test",
            "dc.msdcs.example.test",
            "only.test",
        ] {
            assert!(!filtered(&handler.policy, host), "{host}");
        }
        for transport in [Transport::Tcp, Transport::Udp] {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = handler
                .handle_query_for(&query_bytes(1, "192.0.2.9", 1), transport)
                .unwrap()
            else {
                panic!("expected real address")
            };
            assert_eq!(
                Message::parse(&bytes).unwrap().answers[0].rdata,
                RData::A(Ipv4Addr::new(192, 0, 2, 9))
            );
            assert!(matches!(
                handler.handle_query_for(&query_bytes(2, "192.0.2.10", 1), transport),
                Ok(DnsVerdict::Answer {
                    faked_domain: Some(_),
                    ..
                })
            ));
        }
        assert_eq!(pool.size(), 1);
    }

    #[test]
    fn profile_filter_suffixes_are_honoured_and_normalized() {
        let settings = ClientDnsSettings::from_parts(
            ClientDnsMode::FakeIp,
            "198.18.0.0/16",
            &[
                "+.must-be-real.example".to_string(),
                "*.also-real.example".to_string(),
                ".third.example".to_string(),
                String::new(),
            ],
            &[],
        )
        .expect("settings");
        let policy = AnswerPolicy::from_settings(settings);

        for name in [
            "must-be-real.example",
            "a.must-be-real.example",
            "x.also-real.example",
            "y.third.example",
        ] {
            assert!(filtered(&policy, name), "{name} should be filtered");
        }
        assert!(!filtered(&policy, "notmust-be-real.example"));
        // The empty entry is dropped rather than matching everything.
        assert!(!filtered(&policy, "example.com"));
    }

    /// The literal exercises real resolution without contacting a DNS server.
    #[test]
    fn filtered_name_is_not_allocated() {
        let settings = ClientDnsSettings {
            filter: vec!["0.2.9".to_string()],
            ..fake_ip_mode()
        };
        let (handler, pool) = handler(settings);
        let verdict = handler
            .handle_query(&query_bytes(0x0002, "192.0.2.9", 1))
            .expect("query");

        match verdict {
            DnsVerdict::Answer { faked_domain, .. } => assert!(faked_domain.is_none()),
            DnsVerdict::Forward | DnsVerdict::Drop => panic!("expected an A response"),
        }
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn domain_rules_filter_intercepted_tcp_and_udp() {
        let settings = fake_ip_mode().with_interception("hijack", &[]).unwrap();
        let pool = Arc::new(FakeIpPool::with_config(settings.fake_ip.clone()));
        let handler = DnsHandler::from_owned(
            Arc::clone(&pool),
            settings,
            Some(Box::new(|name| name == "192.0.2.9")),
        );
        for transport in [Transport::Udp, Transport::Tcp] {
            let DnsVerdict::Answer {
                bytes,
                faked_domain,
            } = handler
                .handle_query_for(&query_bytes(1, "192.0.2.9", 1), transport)
                .unwrap()
            else {
                panic!("expected real answer");
            };
            assert!(faked_domain.is_none());
            assert_eq!(
                Message::parse(&bytes).unwrap().answers[0].rdata,
                RData::A(Ipv4Addr::new(192, 0, 2, 9))
            );
            assert!(matches!(
                handler.handle_query_for(&query_bytes(2, "192.0.2.10", 1), transport),
                Ok(DnsVerdict::Answer {
                    faked_domain: Some(_),
                    ..
                })
            ));
        }
        assert_eq!(pool.size(), 1);
    }

    #[test]
    fn native_overrides_fake_ip_and_synthesis_never_echoes_ad() {
        let mut query = query_bytes(1, "192.0.2.9", 1);
        query[3] = 0x20;
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        for mode in ["native", "hijack"] {
            let (handler, pool) = handler(fake_ip_mode().with_interception(mode, &[]).unwrap());
            let native = mode == "native";
            assert_eq!(handler.mode() == ClientDnsMode::Normal, native);
            for transport in [Transport::Udp, Transport::Tcp] {
                let DnsVerdict::Answer {
                    bytes,
                    faked_domain,
                } = handler.handle_query_for(&query, transport).unwrap()
                else {
                    panic!("expected local response")
                };
                let reply = Message::parse(&bytes).unwrap();
                assert!(!reply.flags.ad);
                assert_eq!(faked_domain.is_none(), native);
                if native {
                    assert_eq!(
                        reply.answers[0].rdata,
                        RData::A(Ipv4Addr::new(192, 0, 2, 9))
                    );
                }
                let mut unsupported = query_bytes(2, "test.example", 65);
                if native {
                    *unsupported.last_mut().unwrap() = 3; // Non-IN remains local even with a live engine.
                }
                let DnsVerdict::Answer { bytes, .. } =
                    handler.handle_query_for(&unsupported, transport).unwrap()
                else {
                    panic!("explicitly intercepted DNS must stay local")
                };
                let reply = Message::parse(&bytes).unwrap();
                assert_eq!(
                    reply.flags.rcode,
                    if native {
                        Rcode::NOTIMP
                    } else {
                        Rcode::SERVFAIL
                    }
                );
                assert_eq!(reply.questions[0].qtype.to_u16(), 65);
            }
            assert_eq!(pool.size(), usize::from(!native));
        }
    }

    #[test]
    fn static_hosts_respect_family_and_only_answer_internet_address_queries() {
        let (handler, pool) = handler(ClientDnsSettings {
            hosts: vec![
                ("Z.test".into(), vec!["192.0.2.1".parse().unwrap()]),
                ("A.TEST".into(), vec!["2001:db8::1".parse().unwrap()]),
            ],
            ..fake_ip_mode()
        });
        for qtype in [1, 28] {
            let DnsVerdict::Answer { bytes, .. } = handler
                .handle_query(&query_bytes(1, "a.Test", qtype))
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(&bytes[6..8], &[0, 0]);
        }
        let mut chaos = query_bytes(1, "z.test", 1);
        *chaos.last_mut().unwrap() = 3;
        for (packet, expected) in [
            (chaos, Rcode::NOTIMP),
            (query_bytes(1, "z.test", 65), Rcode::SERVFAIL),
            (query_bytes(1, "z.test", 5), Rcode::SERVFAIL),
        ] {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = handler.handle_query(&packet).unwrap()
            else {
                panic!("expected a local DNS response")
            };
            assert_eq!(Message::parse(&bytes).unwrap().flags.rcode, expected);
        }
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn dns_labels_cannot_change_question_boundaries_or_alias_another_name() {
        let (handler, pool) = handler(fake_ip_mode());
        let mut multiple = query_bytes(1, "node.test", 1);
        multiple[5] = 2;
        let mut dotted = query_bytes(1, "node.test", 1);
        dotted[13] = b'.';
        let mut invalid = dotted.clone();
        invalid[13] = 0xff;
        for packet in [
            multiple,
            dotted,
            invalid,
            query_bytes(1, &"a".repeat(64), 1),
        ] {
            assert!(handler.handle_query(&packet).is_err());
        }
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn malformed_queries_fail_before_any_lease_is_allocated() {
        let (handler, pool) = handler(fake_ip_mode());
        let packet = query_bytes(1, "node.test", 1);
        for end in 0..packet.len() {
            assert!(handler.handle_query(&packet[..end]).is_err());
        }
        for (offset, value) in [
            (2, 0x81),
            (2, 0x09),
            (2, 3),
            (3, 0x40),
            (3, 3),
            (5, 0),
            (7, 1),
            (9, 1),
            (11, 255),
            (13, 0),
            (13, b'\\'),
        ] {
            let mut bad = packet.clone();
            bad[offset] = value;
            assert!(handler.handle_query(&bad).is_err(), "{offset} = {value}");
        }
        let mut trailing = packet.clone();
        trailing.push(0);
        assert!(handler.handle_query(&trailing).is_err());
        let mut header_pointer = packet.clone();
        header_pointer.splice(12..packet.len() - 4, [0xc0, 0]);
        assert!(handler.handle_query(&header_pointer).is_err());
        let max = "a.".repeat(126) + "Z";
        assert_eq!(
            handler
                .parse_query(&query_bytes(2, &max, 1))
                .unwrap()
                .domain,
            max
        );
        assert!(
            handler
                .handle_query(&query_bytes(2, &(max + "a"), 1))
                .is_err()
        );
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn edns_version_and_option_lengths_are_checked_before_synthesis() {
        let (handler, pool) = handler(fake_ip_mode());
        let mut packet = query_bytes(2, "AbCd.Test", 1);
        let end = packet.len();
        packet[11] = 1;
        packet.extend_from_slice(&[0, 0, 41, 4, 208, 0, 1, 0, 0, 0, 0]);
        let DnsVerdict::Answer {
            bytes,
            faked_domain: None,
        } = handler.handle_query(&packet).unwrap()
        else {
            panic!("expected BADVERS");
        };
        assert_eq!(&bytes[12..end], &packet[12..end]);
        let reply = Message::parse(&bytes).unwrap();
        assert_eq!(reply.rcode(), u16::from(Rcode::BADVERS.to_u8()));
        assert!(reply.answers.is_empty());
        packet[end + 6] = 0;
        packet.push(0);
        assert!(handler.handle_query(&packet).is_err());
        packet[end + 10] = 1;
        assert!(handler.handle_query(&packet).is_err());
        packet[end + 9..end + 11].copy_from_slice(&4100u16.to_be_bytes());
        packet.truncate(end + 11);
        packet.extend_from_slice(&[0, 12, 0x10, 0]);
        packet.resize(packet.len() + 4096, 0);
        assert!(handler.handle_query(&packet).is_err());
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn hosts_answer_without_allocating() {
        let settings = ClientDnsSettings::from_parts(
            ClientDnsMode::FakeIp,
            "198.18.0.0/16",
            &[],
            &[(
                "static.example".to_string(),
                vec!["203.0.113.9".parse().expect("ip")],
            )],
        )
        .expect("settings");
        let (handler, pool) = handler(settings);

        let DnsVerdict::Answer {
            bytes,
            faked_domain,
        } = handler
            .handle_query(&query_bytes(0x0003, "STATIC.example", 1))
            .expect("query")
        else {
            panic!("a host entry must answer");
        };
        assert!(faked_domain.is_none());
        assert_eq!(pool.size(), 0);
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 1);
        assert!(
            bytes
                .windows(4)
                .any(|window| window == [203, 0, 113, 9].as_slice())
        );
    }

    #[test]
    fn udp_budget_keeps_complete_rrsets_and_observes_only_sent_addresses() {
        let v6 = "2001:db8::7".parse::<std::net::Ipv6Addr>().unwrap();
        let mut addresses: Vec<IpAddr> = (1..=35)
            .map(|n| Ipv4Addr::new(192, 0, 2, n).into())
            .collect();
        addresses.push(v6.into());
        let oversized = (1..=100)
            .map(|n| Ipv4Addr::new(192, 0, 2, n).into())
            .collect();
        let (handler, pool) = handler(ClientDnsSettings {
            hosts: vec![
                ("static.test".into(), addresses),
                ("larger.test".into(), oversized),
            ],
            ipv6: true,
            ..fake_ip_mode()
        });
        let mut packet = query_bytes(3, "StaTic.test", 1);
        let answer = |packet: &[u8]| {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = handler.handle_query(packet).unwrap()
            else {
                panic!("expected a hosts answer");
            };
            assert!(bytes.len() <= 1232);
            Message::parse(&bytes).unwrap()
        };
        let small = answer(&packet);
        assert!(small.is_truncated());
        assert!(small.answers.is_empty());
        let first = v4("192.0.2.1");
        assert_eq!(handler.observed_domain(first), None);
        packet[11] = 1;
        packet.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let mut oversized = packet.clone();
        oversized[13..19].copy_from_slice(b"larger");
        let truncated = answer(&oversized);
        assert!(truncated.is_truncated());
        assert!(truncated.answers.is_empty());
        assert_eq!(truncated.edns.unwrap().udp_payload_size, 1232);
        assert_eq!(handler.observed_domain(first), None);
        let large = answer(&packet);
        assert!(!large.is_truncated());
        assert_eq!(large.answers.len(), 35);
        assert!(large.answers.iter().all(|r| matches!(r.rdata, RData::A(_))));
        assert_eq!(
            handler.observed_domain(first).as_deref(),
            Some("static.test")
        );
        assert_eq!(handler.observed_domain(v6.into()), None);
        let aaaa = answer(&query_bytes(4, "static.test", 28));
        assert_eq!(aaaa.answers.len(), 1);
        assert_eq!(aaaa.answers[0].rdata, RData::Aaaa(v6));
        assert_eq!(aaaa.answers[0].ttl, HOSTS_TTL_SECS);
        assert_eq!(
            handler.observed_domain(v6.into()).as_deref(),
            Some("static.test")
        );
        let DnsVerdict::Answer { bytes, .. } = handler
            .handle_query_for(&oversized, Transport::Tcp)
            .unwrap()
        else {
            panic!("expected TCP retry to recover the full answer")
        };
        let retry = Message::parse(&bytes).unwrap();
        assert!(!retry.is_truncated());
        assert_eq!(retry.answers.len(), 100);
        assert_eq!(
            handler.observed_domain(v4("192.0.2.100")).as_deref(),
            Some("larger.test")
        );
        assert_eq!(pool.size(), 0);
    }

    /// An `AAAA` answer must never carry an IPv4 address, and a `hosts` entry
    /// of the wrong family must not be bent into one.
    #[test]
    fn family_selection_is_strict() {
        let v4: Vec<IpAddr> = vec!["203.0.113.9".parse().expect("ip")];
        assert_eq!(select_family(&v4, DnsQueryType::A, 1).len(), 1);
        assert!(select_family(&v4, DnsQueryType::AAAA, 1).is_empty());

        let v6: Vec<IpAddr> = vec!["2001:db8::1".parse().expect("ip")];
        assert_eq!(select_family(&v6, DnsQueryType::AAAA, 1).len(), 1);
        assert!(select_family(&v6, DnsQueryType::A, 1).is_empty());
    }

    #[test]
    fn address_response_is_well_formed() {
        let (handler, _pool) = handler(fake_ip_mode());
        let query = Request::parse(&query_bytes(0x00AB, "node.example.com", 1)).expect("parse");
        let addresses: Vec<IpAddr> = vec![
            "203.0.113.7".parse().expect("ip"),
            "203.0.113.8".parse().expect("ip"),
        ];

        let bytes = handler
            .build_address_response(&query, &addresses, 60)
            .unwrap();
        assert_eq!(
            &bytes[0..2],
            0x00ABu16.to_be_bytes().as_slice(),
            "id preserved"
        );
        assert_eq!(
            &bytes[2..4],
            0x8180u16.to_be_bytes().as_slice(),
            "response, no error"
        );
        assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 1, "one question");
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 2, "two answers");
        let question_len = 12 + "node.example.com".len() + 2 + 4;
        let mut offset = question_len;
        for expected in [Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)] {
            assert_eq!(
                &bytes[offset..offset + 2],
                [0xC0, 0x0C].as_slice(),
                "name pointer"
            );
            assert_eq!(
                u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]),
                1,
                "type A"
            );
            assert_eq!(
                u16::from_be_bytes([bytes[offset + 4], bytes[offset + 5]]),
                1,
                "class IN"
            );
            assert_eq!(
                &bytes[offset + 6..offset + 10],
                60u32.to_be_bytes().as_slice(),
                "ttl"
            );
            assert_eq!(
                u16::from_be_bytes([bytes[offset + 10], bytes[offset + 11]]),
                4,
                "rdlength"
            );
            assert_eq!(
                &bytes[offset + 12..offset + 16],
                expected.octets().as_slice()
            );
            offset += 16;
        }
        assert_eq!(offset, bytes.len(), "no trailing bytes");
    }

    #[test]
    fn automatic_fake_ip_captures_both_transports_and_fails_without_an_upstream() {
        let (handler, pool) = handler(fake_ip_mode());
        let destination = "192.0.2.53:53".parse().unwrap();
        for transport in [Transport::Udp, Transport::Tcp] {
            assert!(handler.intercepts(transport, destination));
            for qtype in [2, 15, 16, 64, 65] {
                let DnsVerdict::Answer {
                    bytes,
                    faked_domain: None,
                } = handler
                    .handle_query_for(&query_bytes(4, "node.example.com", qtype), transport)
                    .unwrap()
                else {
                    panic!("qtype {qtype} escaped to the original destination");
                };
                let response = Message::parse(&bytes).unwrap();
                assert_eq!(response.flags.rcode, Rcode::SERVFAIL);
                assert_eq!(response.questions[0].qtype, RrType(qtype));
            }
        }
        assert_eq!(pool.size(), 0, "non-address queries must not allocate");
    }

    #[test]
    fn fake_ip_resolves_other_records_without_exporting_client_subnets() {
        use crate::dns::engine_resolver::EngineDnsSettings;
        use recurse_x::edns::{Ecs, Edns, EdnsOption};
        use recurse_x::{Name, Record};
        use std::net::UdpSocket;

        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        upstream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let engine = EngineResolver::from_settings(EngineDnsSettings {
            policy: [(
                "+.example.test".into(),
                vec![upstream.local_addr().unwrap().to_string()],
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        let service = Name::from_ascii("service.example.test").unwrap();
        let records = [
            (RrType::NS, RData::Ns(service.clone())),
            (
                RrType::MX,
                RData::Mx {
                    preference: 10,
                    exchange: service.clone(),
                },
            ),
            (RrType::TXT, RData::Txt(vec![b"fixture".to_vec()])),
            (
                RrType::HTTPS,
                RData::Svcb {
                    priority: 1,
                    target: service,
                    params: vec![],
                },
            ),
        ];
        let (handler, pool) = handler(fake_ip_mode());
        let engine = Arc::new(engine);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut buffer = [0; 4096];
                for _ in 0..2 {
                    for (kind, data) in &records {
                        let (n, client) = upstream.recv_from(&mut buffer).unwrap();
                        let query = Message::parse(&buffer[..n]).unwrap();
                        let question = query.question().unwrap();
                        assert_eq!(question.qtype, *kind);
                        assert!(query.edns.as_ref().and_then(Edns::ecs).is_none());
                        let mut reply = query.error_response(Rcode::NOERROR);
                        reply.answers.push(Record {
                            name: question.qname.clone(),
                            rr_type: *kind,
                            class: RrClass::IN,
                            ttl: 30,
                            rdata: data.clone(),
                        });
                        upstream
                            .send_to(&reply.to_bytes().unwrap(), client)
                            .unwrap();
                    }
                }
            });
            for (transport, name) in [
                (Transport::Udp, "udp.example.test"),
                (Transport::Tcp, "tcp.example.test"),
            ] {
                for (kind, data) in &records {
                    let mut query =
                        Message::query(44, Name::from_ascii(name).unwrap(), *kind, true);
                    let mut edns = Edns::new(1232);
                    edns.dnssec_ok = true;
                    edns.options.push(EdnsOption::Ecs(
                        Ecs::ipv4([192, 0, 2, 0].into(), 24).unwrap(),
                    ));
                    query.edns = Some(edns);
                    let wire = query.to_bytes().unwrap();
                    let request = Request::parse_for(&wire, transport).unwrap();
                    let DnsWork::Upstream(lookup) = handler
                        .prepare_record(request, false, Some(Arc::clone(&engine)))
                        .unwrap()
                    else {
                        panic!("expected a configured upstream lookup")
                    };
                    let DnsVerdict::Answer {
                        bytes,
                        faked_domain: None,
                    } = lookup.resolve(&handler, None).unwrap()
                    else {
                        panic!("expected an answer through the configured resolver")
                    };
                    let reply = Message::parse(&bytes).unwrap();
                    assert_eq!(reply.id, query.id);
                    assert_eq!(reply.questions, query.questions);
                    assert_eq!(reply.answers[0].rdata, *data);
                }
            }
            worker.join().unwrap();
        });
        assert_eq!(pool.size(), 0);
    }

    #[test]
    fn late_real_dns_answers_fail_without_invalidating_fake_ip_leases() {
        let (handler, pool) = handler(fake_ip_mode());
        let ip = pool.allocate("pinned.example").unwrap();
        let mut request = Request::parse(&query_bytes(9, "late.example", 1)).unwrap();
        request.network = request.network.wrapping_sub(1);
        for answer in [
            ClientDnsAnswer::Addresses(AddressAnswer {
                addresses: vec![v4("192.0.2.1")],
                ttl: 30,
            }),
            ClientDnsAnswer::NxDomain,
            ClientDnsAnswer::NoData,
        ] {
            let bytes = handler.build_real_answer(&request, Ok(answer)).unwrap();
            let response = Message::parse(&bytes).unwrap();
            assert_eq!(response.flags.rcode, Rcode::SERVFAIL);
            assert!(response.answers.is_empty());
        }
        assert_eq!(pool.allocate("pinned.example").unwrap(), ip);
    }

    #[test]
    fn client_real_answers_never_outlive_the_resolver_ttl() {
        let (handler, _) = handler(fake_ip_mode());
        let request = Request::parse(&query_bytes(9, "short.example", 1)).unwrap();
        for (ttl, expected) in [(0, 0), (7, 7), (3600, 60)] {
            let answer = AddressAnswer {
                addresses: vec![v4("192.0.2.1")],
                ttl,
            };
            let bytes = handler
                .build_real_answer(&request, Ok(ClientDnsAnswer::Addresses(answer)))
                .unwrap();
            assert_eq!(
                recurse_x::Message::parse(&bytes).unwrap().answers[0].ttl,
                expected
            );
        }
    }

    #[test]
    fn client_negative_answers_keep_their_wire_semantics() {
        let (handler, _pool) = handler(fake_ip_mode());
        let query = Request::parse(&query_bytes(9, "no-v6.example", 28)).unwrap();
        for (answer, rcode) in [
            (Ok(ClientDnsAnswer::NoData), 0),
            (Ok(ClientDnsAnswer::NxDomain), 3),
            (Err("upstream timeout".to_string()), 2),
        ] {
            let bytes = handler.build_real_answer(&query, answer).unwrap();
            assert_eq!(bytes[3] & 0x0f, rcode);
            assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0);
            assert_eq!(&bytes[..2], &9u16.to_be_bytes());
            assert_eq!(bytes[bytes.len() - 4..bytes.len() - 2], 28u16.to_be_bytes());
        }
    }

    #[test]
    fn public_builders_keep_negative_questions_and_reject_unrepresentable_ones() {
        let (handler, _) = handler(fake_ip_mode());
        let packet = query_bytes(72, "MiXeD.Test", 28);
        let mut query = handler.parse_query(&packet).unwrap();
        for (bytes, rcode) in [
            (
                handler.build_response(&query, Ipv4Addr::LOCALHOST),
                Rcode::NOERROR,
            ),
            (handler.build_nxdomain(&query), Rcode::NXDOMAIN),
            (handler.build_servfail(&query), Rcode::SERVFAIL),
        ] {
            assert_eq!(&bytes[12..], &packet[12..]);
            let reply = Message::parse(&bytes).unwrap();
            assert_eq!(reply.flags.rcode, rcode);
            assert!(reply.answers.is_empty());
        }
        query.domain = "bad..name".into();
        let reply = Message::parse(&handler.build_empty_response(&query)).unwrap();
        assert_eq!(reply.flags.rcode, Rcode::FORMERR);
        assert!(reply.questions.is_empty());
        let unknown = handler
            .parse_query(&query_bytes(73, "node.test", 65))
            .unwrap();
        let reply = Message::parse(&handler.build_empty_response(&unknown)).unwrap();
        assert_eq!(reply.id, 73);
        assert_eq!(reply.flags.rcode, Rcode::NOTIMP);
        assert!(reply.questions.is_empty());
    }

    #[test]
    fn servfail_says_the_lookup_failed_not_that_the_name_is_missing() {
        let (handler, _pool) = handler(fake_ip_mode());
        let query = handler
            .parse_query(&query_bytes(0x0009, "node.example.com", 1))
            .expect("parse");
        let bytes = handler.build_servfail(&query);
        assert_eq!(
            u16::from_be_bytes([bytes[2], bytes[3]]) & 0x000F,
            2,
            "rcode must be SERVFAIL"
        );
        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0, "no answers");
    }

    #[test]
    fn pool_range_from_cidr_drives_allocation_and_membership() {
        let settings =
            ClientDnsSettings::from_parts(ClientDnsMode::FakeIp, "198.19.0.0/24", &[], &[])
                .expect("settings");
        let (handler, pool) = handler(settings);

        handler
            .handle_query(&query_bytes(0x0005, "node.example.com", 1))
            .expect("query");

        assert!(
            pool.is_fake_ip(Ipv4Addr::new(198, 19, 0, 3)),
            "allocation must land inside the configured range"
        );
        assert!(
            !pool.is_fake_ip(Ipv4Addr::new(198, 18, 0, 3)),
            "the default range must no longer be in use"
        );
    }

    #[test]
    fn pool_range_rejects_what_it_cannot_serve() {
        let make =
            |range: &str| ClientDnsSettings::from_parts(ClientDnsMode::FakeIp, range, &[], &[]);

        assert!(make("198.18.0.0/16").is_ok());
        assert!(make("198.18.0.0/24").is_ok());

        let from_host_address = make("198.18.0.1/16").expect("a host address in a CIDR");
        assert_eq!(
            from_host_address.fake_ip.range_start,
            Ipv4Addr::new(198, 18, 0, 0)
        );
        assert_eq!(from_host_address.fake_ip.pool_size, 65536);

        let error = make("nonsense").expect_err("garbage must be rejected");
        assert!(
            error.contains("nonsense"),
            "message must name the value: {error}"
        );

        let error = make("fd00::/64").expect_err("IPv6 must be rejected");
        assert!(error.contains("IPv6"), "message must say why: {error}");

        let error = make("198.18.0.0/30").expect_err("too small must be rejected");
        assert!(
            error.contains("/30"),
            "message must name the prefix: {error}"
        );
    }

    /// The `ipv6: false` default: an `AAAA` query is answered with an empty
    /// result rather than a v6 address, in every mode.
    #[test]
    fn aaaa_is_empty_while_ipv6_is_disabled() {
        let (handler, pool) = handler(fake_ip_mode());
        let DnsVerdict::Answer {
            bytes,
            faked_domain,
        } = handler
            .handle_query(&query_bytes(0x0010, "node.example.com", 28))
            .expect("query")
        else {
            panic!("an AAAA query must be answered with an empty result");
        };

        assert_eq!(u16::from_be_bytes([bytes[6], bytes[7]]), 0, "no answers");
        assert_eq!(
            u16::from_be_bytes([bytes[2], bytes[3]]) & 0x000F,
            0,
            "NOERROR, not NXDOMAIN: the name exists, it just has no v6 answer"
        );
        assert!(faked_domain.is_none());
        assert_eq!(pool.size(), 0, "an AAAA query must not allocate");
    }

    /// With `ipv6: true` a real-mode `AAAA` query is resolved instead of being
    /// blanked — but the pool is still IPv4, so fake-ip mode stays empty.
    #[test]
    fn ipv6_enabled_changes_what_aaaa_does() {
        let (handler, _pool) = handler(fake_ip_mode().with_ipv6(true));
        let DnsVerdict::Answer { bytes, .. } = handler
            .handle_query(&query_bytes(0x0011, "node.example.com", 28))
            .expect("query")
        else {
            panic!("AAAA must be answered");
        };
        assert_eq!(
            u16::from_be_bytes([bytes[6], bytes[7]]),
            0,
            "the fake-IP pool holds no IPv6 addresses"
        );
    }

    #[test]
    fn fake_ip_ttl_is_honoured() {
        let settings = fake_ip_mode().with_fake_ip_ttl(3);
        assert_eq!(settings.fake_ip_ttl, 3);
        assert_eq!(settings.clone().with_fake_ip_ttl(0).fake_ip_ttl, 3);

        let (handler, _pool) = handler(settings);
        let DnsVerdict::Answer { bytes, .. } = handler
            .handle_query(&query_bytes(0x0012, "node.example.com", 1))
            .expect("query")
        else {
            panic!("an A query must be answered");
        };

        let answer_at = bytes
            .windows(2)
            .position(|window| window == [0xC0, 0x0C])
            .expect("answer name pointer");
        let ttl = u32::from_be_bytes([
            bytes[answer_at + 6],
            bytes[answer_at + 7],
            bytes[answer_at + 8],
            bytes[answer_at + 9],
        ]);
        assert_eq!(ttl, 3, "the configured fake-IP TTL must reach the client");
    }

    /// Reverse lookups are never faked: an address that reverses to nothing is
    /// worse than an empty answer.
    #[test]
    fn reverse_lookups_are_never_faked() {
        let policy = AnswerPolicy::from_settings(fake_ip_mode());
        for name in ["1.0.18.198.in-addr.arpa", "a.b.ip6.arpa"] {
            assert!(filtered(&policy, name), "{name} must resolve for real");
        }
    }

    #[test]
    fn profile_mode_spellings_all_land_somewhere_deliberate() {
        assert_eq!(
            ClientDnsMode::from_profile("fake-ip"),
            ClientDnsMode::FakeIp
        );
        assert_eq!(ClientDnsMode::from_profile("fakeip"), ClientDnsMode::FakeIp);
        assert_eq!(
            ClientDnsMode::from_profile("FAKE_IP"),
            ClientDnsMode::FakeIp
        );
        assert_eq!(ClientDnsMode::from_profile("normal"), ClientDnsMode::Normal);
        assert_eq!(
            ClientDnsMode::from_profile("redir-host"),
            ClientDnsMode::Normal
        );
        assert_eq!(ClientDnsMode::from_profile(""), ClientDnsMode::Normal);
        assert_eq!(ClientDnsMode::from_profile("typo"), ClientDnsMode::Normal);
    }

    // -- the system-resolver fallback ---------------------------------------

    fn v4(text: &str) -> IpAddr {
        text.parse().expect("ipv4 literal")
    }

    /// The engine answer wins when it has one; the system resolver is not
    /// asked at all.
    #[test]
    fn a_real_engine_answer_never_reaches_the_system_resolver() {
        let mut asked = 0;
        let answer = with_system_fallback(
            "node.example.com",
            Some(Ok(AddressAnswer::local(vec![v4("203.0.113.7")]))),
            || {
                asked += 1;
                Ok(vec![v4("198.51.100.1")])
            },
        )
        .expect("engine answer");
        assert_eq!(answer.addresses, vec![v4("203.0.113.7")]);
        assert_eq!(asked, 0, "the system resolver must stay out of the way");
    }

    #[test]
    fn configured_failures_never_query_the_system_resolver() {
        for engine in [
            Some(Ok(AddressAnswer::local(Vec::new()))),
            Some(Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "rejected answer",
            ))),
        ] {
            assert!(
                with_system_fallback("api.bilibili.com", engine, || panic!("DNS policy bypass"))
                    .is_err()
            );
        }
        assert_eq!(
            with_system_fallback("no-config.test", None, || Ok(vec![v4("192.0.2.1")]))
                .unwrap()
                .addresses,
            vec![v4("192.0.2.1")]
        );
    }

    #[test]
    fn observed_names_expire_and_shared_addresses_are_not_guessed() {
        let handler = DnsHandler::new(Arc::new(FakeIpPool::new()), &ClientDnsSettings::default());
        let ip = v4("192.0.2.42");
        let network = courierust::courierust_net::outbound::generation();
        handler.observe("API.BILIBILI.COM.", &[ip], 60, network);
        handler.observe("late.invalid", &[ip], 60, network.wrapping_sub(1));
        assert_eq!(
            handler.observed_domain(ip).as_deref(),
            Some("api.bilibili.com")
        );
        handler.observe("another.example", &[ip], 60, network);
        assert_eq!(handler.observed_domain(ip), None);
        handler.observe("api.bilibili.com", &[ip], 0, network);
        assert_eq!(handler.observed_domain(ip), None);
    }
}
