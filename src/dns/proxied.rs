//! Route upstream connections independently of the questions they carry.
//! Unbound or failed tunnels never retry via a direct resolver.
use super::{Bootstrap, EngineResolver, Selection, Upstream, UpstreamProtocol};
use crate::common::CancellationToken;
use crate::common::socket::{check_dns_recursion, dispatch_lookup, transport, with_dns_dial};
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::left;
use parking_lot::Mutex;
use recurse_x::query::QueryKey;
use recurse_x::{Message, RData, Rcode, Resolution, Resolver, RrType};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::{Arc, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

#[path = "proxied/cache.rs"]
mod cache;
use cache::Cache;
#[path = "proxied/stream.rs"]
mod stream;
#[cfg(test)]
#[path = "proxied/tests.rs"]
mod tests;

pub(crate) enum Channel {
    Stream(BoxStream),
    #[cfg(feature = "quic")]
    Datagram(Box<dyn FnOnce(QuicQuery<'_>) -> io::Result<QuicReply> + Send>),
}

/// The outbound owns its UDP association and QUIC connection. The resolver
/// supplies the trust policy and validates DNS and HTTP semantics on return.
#[cfg(feature = "quic")]
pub(crate) struct QuicQuery<'a> {
    pub identity: &'a str,
    pub post: Option<(&'a str, &'a str)>,
    pub wire: &'a [u8],
    pub end: Instant,
    pub cancel: &'a CancellationToken,
    pub roots: &'a courierust::courierust_tls::RootStore,
}

#[cfg(feature = "quic")]
pub(crate) enum QuicReply {
    Doq(Vec<u8>),
    Http(courierust::courierust_http::HeaderMap, Vec<u8>),
}

pub(crate) type Connector =
    Arc<dyn Fn(SocketAddr, &CancellationToken) -> io::Result<Channel> + Send + Sync>;
pub(crate) struct Destination<'a> {
    pub group: Option<&'a str>,
    pub direct: bool,
    pub index: usize,
    pub address: SocketAddr,
    pub domain: Option<&'a str>,
    pub protocol: UpstreamProtocol,
}
/// Only an identified leaf and destination can share a query or a cached reply.
pub(crate) enum DnsRoute {
    Pinned(Connector),
    PerDial(Connector),
}
pub(crate) type DnsDial = Arc<dyn Fn(Destination<'_>) -> io::Result<DnsRoute> + Send + Sync>;
pub(super) type Caches = Arc<CacheSet>;

/// A listener or a single generation of the live engine owns both caches.
#[derive(Default)]
pub(super) struct CacheSet {
    endpoints: Box<[OnceLock<Cache>]>,
    bootstrap: Mutex<Option<(u64, Arc<Bootstrap>)>>,
}
const MAX_EXCHANGES: usize = 32;

#[derive(Default)]
pub(crate) struct Follow {
    pub primary: bool,
    pub policies: HashSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    DirectUdp,
    PlainTcp,
    Encrypted,
}

fn transport_kind(protocol: UpstreamProtocol) -> Result<Transport, &'static str> {
    match protocol {
        UpstreamProtocol::Udp | UpstreamProtocol::Physical => Ok(Transport::DirectUdp),
        UpstreamProtocol::Tcp => Ok(Transport::PlainTcp),
        UpstreamProtocol::Https | UpstreamProtocol::Tls => Ok(Transport::Encrypted),
        #[cfg(feature = "quic")]
        UpstreamProtocol::Quic | UpstreamProtocol::Http3 => Ok(Transport::Encrypted),
        _ => Err("unsupported routed DNS transport"),
    }
}

/// Validate both imported profiles and low-level settings. A single group
/// cannot mix direct UDP and routed transports, including on retry.
pub(crate) fn follow(
    enabled: bool,
    concurrent: bool,
    primary: &[String],
    policies: &HashMap<String, Vec<String>>,
    fallback: &[String],
    dnssec: bool,
) -> Result<Follow, &'static str> {
    if !enabled && !concurrent {
        return Ok(Follow::default());
    }
    if dnssec || !fallback.is_empty() || outbound(primary)?.is_some() {
        return Err("DNS routing conflicts with local DNSSEC, fallback or explicit proxy groups");
    }
    let mut total = 0;
    let mut routed = |urls: &[String]| {
        let mut transport = None;
        for url in urls {
            let upstream = Upstream::parse(url).map_err(|_| "invalid DNS routing endpoint")?;
            let kind = transport_kind(upstream.protocol())?;
            if transport.replace(kind).is_some_and(|old| old != kind) {
                return Err("cannot mix UDP, TCP and encrypted DNS policies in a group");
            }
            if kind != Transport::DirectUdp {
                check_url(url, &upstream)?;
                total += 1;
                if urls.len() > 16 || total > 1024 {
                    return Err("too many routed DNS endpoints");
                }
            }
        }
        Ok(transport.is_some_and(|kind| kind != Transport::DirectUdp))
    };
    let mut result = Follow {
        primary: routed(primary)?,
        ..Default::default()
    };
    if concurrent
        && (!result.primary
            || primary
                .iter()
                .any(|url| !Upstream::parse(url).is_ok_and(|s| s.protocol().is_encrypted())))
    {
        return Err("concurrent-encrypted-dns requires encrypted default endpoints");
    }
    if !enabled {
        return Ok(result);
    }
    for (key, servers) in policies {
        if servers.as_slice() != ["rcode://success"] && routed(servers)? {
            result.policies.insert(key.clone());
        }
    }
    Ok(result)
}

fn check_url(url: &str, upstream: &Upstream) -> Result<(), &'static str> {
    if url.len() > 8192
        || url.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\')
        || (upstream.protocol() == UpstreamProtocol::Https
            && crate::common::http::parse_url(url.split('#').next().unwrap()).is_err())
    {
        return Err("invalid DNS transport URL");
    }
    if upstream.protocol() == UpstreamProtocol::Http3 {
        let (_, tail) = url.split_once("://").ok_or("invalid DoH3 endpoint")?;
        crate::common::http::parse_url(&format!("https://{}", tail.split('#').next().unwrap()))
            .map_err(|_| "invalid DoH3 endpoint")?;
    }
    Ok(())
}

pub(crate) fn outbound(servers: &[String]) -> Result<Option<&str>, &'static str> {
    if !servers.iter().any(|s| s.contains("#proxy=")) {
        return Ok(None);
    }
    let mut group = None;
    let mut transport = None;
    for server in servers {
        let (url, tag) = server
            .split_once("#proxy=")
            .ok_or("mixed DNS outbound policies")?;
        if tag.is_empty()
            || tag.trim() != tag
            || tag.contains('#')
            || tag.chars().any(char::is_control)
            || group.replace(tag).is_some_and(|old| old != tag)
        {
            return Err("invalid or mixed DNS proxy groups");
        }
        let upstream = Upstream::parse(url).map_err(|_| "invalid proxied DNS endpoint")?;
        check_url(url, &upstream)?;
        let kind = transport_kind(upstream.protocol())?;
        if !upstream.is_literal() || kind == Transport::DirectUdp || servers.len() > 16 {
            return Err("proxied DNS requires up to 16 supported IP literal endpoints");
        }
        if transport.replace(kind).is_some_and(|old| old != kind) {
            return Err("encrypted DNS cannot fail over to plaintext TCP");
        }
    }
    Ok(group)
}

pub(super) struct ProxiedDns {
    group: Option<String>,
    direct: bool,
    endpoints: Vec<stream::Endpoint>,
    primary: usize,
    policies: HashMap<usize, Range<usize>>,
    bootstrap: Vec<Upstream>,
    ipv6: bool,
    budget: Duration,
    dial: OnceLock<DnsDial>,
    retired: CancellationToken,
    slots: Mutex<Vec<Weak<()>>>,
}

impl EngineResolver {
    pub(crate) fn bind_dns_dial(&self, dial: DnsDial) {
        if let Some(dns) = &self.dispatch.proxied {
            let _ = dns.dial.set(dial);
        }
    }
}

impl ProxiedDns {
    pub(super) fn new(
        group: Option<&str>,
        direct: bool,
        servers: &[Upstream],
        budget_ms: u64,
    ) -> Self {
        Self {
            group: group.map(str::to_owned),
            direct,
            endpoints: servers.iter().map(stream::Endpoint::new).collect(),
            primary: servers.len(),
            policies: HashMap::new(),
            bootstrap: Vec::new(),
            ipv6: true,
            budget: Duration::from_millis(budget_ms),
            dial: OnceLock::new(),
            retired: CancellationToken::new(),
            slots: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn add_policy(&mut self, id: usize, servers: &[Upstream]) {
        let start = self.endpoints.len();
        self.endpoints
            .extend(servers.iter().map(stream::Endpoint::new));
        self.policies.insert(id, start..self.endpoints.len());
    }

    pub(super) fn set_bootstrap(&mut self, bootstrap: &[Upstream], ipv6: bool) {
        self.ipv6 = ipv6;
        if self.endpoints.iter().any(|e| e.server.needs_bootstrap()) {
            self.bootstrap = bootstrap.to_vec();
        }
    }

    pub(super) fn range(&self, selection: Selection) -> Option<Range<usize>> {
        match selection {
            Selection::Default if self.primary != 0 => Some(0..self.primary),
            Selection::Group(id) => self.policies.get(&id).cloned(),
            _ => None,
        }
    }

    pub(super) fn caches(&self) -> Caches {
        Arc::new(CacheSet {
            endpoints: (0..self.endpoints.len()).map(|_| OnceLock::new()).collect(),
            ..Default::default()
        })
    }

    pub(super) fn retire(&self) {
        self.retired.cancel();
    }

    fn check_active(&self) -> io::Result<()> {
        if self.retired.is_cancelled() {
            return Err(io::Error::other("DNS proxy profile was replaced"));
        }
        Ok(())
    }

    pub(super) fn answer(
        self: &Arc<Self>,
        request: &Message,
        resolver: &Arc<Resolver>,
        caches: &Caches,
        range: Range<usize>,
        deadline: Option<Instant>,
    ) -> Message {
        match self.resolve_before(request, resolver, caches, range, deadline) {
            Ok(answer) => {
                let mut reply = resolver.build_response(request, &answer.data);
                if answer.ttl < answer.data.ttl {
                    for record in &mut reply.answers {
                        record.ttl = record.ttl.min(answer.ttl);
                    }
                }
                reply
            }
            Err(_) => request.error_response(recurse_x::Rcode::SERVFAIL),
        }
    }

    pub(super) fn resolve_before(
        self: &Arc<Self>,
        request: &Message,
        resolver: &Arc<Resolver>,
        caches: &Caches,
        range: Range<usize>,
        deadline: Option<Instant>,
    ) -> io::Result<cache::Answer> {
        // Reject recursion before joining an identical query owned by the
        // caller. A worker serving the proxy node uses a separate DNS role.
        check_dns_recursion()?;
        self.check_active()?;
        let end = Instant::now()
            .checked_add(self.budget)
            .ok_or_else(|| io::Error::other("invalid DNS budget"))?;
        let end = deadline.map_or(end, |deadline| end.min(deadline));
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let network = transport::begin_dial();
        let key = QueryKey::from_message(request)
            .ok_or_else(|| io::Error::other("missing DNS question"))?;
        let query = Lookup {
            key,
            resolver: resolver.clone(),
            caches: caches.clone(),
            network,
            end,
        };
        if self.group.is_none() && range.len() > 1 {
            return self.race(query, range);
        }
        self.resolve_range(&query, range, None)
    }

    // Surge queries each configured endpoint concurrently. Explicit proxy
    // groups keep their ordered retries and split the same absolute deadline.
    fn race(self: &Arc<Self>, lookup: Lookup, range: Range<usize>) -> io::Result<cache::Answer> {
        let select = self
            .dial
            .get()
            .ok_or_else(|| io::Error::other("DNS outbound unavailable"))?;
        let Lookup { network, end, .. } = lookup;
        for index in range.clone() {
            let Some((previous, answer)) = lookup.caches.endpoints[index]
                .get()
                .and_then(|cache| cache.cached(&lookup.key, network))
            else {
                continue;
            };
            let server = &self.endpoints[index].server;
            // For a hostname without a static mapping, bootstrap must also
            // refresh before its old route can be trusted.
            let ip = server.host().parse::<IpAddr>().ok().or_else(|| {
                let name = super::parse_name(server.host()).ok()?;
                let [ip] = lookup.resolver.config().dns.hosts.lookup(&name)? else {
                    return None;
                };
                Some(*ip)
            });
            if let Some(ip) = ip
                && select(Destination {
                    group: None,
                    direct: self.direct,
                    index,
                    address: SocketAddr::new(ip, server.port()),
                    domain: server.needs_bootstrap().then(|| server.host()),
                    protocol: server.protocol(),
                })
                .is_ok_and(|route| matches!(route, DnsRoute::Pinned(current) if Arc::ptr_eq(&current, &previous)))
            {
                self.check_network(network)?;
                left(end)?;
                return Ok(answer);
            }
        }
        let lookup = Arc::new(lookup);
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let _profile = self.retired.on_cancel_scoped(move || token.cancel());
        let _network = transport::NETWORK_CHANGES.watch(cancel.clone());
        let (tx, rx) = mpsc::sync_channel(range.len() + 1);
        let wake = tx.clone();
        let _wait = cancel.on_cancel_scoped(move || {
            let _ = wake.try_send(Err(io::ErrorKind::Interrupted.into()));
        });
        let mut running = 0;
        let mut failure = io::Error::other("no usable DNS outbound");
        for index in range {
            if cancel.is_cancelled() {
                break;
            }
            let permit = match self.acquire() {
                Ok(permit) => permit,
                Err(error) => {
                    failure = error;
                    break;
                }
            };
            let dns = self.clone();
            let lookup = lookup.clone();
            let tx = tx.clone();
            let race = Race {
                cancel: cancel.clone(),
                end,
                permit,
            };
            let scheduled = dispatch_lookup(move || {
                let run = || dns.resolve_range(&lookup, index..index + 1, Some(&race));
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
                    .unwrap_or_else(|_| Err(io::Error::other("DNS worker panicked")));
                let _ = tx.try_send(result);
            });
            match scheduled {
                Ok(()) => running += 1,
                Err(error) => failure = error,
            }
        }
        let mut best = None;
        for _ in 0..running {
            match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(Ok(answer)) if !cancel.is_cancelled() && Instant::now() < end => {
                    let quality = reply_quality(&answer.data);
                    if best
                        .as_ref()
                        .is_none_or(|(previous, _)| quality > *previous)
                    {
                        best = Some((quality, answer));
                    }
                    if quality == ReplyQuality::Positive {
                        break;
                    }
                }
                Ok(Err(error)) if !cancel.is_cancelled() => failure = error,
                _ => {
                    failure = io::ErrorKind::TimedOut.into();
                    break;
                }
            }
        }
        cancel.cancel();
        self.check_network(network)?;
        best.map(|(_, answer)| answer).ok_or(failure)
    }

    fn resolve_range(
        self: &Arc<Self>,
        lookup: &Lookup,
        range: Range<usize>,
        race: Option<&Race>,
    ) -> io::Result<cache::Answer> {
        let select = self
            .dial
            .get()
            .ok_or_else(|| io::Error::other("DNS outbound unavailable"))?;
        let Lookup {
            network,
            end,
            ref resolver,
            ref caches,
            ref key,
        } = *lookup;
        let config = resolver.config().cache;
        let cancel = race.map(|r| &r.cancel);
        let budget = config.warm_capacity.min(1024);
        let mut failure = io::Error::other("no usable DNS outbound");
        for index in range.clone() {
            let count = caches.endpoints.len();
            let capacity = budget / count + usize::from(index < budget % count);
            left(end)?;
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.check_network(network)?;
            let deadline = split_deadline(end, range.end - index)?;
            let server = &self.endpoints[index].server;
            let literal;
            let resolved;
            let addresses = if let Ok(ip) = server.host().parse() {
                literal = [ip];
                &literal[..]
            } else {
                let name = super::parse_name(server.host())?;
                if let Some(addresses) = resolver.config().dns.hosts.lookup(&name) {
                    addresses
                } else {
                    match self.bootstrap(index, caches, network, deadline, race) {
                        Ok(ips) => resolved = ips,
                        Err(error) => {
                            failure = error;
                            continue;
                        }
                    }
                    resolved.as_slice()
                }
            };
            for (offset, &ip) in addresses.iter().enumerate() {
                if cancel.is_some_and(CancellationToken::is_cancelled) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.check_network(network)?;
                let address = SocketAddr::new(ip, server.port());
                let attempt = split_deadline(deadline, addresses.len() - offset)?;
                if server
                    .tls_name()
                    .and_then(|name| name.parse::<IpAddr>().ok())
                    .is_some_and(|id| id != ip)
                {
                    failure = io::Error::other("DNS TLS address mismatch");
                    continue;
                }
                let (dial, pinned) = match select(Destination {
                    group: self.group.as_deref(),
                    direct: self.direct,
                    index,
                    address,
                    domain: server.needs_bootstrap().then(|| server.host()),
                    protocol: server.protocol(),
                }) {
                    Ok(DnsRoute::Pinned(dial)) => (dial, true),
                    Ok(DnsRoute::PerDial(dial)) => (dial, false),
                    Err(error) => {
                        failure = error;
                        continue;
                    }
                };
                let fetch = || {
                    let mut answer = self.fetch(
                        key,
                        resolver,
                        Attempt {
                            index,
                            address,
                            dial: dial.clone(),
                            network,
                            end: attempt,
                        },
                        race,
                    )?;
                    left(attempt)?;
                    if cancel.is_some_and(CancellationToken::is_cancelled) {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    let limit = if answer.answers.is_empty() {
                        config.negative_ttl_cap
                    } else {
                        config.max_ttl_cap
                    };
                    answer.ttl = answer.ttl.min(limit);
                    for record in answer
                        .answers
                        .iter_mut()
                        .chain(&mut answer.authorities)
                        .chain(&mut answer.rrsigs)
                    {
                        record.ttl = record.ttl.min(limit);
                    }
                    Ok(answer)
                };
                let result = if !pinned || capacity == 0 {
                    fetch().map(|data| cache::Answer {
                        ttl: data.ttl,
                        data: Arc::new(data),
                    })
                } else {
                    caches.endpoints[index]
                        .get_or_init(Default::default)
                        .resolve(
                            key,
                            &dial,
                            network,
                            cache::Limits {
                                capacity,
                                end: attempt,
                                cancel,
                            },
                            fetch,
                        )
                };
                self.check_network(network)?;
                left(end)?;
                match result {
                    Ok(answer) => return Ok(answer),
                    Err(error) => failure = error,
                }
            }
        }
        Err(failure)
    }

    fn check_network(&self, network: u64) -> io::Result<()> {
        self.check_active()?;
        if network != transport::begin_dial() {
            return Err(io::Error::other("DNS egress changed"));
        }
        Ok(())
    }

    fn bootstrap(
        self: &Arc<Self>,
        index: usize,
        caches: &Caches,
        network: u64,
        end: Instant,
        race: Option<&Race>,
    ) -> io::Result<Vec<IpAddr>> {
        // Never ask the routed resolver or inherit a system resolver when a
        // server name has no explicit pin or independent literal bootstrap.
        if self.bootstrap.is_empty() {
            return Err(io::Error::other("routed DNS hostname requires bootstrap"));
        }
        let caches = caches.clone();
        self.worker(network, end, race, move |dns, _| {
            let bootstrap = {
                let mut current = caches.bootstrap.lock();
                if current
                    .as_ref()
                    .is_none_or(|(generation, _)| *generation != network)
                {
                    dns.check_network(network)?;
                    let resolver = Bootstrap::build(&dns.bootstrap, &Default::default(), dns.ipv6);
                    if !matches!(resolver, Bootstrap::Resolver(..)) {
                        return Err(io::Error::other("DNS bootstrap unavailable"));
                    }
                    *current = Some((network, Arc::new(resolver)));
                }
                current.as_ref().unwrap().1.clone()
            };
            let ips = bootstrap.resolve_all(dns.endpoints[index].server.host());
            if ips.is_empty() || ips.len() > 128 {
                return Err(io::Error::other("invalid DNS bootstrap result"));
            }
            Ok(ips)
        })
    }

    fn fetch(
        self: &Arc<Self>,
        key: &QueryKey,
        resolver: &Arc<Resolver>,
        attempt: Attempt,
        race: Option<&Race>,
    ) -> io::Result<Resolution> {
        // A fresh question keeps client cookies and subnet metadata local.
        let mut query = Message::query(0, key.name.clone(), key.rr_type, true);
        query.questions[0].qclass = key.class;
        query.flags.cd = key.cd;
        if key.want_dnssec {
            query.edns = Some(recurse_x::edns::Edns {
                dnssec_ok: true,
                ..recurse_x::edns::Edns::new(1232)
            });
        }
        let wire = query.to_bytes().map_err(io::Error::other)?;
        let resolver = resolver.clone();
        let Attempt {
            index,
            address,
            dial,
            network,
            end,
        } = attempt;
        let reply = self.worker(network, end, race, move |dns, token| {
            let channel = dial(address, token)?;
            #[cfg(not(feature = "quic"))]
            let Channel::Stream(stream) = channel;
            #[cfg(feature = "quic")]
            let stream = match channel {
                Channel::Stream(stream) => stream,
                Channel::Datagram(exchange) => {
                    let server = &dns.endpoints[index].server;
                    let target = match server.protocol() {
                        UpstreamProtocol::Http3 => Some(stream::post_target(server)),
                        UpstreamProtocol::Quic => None,
                        _ => return Err(stream::invalid()),
                    };
                    let reply = exchange(QuicQuery {
                        identity: server.tls_name().ok_or_else(stream::invalid)?,
                        post: target.as_ref().map(|(host, path)| (host.as_str(), *path)),
                        wire: &wire,
                        end,
                        cancel: token,
                        roots: &resolver.config().engine.forwarder_roots,
                    })?;
                    return match (target, reply) {
                        (None, QuicReply::Doq(body)) => {
                            Message::parse(&body).map_err(io::Error::other)
                        }
                        (Some(_), QuicReply::Http(headers, body)) => {
                            stream::http_reply(&headers, &body)
                        }
                        _ => Err(stream::invalid()),
                    };
                }
            };
            let _stop = if let Some(handle) = stream.shared_handle() {
                token.on_cancel_scoped(move || {
                    let _ = handle.shutdown(std::net::Shutdown::Both);
                })
            } else if let Some(setup) = stream.setup_cancellation() {
                token.on_cancel_scoped(move || setup.cancel())
            } else {
                None
            };
            if token.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            dns.endpoints[index].exchange(
                stream,
                &wire,
                end,
                &resolver.config().engine.forwarder_roots,
            )
        })?;
        if reply.flags.tc || !recurse_x::query::response_matches_query(&query, &reply) {
            return Err(io::Error::other("invalid DNS response"));
        }
        Ok(recurse_x::forward::response_to_resolution(key, &reply))
    }

    fn acquire(&self) -> io::Result<Arc<()>> {
        let mut slots = self.slots.lock();
        slots.retain(|slot| slot.strong_count() != 0);
        if slots.len() >= MAX_EXCHANGES {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "DNS proxy busy"));
        }
        let permit = Arc::new(());
        slots.push(Arc::downgrade(&permit));
        Ok(permit)
    }

    // Some protocol handshakes own blocking work that cannot be interrupted.
    // Bound the caller independently, and retain the slot until all work exits.
    fn worker<T: Send + 'static>(
        self: &Arc<Self>,
        network: u64,
        end: Instant,
        race: Option<&Race>,
        work: impl FnOnce(&Self, &CancellationToken) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        // Most endpoints need only the race worker. A non-final IP has a
        // shorter deadline. Give it a separate slot and cancellation token so
        // even an uninterruptible dial cannot consume the next IP's budget.
        if let Some(race) = race {
            self.check_network(network)?;
            if race.cancel.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if end == race.end {
                return with_dns_dial(end, race.permit.clone(), || work(self, &race.cancel));
            }
        }
        let permit = self.acquire()?;
        let cancel = CancellationToken::new();
        let token = cancel.clone();
        let parent = race.map_or(&self.retired, |r| &r.cancel);
        let _parent = parent.on_cancel_scoped(move || token.cancel());
        let _network = race
            .is_none()
            .then(|| transport::NETWORK_CHANGES.watch(cancel.clone()));
        let (tx, rx) = mpsc::sync_channel(1);
        let wake = tx.clone();
        let _wait = cancel.on_cancel_scoped(move || {
            let _ = wake.try_send(Err(io::ErrorKind::Interrupted.into()));
        });
        let dns = self.clone();
        let token = cancel.clone();
        with_dns_dial(end, permit, || {
            dispatch_lookup(move || {
                let run = || {
                    left(end)?;
                    if token.is_cancelled() || network != transport::begin_dial() {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    work(&dns, &token)
                };
                // The cancellation callback also owns a sender, so dropping
                // this worker alone would leave the caller waiting until timeout.
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
                    .unwrap_or_else(|_| Err(io::Error::other("DNS worker panicked")));
                let _ = tx.try_send(result);
            })
        })?;
        match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
            Ok(result) => result,
            Err(_) => {
                cancel.cancel();
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ReplyQuality {
    Error,
    NxDomain,
    NoData,
    Positive,
}

fn reply_quality(answer: &Resolution) -> ReplyQuality {
    match answer.rcode {
        Rcode::NXDOMAIN => ReplyQuality::NxDomain,
        Rcode::NOERROR => {
            let positive = match answer.rr_type {
                RrType::A | RrType::AAAA => answer.answers.iter().any(|rr| {
                    rr.class == answer.class
                        && matches!(
                            (answer.rr_type, rr.rr_type, &rr.rdata),
                            (RrType::A, RrType::A, RData::A(_))
                                | (RrType::AAAA, RrType::AAAA, RData::Aaaa(_))
                        )
                }),
                _ => !answer.answers.is_empty(),
            };
            if positive {
                ReplyQuality::Positive
            } else {
                ReplyQuality::NoData
            }
        }
        _ => ReplyQuality::Error,
    }
}

struct Race {
    cancel: CancellationToken,
    end: Instant,
    permit: Arc<()>,
}

struct Lookup {
    key: QueryKey,
    resolver: Arc<Resolver>,
    caches: Caches,
    network: u64,
    end: Instant,
}

struct Attempt {
    index: usize,
    address: SocketAddr,
    dial: Connector,
    network: u64,
    end: Instant,
}

fn split_deadline(end: Instant, count: usize) -> io::Result<Instant> {
    if count == 1 {
        return Ok(end);
    }
    let now = Instant::now();
    now.checked_add(end.saturating_duration_since(now) / count as u32)
        .ok_or_else(|| io::Error::other("invalid DNS budget"))
}
