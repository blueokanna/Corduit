//! Per-association classification. Only a verified client Initial can supply a name.
use crate::common::lru::LruCache;
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::flow::ObservedProtocol;
use crate::flow::sniff::initial::{self, varint};
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};
mod flight;
use flight::Pending;

/// Owned by one association or ordered receive queue. Short headers alone
/// cannot identify a connection. Remember only validated long-header flows.
pub(crate) struct DatagramProtocols<K>(LruCache<K, Entry>, Duration);

struct Entry {
    seen: Instant,
    connections: Vec<Connection>,
}

// A client can reuse a UDP tuple for independent connections. The client
// chooses its first DCID. The server's Initial supplies the next one.
struct Connection {
    v2: bool,
    dcid: Box<[u8]>,
    scid: Box<[u8]>,
    policy: Weak<super::SniffPolicy>,
    network: u64,
    last: Instant,
    name: Option<Arc<QuicName>>,
    pending: Option<Pending>,
}

struct QuicName {
    retired: AtomicBool,
    policy: Weak<super::SniffPolicy>,
    network: u64,
    v2: bool,
    original: Box<[u8]>,
    client: Box<[u8]>,
    server: OnceLock<Box<[u8]>>,
    target: TargetAddr,
    replace: bool,
    reply: parking_lot::Mutex<Option<(Weak<UdpReplySink>, Arc<UdpReplySink>)>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            name.retired.store(true, Ordering::Release);
        }
    }
}

struct Buffered {
    packets: Vec<Box<[u8]>>,
    policy: Weak<super::SniffPolicy>,
    network: u64,
}

#[derive(Default)]
pub(crate) struct Datagram {
    pub(super) protocol: Option<ObservedProtocol>,
    name: Option<Arc<QuicName>>,
    deferred: bool,
    earlier: Option<Box<Buffered>>,
}

impl Datagram {
    pub(super) fn hint(&self) -> Option<&str> {
        match &self.name.as_ref()?.target {
            TargetAddr::Domain(name, _) => Some(name),
            _ => None,
        }
    }
    pub(crate) fn replaces(&self) -> bool {
        self.name.as_ref().is_some_and(|n| n.replace)
    }
    pub(crate) fn deferred(&self) -> bool {
        self.deferred
    }
    pub(crate) fn buffered_bytes(&self) -> usize {
        self.earlier
            .iter()
            .flat_map(|b| &b.packets)
            .map(|p| p.len())
            .sum()
    }
    pub(crate) fn can_submit_directly(&self) -> bool {
        self.name.is_none() && self.earlier.is_none() && !self.deferred
    }
    pub(crate) fn ordered(&self) -> bool {
        self.protocol == Some(ObservedProtocol::Quic)
    }
    pub(crate) fn submit(
        &self,
        proxy: &dyn OutboundProxy,
        original: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        mut uploaded: impl FnMut(usize),
    ) -> crate::engine::error::Result<()> {
        if self.deferred {
            return Err(crate::engine::error::Error::protocol(
                "incomplete QUIC Initial",
            ));
        }
        let mut send = |target: &TargetAddr, sink: &Arc<UdpReplySink>| {
            let earlier = self.earlier.iter().flat_map(|b| &b.packets);
            for packet in earlier.map(AsRef::as_ref).chain([data]) {
                if self.name.as_ref().is_some_and(|n| !n.live())
                    || self.earlier.as_ref().is_some_and(|b| {
                        b.policy.strong_count() == 0
                            || b.network != courierust::courierust_net::outbound::generation()
                    })
                {
                    return Err(crate::engine::error::Error::config(
                        "sniffer policy retired",
                    ));
                }
                proxy.udp_submit(target, packet, sink)?;
                uploaded(packet.len());
            }
            Ok(())
        };
        let Some(name) = self.name.as_ref() else {
            return send(original, sink);
        };
        let reply = {
            let mut current = name.reply.lock();
            let owner = Arc::downgrade(sink);
            if current
                .as_ref()
                .is_none_or(|(previous, _)| !previous.ptr_eq(&owner))
            {
                let restore =
                    (name.replace && !sink.needs_ip_reply(original)).then(|| original.clone());
                let weak = Arc::downgrade(name);
                *current = Some((
                    owner,
                    sink.observe_replies(restore, move |bytes| {
                        let Some(name) = weak.upgrade().filter(|n| n.live()) else {
                            return false;
                        };
                        if name.server.get().is_none()
                            && initial::is_initial(bytes)
                            && let Some(h) = initial::header(bytes)
                            && h.v2 == name.v2
                            && h.dcid == &*name.client
                            && initial::server_initial(bytes, &name.original)
                        {
                            let _ = name.server.set(h.scid.into());
                        }
                        true
                    }),
                ));
            }
            current.as_ref().unwrap().1.clone()
        };
        send(if name.replace { &name.target } else { original }, &reply)
    }
}

impl QuicName {
    fn live(&self) -> bool {
        !self.retired.load(Ordering::Acquire)
            && self.policy.strong_count() != 0
            && self.network == courierust::courierust_net::outbound::generation()
    }
}

impl Entry {
    fn classify(
        &mut self,
        packet: &[u8],
        policy: &Arc<super::SniffPolicy>,
        target: &TargetAddr,
        replace: bool,
        idle_timeout: Duration,
        result: &mut Datagram,
    ) {
        use initial::Progress;
        let network = crate::common::socket::transport::begin_dial();
        let current = Arc::downgrade(policy);
        self.connections.retain(|c| {
            c.policy.ptr_eq(&current) && c.network == network && c.last.elapsed() < idle_timeout
        });
        let header = initial::header(packet);
        let mut matches = self
            .connections
            .iter()
            .enumerate()
            .filter_map(|(index, c)| {
                let server = c.name.as_ref().and_then(|n| n.server.get());
                let matches = if let Some(h) = header {
                    h.v2 == c.v2
                        && h.scid == &*c.scid
                        && (h.dcid == &*c.dcid || server.is_some_and(|id| h.dcid == &**id))
                } else {
                    let id = server.unwrap_or(&c.dcid);
                    c.name.is_some()
                        && packet[0] & 0xc0 == 0x40
                        && (!id.is_empty() || self.connections.len() == 1)
                        && packet[1..].starts_with(id)
                };
                matches.then_some(index)
            });
        let matched = matches.next();
        // A truncated or reused ID is insufficient to choose between two flows.
        if matches.next().is_some() {
            return;
        }
        if !initial::is_initial(packet) {
            if let Some(index) = matched {
                let c = &mut self.connections[index];
                c.last = self.seen;
                result.name = c.name.clone();
            }
            return;
        }
        let Some(h) = header else {
            return;
        };
        let mut c = if let Some(index) = matched {
            self.connections.remove(index)
        } else {
            Connection {
                v2: h.v2,
                dcid: h.dcid.into(),
                scid: h.scid.into(),
                network,
                policy: current.clone(),
                last: self.seen,
                name: None,
                pending: None,
            }
        };
        c.last = self.seen;
        let mut flight = c.pending.take().and_then(Pending::take).unwrap_or_default();
        match flight.message.push_client(packet, &c.dcid) {
            None => return,
            Some(Progress::Control) if flight.packets.is_empty() && c.name.is_none() => return,
            Some(Progress::Incomplete | Progress::Control) if c.name.is_none() => {
                result.deferred = true;
                let Some(pending) = Pending::store(flight, packet) else {
                    return;
                };
                c.pending = Some(pending);
            }
            Some(Progress::Complete(host)) => {
                if !flight.packets.is_empty() {
                    result.earlier = Some(Box::new(Buffered {
                        packets: std::mem::take(&mut flight.packets),
                        policy: current.clone(),
                        network,
                    }));
                }
                let Some(host) = host.filter(|s| !policy.skip(s)) else {
                    return;
                };
                let destination = TargetAddr::Domain(host, target.port());
                if let Some(existing) = &c.name {
                    if existing.target != destination {
                        return;
                    }
                } else {
                    c.name = Some(Arc::new(QuicName {
                        retired: AtomicBool::new(false),
                        policy: current,
                        network,
                        v2: h.v2,
                        original: c.dcid.clone(),
                        client: h.scid.into(),
                        server: OnceLock::new(),
                        replace: replace && &destination != target,
                        target: destination,
                        reply: Default::default(),
                    }));
                }
            }
            Some(Progress::Control | Progress::Incomplete) => (),
        }
        result.name = c.name.clone();
        if self.connections.len() >= 4 {
            let oldest = self
                .connections
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| c.last)
                .unwrap()
                .0;
            self.connections.swap_remove(oldest);
        }
        self.connections.push(c);
    }
}

impl<K: Eq + Hash + Clone> DatagramProtocols<K> {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_idle_timeout(Duration::from_secs(u64::from(
            crate::engine::config::default_udp_idle_timeout_secs(),
        )))
    }

    pub(crate) fn with_idle_timeout(timeout: Duration) -> Self {
        Self(LruCache::new(NonZeroUsize::new(128).unwrap()), timeout)
    }

    pub(crate) fn set_idle_timeout(&mut self, timeout: Duration) {
        self.1 = timeout;
    }

    pub(crate) fn inspect_from(
        &mut self,
        router: &super::Router,
        key: &K,
        target: &TargetAddr,
        packet: &[u8],
        peer: std::net::IpAddr,
        flow: Option<crate::flow::tun_bridge::Flow>,
    ) -> Datagram {
        let policy = router.rules.read().sniffer.clone();
        if let Some(policy) = &policy {
            let source = flow.map_or(peer, |f| f.src.ip());
            let destination = flow.map(|f| f.dst.ip()).or_else(|| match target {
                TargetAddr::Ip(addr) => Some(addr.ip()),
                TargetAddr::Domain(..) => None,
            });
            if policy.excludes(source, destination) {
                self.0.pop(key);
                return Datagram::default();
            }
        }
        let protocol = self.observe(key, packet);
        let mut basic = Datagram {
            protocol,
            ..Default::default()
        };
        if protocol != Some(ObservedProtocol::Quic) {
            return basic;
        }
        let Some(policy) = policy else {
            return basic;
        };
        let domain = match target {
            TargetAddr::Domain(name, _) => Some(name.as_str()),
            TargetAddr::Ip(ip) if super::is_local_address(ip.ip().to_canonical()) => {
                return Datagram::default();
            }
            _ => None,
        };
        let automatic = match target {
            TargetAddr::Domain(host, _) => router.should_sniff_name(host),
            TargetAddr::Ip(ip) => router.should_sniff(ip.ip()),
        };
        let auto_udp = {
            let rules = router.rules.read();
            rules.uses_datagram_protocol
                || rules
                    .providers
                    .observations(&router.rule_provider_manager)
                    .datagrams()
        };
        let mapped = flow.is_some() && domain.is_some();
        let Some(replace) = policy
            .select(target.port(), domain, mapped, automatic || auto_udp)
            .quic
        else {
            return Datagram::default();
        };
        let Some(entry) = self.0.get_mut(key) else {
            return basic;
        };
        entry.classify(packet, &policy, target, replace, self.1, &mut basic);
        basic
    }

    pub(crate) fn observe(&mut self, key: &K, packet: &[u8]) -> Option<ObservedProtocol> {
        match *packet.first()? >> 6 {
            0 if stun(packet) => Some(ObservedProtocol::Stun),
            3 if quic_long(packet) => {
                let now = Instant::now();
                if let Some(entry) = self.0.get_mut(key)
                    && entry.seen.elapsed() < self.1
                {
                    entry.seen = now;
                } else {
                    self.0.put(
                        key.clone(),
                        Entry {
                            seen: now,
                            connections: Vec::new(),
                        },
                    );
                }
                Some(ObservedProtocol::Quic)
            }
            1 if packet.len() >= 21 && !self.0.is_empty() => {
                let last = &mut self.0.get_mut(key)?.seen;
                if last.elapsed() >= self.1 {
                    self.0.pop(key);
                    return None;
                }
                *last = Instant::now();
                Some(ObservedProtocol::Quic)
            }
            _ => None,
        }
    }
}

fn stun(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && packet.len().is_multiple_of(4)
        && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len() - 20
}

fn quic_long(packet: &[u8]) -> bool {
    fn parse(packet: &[u8]) -> Option<bool> {
        // RFC 9000 and RFC 9369 use different packet-type assignments.
        let ty = (packet.first()? >> 4) & 3;
        let (initial, retry) = match packet.get(1..5)? {
            [0, 0, 0, 1] => (0, 3),
            [0x6b, 0x33, 0x43, 0xcf] => (1, 0),
            _ => return None,
        };
        if ty == retry || (ty == initial && packet.len() < 1200) {
            return None;
        }
        let mut rest = &packet[5..];
        for _ in 0..2 {
            let len = usize::from(*rest.split_off_first()?);
            if len > 20 {
                return None;
            }
            rest = rest.get(len..)?;
        }
        if ty == initial {
            let token = varint(&mut rest)?;
            rest = rest.get(token..)?;
        }
        let len = varint(&mut rest)?;
        // The packet number and protected payload must fit. A coalesced
        // datagram may carry subsequent packets after this one.
        Some((20..=rest.len()).contains(&len))
    }
    parse(packet).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PEER: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[test]
    fn sniffer_address_exclusions_use_original_tun_endpoints_before_quic_buffering() {
        use crate::engine::{Config, routing::Router};
        use crate::flow::tun_bridge::Flow;
        let profile = Config::import_yaml("sniffer: {enable: true, force-dns-mapping: true, override-destination: true, skip-src-address: ['10.0.0.0/24'], skip-dst-address: ['198.18.0.9']}\nrules: ['MATCH,DIRECT']").unwrap();
        let router =
            Router::new_with_providers(Arc::new(parking_lot::RwLock::new(profile.config)), vec![])
                .unwrap();
        let packet = include_bytes!("../../../tests/rfc9369-client-initial.bin");
        let target = TargetAddr::Domain("mapped.example".into(), 443);
        let mut flows = DatagramProtocols::new();
        for (src, dst, excluded) in [
            ("10.0.0.2:53000", "198.18.0.3:443", true),
            ("10.0.1.2:53000", "198.18.0.9:443", true),
            ("10.0.1.2:53000", "198.18.0.3:443", false),
        ] {
            let flow = Flow {
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                dscp: 0,
            };
            let result = flows.inspect_from(&router, &0, &target, packet, PEER, Some(flow));
            assert_eq!(result.replaces(), !excluded);
            assert_eq!(result.hint(), (!excluded).then_some("example.com"));
            assert_eq!(flows.0.is_empty(), excluded);
        }
    }

    #[test]
    fn sniffer_quic_destination_and_replies_are_flow_scoped_and_revocable() {
        use crate::engine::error::Result;
        use crate::engine::{Config, routing::Router};
        struct Echo;
        impl OutboundProxy for Echo {
            fn connect(&self) -> Result<()> {
                Ok(())
            }
            fn disconnect(&self) -> Result<()> {
                Ok(())
            }
            fn tag(&self) -> &str {
                "echo"
            }
            fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
                unreachable!()
            }
            fn udp_submit(
                &self,
                target: &TargetAddr,
                data: &[u8],
                sink: &Arc<UdpReplySink>,
            ) -> Result<()> {
                assert_eq!(target, &TargetAddr::Domain("example.com".into(), 443));
                sink.deliver(target, data);
                Ok(())
            }
        }
        let config=Config::import_yaml("sniffer: {enable: true, sniff: {QUIC: {ports: [443], override-destination: true}}}\nrules: ['MATCH,DIRECT']").unwrap().config;
        let config = Arc::new(parking_lot::RwLock::new(config));
        let router = Router::new_with_providers(config.clone(), Vec::new()).unwrap();
        let original = TargetAddr::Ip("203.0.113.7:443".parse().unwrap());
        let packet = include_bytes!("../../../tests/rfc9369-client-initial.bin");
        let mut flows = DatagramProtocols::new();
        let (tx, rx) = std::sync::mpsc::channel();
        let sink = UdpReplySink::new(move |source, bytes| {
            tx.send((source.clone(), bytes.to_vec())).unwrap()
        });
        let seen = flows.inspect_from(&router, &1, &original, packet, PEER, None);
        assert!(seen.replaces());
        seen.submit(&Echo, &original, packet, &sink, |_| {})
            .unwrap();
        assert_eq!(rx.try_recv().unwrap(), (original.clone(), packet.to_vec()));
        let mut short = [0x40; 25];
        assert!(
            !flows
                .inspect_from(&router, &1, &original, &short, PEER, None)
                .replaces()
        );
        short[1..9].copy_from_slice(initial::header(packet).unwrap().dcid);
        let next = flows.inspect_from(&router, &1, &original, &short, PEER, None);
        assert!(next.replaces());
        let old_reply = seen
            .name
            .as_ref()
            .unwrap()
            .reply
            .lock()
            .as_ref()
            .unwrap()
            .1
            .clone();
        assert!(
            !flows
                .inspect_from(&router, &2, &original, &short, PEER, None)
                .replaces()
        );
        assert!(
            !flows
                .inspect_from(
                    &router,
                    &3,
                    &TargetAddr::Ip("127.0.0.1:443".parse().unwrap()),
                    packet,
                    PEER,
                    None
                )
                .replaces()
        );
        let mut corrupt = *packet;
        corrupt[1100] ^= 1;
        assert!(
            !flows
                .inspect_from(&router, &1, &original, &corrupt, PEER, None)
                .replaces()
        );
        assert!(
            flows
                .inspect_from(&router, &1, &original, &short, PEER, None)
                .hint()
                .is_none()
        );
        old_reply.deliver(&original, b"late");
        assert!(rx.try_recv().is_err());
        assert!(
            next.submit(&Echo, &original, &short, &sink, |_| {})
                .is_err()
        );
        let next = flows.inspect_from(&router, &1, &original, packet, PEER, None);
        assert!(next.replaces());
        config.write().general.sniffer.as_mut().unwrap().enable = Some(false);
        router.reload().unwrap();
        assert!(
            next.submit(&Echo, &original, &short, &sink, |_| {})
                .is_err()
        );
        assert!(
            flows
                .inspect_from(&router, &1, &original, packet, PEER, None)
                .protocol
                .is_none()
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn sniffer_quic_reuses_initial_context_after_server_changes_id() {
        use crate::engine::{Config, error::Result, routing::Router};
        use initial::tests::{fragment, packet};
        struct Server(Vec<u8>);
        impl OutboundProxy for Server {
            fn connect(&self) -> Result<()> {
                Ok(())
            }
            fn disconnect(&self) -> Result<()> {
                Ok(())
            }
            fn tag(&self) -> &str {
                "server"
            }
            fn test_http_latency(&self, _: &str, _: Duration) -> Result<Duration> {
                unreachable!()
            }
            fn udp_submit(
                &self,
                target: &TargetAddr,
                data: &[u8],
                sink: &Arc<UdpReplySink>,
            ) -> Result<()> {
                if data == b"fail" {
                    return Err(crate::engine::error::Error::network("queue full"));
                }
                assert_eq!(target, &TargetAddr::Domain("edge.example".into(), 443));
                let mut damaged = self.0.clone();
                damaged[16] ^= 1;
                sink.deliver(target, &damaged);
                sink.deliver(target, &self.0);
                Ok(())
            }
        }
        let cfg = Config::import_yaml(
            "sniffer: {enable: true, override-destination: true}\nrules: ['MATCH,DIRECT']",
        )
        .unwrap()
        .config;
        let router =
            Router::new_with_providers(Arc::new(parking_lot::RwLock::new(cfg)), vec![]).unwrap();
        let target = TargetAddr::Ip("203.0.113.7:443".parse().unwrap());
        let hello = crate::flow::sniff::tests::client_hello(b"edge.example");
        for v2 in [false, true] {
            for server in [&[][..], &[3; 4], &[4; 16]] {
                let mut flows = DatagramProtocols::new();
                let mut inspect =
                    |p: &[u8]| flows.inspect_from(&router, &0, &target, p, PEER, None);
                let first = fragment(v2, 1, 2, 0, 0, &hello[..26]);
                let second = fragment(v2, 1, 2, 1, 26, &hello[26..]);
                assert!(inspect(&first).deferred());
                let named = inspect(&second);
                let reply = Server(packet(
                    v2,
                    &[2; 8],
                    server,
                    &[1; 8],
                    true,
                    0,
                    vec![2, 1, 0, 0, 0],
                ));
                let sink = UdpReplySink::new(|_, _| {});
                let mut uploaded = 0;
                assert!(
                    named
                        .submit(&reply, &target, b"fail", &sink, |n| uploaded += n)
                        .is_err()
                );
                assert_eq!(uploaded, first.len());
                let ack = packet(v2, server, &[2; 8], &[1; 8], false, 2, vec![2, 0, 0, 0, 0]);
                assert!(inspect(&ack).replaces());
                let mut handshake = ack.clone();
                handshake[0] = if v2 { 0xf0 } else { 0xe0 };
                // Handshake has no Initial token length. Leaving it in place
                // advertises an empty protected packet, which must be rejected.
                assert!(!inspect(&handshake).replaces());
                handshake.remove(7 + server.len() + 8);
                assert!(inspect(&handshake).replaces());
                let mut short = vec![0x40];
                short.extend(server);
                short.resize(40, 0);
                assert!(inspect(&short).replaces());
                if server.is_empty() {
                    assert!(inspect(&fragment(v2, 3, 4, 0, 0, &hello)).replaces());
                    assert!(!inspect(&short).replaces());
                }
            }
        }
    }

    #[test]
    fn sniffer_quic_skipped_or_missing_names_preserve_the_flight_and_conflicts_discard_it() {
        use crate::engine::{Config, routing::Router};
        use initial::tests::fragment;
        let cfg = Config::import_yaml(
            "sniffer: {enable: true, override-destination: true, skip-domain: ['+.skip.example']}\nrules: ['MATCH,DIRECT']",
        ).unwrap().config;
        let router =
            Router::new_with_providers(Arc::new(parking_lot::RwLock::new(cfg)), vec![]).unwrap();
        let target = TargetAddr::Ip("203.0.113.7:443".parse().unwrap());
        let skipped = crate::flow::sniff::tests::client_hello(b"edge.skip.example");
        let mut unnamed = skipped.clone();
        // Use a private extension in place of server_name with the same length.
        unnamed[47..49].copy_from_slice(&0xff01u16.to_be_bytes());
        for v2 in [false, true] {
            for hello in [&skipped, &unnamed] {
                let mut flows = DatagramProtocols::new();
                let mut inspect =
                    |packet: &[u8]| flows.inspect_from(&router, &0, &target, packet, PEER, None);
                let head = fragment(v2, 1, 2, 0, 0, &hello[..30]);
                let tail = fragment(v2, 1, 2, 1, 30, &hello[30..]);
                assert!(inspect(&head).deferred());
                let ready = inspect(&tail);
                assert!(!ready.deferred() && !ready.replaces() && ready.hint().is_none());
                assert_eq!(ready.buffered_bytes(), head.len());
                assert!(!ready.can_submit_directly());
                assert!(inspect(&head).deferred());
                let conflict = inspect(&fragment(v2, 1, 2, 2, 0, &[0xff]));
                assert_eq!(conflict.buffered_bytes(), 0);
                assert!(conflict.hint().is_none());
                assert!(inspect(&tail).deferred());
            }
        }
    }

    #[test]
    fn sniffer_quic_flights_do_not_mix_versions_ids_or_reloads() {
        use crate::engine::{Config, routing::Router};
        use initial::tests::fragment;
        let config = Config::import_yaml(
            "sniffer: {enable: true, override-destination: true}\nrules: ['MATCH,DIRECT']",
        )
        .unwrap()
        .config;
        let config = Arc::new(parking_lot::RwLock::new(config));
        let router = Router::new_with_providers(config, vec![]).unwrap();
        let target = TargetAddr::Ip("203.0.113.7:443".parse().unwrap());
        let mut flows = DatagramProtocols::new();
        let hello = crate::flow::sniff::tests::client_hello(b"edge.example");
        let head = fragment(false, 7, 8, 0, 0, &hello[..28]);
        let tail = fragment(false, 7, 8, 1, 28, &hello[28..]);
        let mut inspect = |p: &[u8]| flows.inspect_from(&router, &0, &target, p, PEER, None);
        for p in [
            &head,
            &fragment(false, 7, 9, 1, 28, &hello[28..]),
            &fragment(false, 6, 8, 1, 28, &hello[28..]),
            &fragment(true, 7, 8, 1, 28, &hello[28..]),
        ] {
            assert!(inspect(p).deferred());
        }
        let routed = inspect(&tail);
        assert_eq!(routed.hint(), Some("edge.example"));
        assert_eq!(routed.buffered_bytes(), head.len());
        assert_eq!(&*routed.earlier.as_ref().unwrap().packets[0], &head);
        assert!(routed.replaces());
        let mut short = [0x40; 28];
        short[1..9].fill(7);
        assert!(inspect(&short).replaces());
        let other = fragment(false, 6, 8, 2, 0, &hello[..28]);
        router.reload().unwrap();
        assert!(inspect(&other).deferred());
        assert!(!inspect(&short).replaces());
        assert!(inspect(&tail).deferred());
        assert!(inspect(&head).replaces());
    }

    #[test]
    fn client_headers_are_bounded_and_scoped_to_the_flow() {
        let mut flows = DatagramProtocols::new();
        let short = [0x40; 30];
        for prefix in [[0xc0, 0, 0, 0, 1], [0xd0, 0x6b, 0x33, 0x43, 0xcf]] {
            let mut packet = prefix.to_vec();
            packet.extend([8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e]);
            packet.resize(1200, 0);
            for n in 0..1200 {
                assert_eq!(flows.observe(&0, &packet[..n]), None);
            }
            assert_eq!(flows.observe(&1, &packet), Some(ObservedProtocol::Quic));
            assert_eq!(flows.observe(&1, &short), Some(ObservedProtocol::Quic));
            assert_eq!(flows.observe(&2, &short), None);
            flows.0.get_mut(&1).unwrap().seen -= Duration::from_secs(91);
            assert_eq!(flows.observe(&1, &short), None);
            packet[16] = 0x7f;
            assert_eq!(flows.observe(&1, &packet), None);
            packet[5] = 21;
            assert_eq!(flows.observe(&1, &packet), None);
        }
        let mut stun = [0u8; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(flows.observe(&1, &stun), Some(ObservedProtocol::Stun));
        stun[3] = 4;
        assert_eq!(flows.observe(&1, &stun), None);
    }
}
