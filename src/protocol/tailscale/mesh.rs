//! Private roster discovery. Kademlia buckets contain only endpoints which
//! passed a return-path check. A received contact is always just a candidate.
use super::{key, nacl_box};
use crate::crypto::{hash::Sha256, mac::Hmac};
use alloc::{collections::BTreeMap, vec::Vec};
use core::net::{Ipv6Addr, SocketAddr};

pub type Node = [u8; 32];
const K: usize = 8;
const PREFIX: &[u8; 4] = b"CM\x02\0";
const RECORD: usize = 50;
const HEADER: usize = 126;

/// Private signalling over the authenticated roster. The transaction, target,
/// hop count and message type are inside the sealed payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Find,
    Found,
    Gossip,
    Flood,
    Connect,
    Accept,
    Sync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signal {
    pub kind: Kind,
    pub target: Node,
    pub id: u64,
    pub hops: u8,
}

impl Signal {
    pub fn new(kind: Kind, target: Node, id: u64) -> Self {
        Self {
            kind,
            target,
            id,
            hops: 0,
        }
    }
}

/// Only already checked neighbours can receive the next round. A reply may
/// suggest a closer device, which has to pass ICE before becoming eligible.
pub struct Lookup {
    pub target: Node,
    pub id: u64,
    until: u64,
    next: u64,
    queried: Vec<Node>,
    answered: u16,
}

impl Lookup {
    pub fn new(target: Node, id: u64, now_ms: u64) -> Self {
        Self {
            target,
            id,
            until: now_ms.saturating_add(9000),
            next: now_ms,
            queried: Vec::new(),
            answered: 0,
        }
    }
    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.until || self.queried.len() >= 12 && now_ms >= self.next
    }
    /// Each queried neighbour can contribute one answer for this lookup.
    pub fn accept(&mut self, from: &Node, s: Signal, now_ms: u64) -> bool {
        if self.expired(now_ms)
            || s.kind != Kind::Found
            || s.target != self.target
            || s.id != self.id
        {
            return false;
        }
        let Some(index) = self.queried.iter().position(|node| node == from) else {
            return false;
        };
        let bit = 1 << index;
        let fresh = self.answered & bit == 0;
        self.answered |= bit;
        fresh
    }
    pub fn advance(&mut self, directory: &Directory, now_ms: u64) -> Vec<Node> {
        if self.expired(now_ms) || now_ms < self.next {
            return Vec::new();
        }
        self.next = now_ms.saturating_add(1000);
        // Filter before ranking. Otherwise the same eight contacts can hide
        // every further candidate, even with query budget remaining.
        let mut out = Vec::with_capacity(3);
        for contact in directory
            .ranked(&self.target, now_ms / 1000, |node| {
                node != &self.target && !self.queried.contains(node)
            })
            .take(3.min(12 - self.queried.len()))
        {
            out.push(contact.node);
        }
        self.queried.extend_from_slice(&out);
        out
    }
}

/// DCUtR timing for a relayed private session. One peer sends CONNECT, the
/// other waits for SYNC. The initiator waits half the measured round trip.
#[derive(Default)]
pub struct Upgrade {
    exchange: Option<(u64, u64, bool)>,
    punch: Option<(u64, SocketAddr)>,
    alternate: Option<SocketAddr>,
    cooldown: u64,
}

impl Upgrade {
    const TIMEOUT: u64 = 5000;
    pub(crate) const PROBE_INTERVAL_MS: u64 = 750;

    pub fn start(&mut self, now: u64, id: u64) -> bool {
        self.start_or_retry(now, id, false)
    }

    /// A different relay can be tried once the unanswered exchange expires.
    /// A completed exchange still observes the full interval between probes.
    pub(crate) fn start_or_retry(&mut self, now: u64, id: u64, alternate: bool) -> bool {
        let timed_out = matches!(self.exchange, Some((_, sent, true))
            if now.saturating_sub(sent) > Self::TIMEOUT);
        if now < self.cooldown && !(alternate && timed_out) {
            return false;
        }
        self.cooldown = now.saturating_add(15000);
        self.exchange = Some((id, now, true));
        true
    }
    pub fn accept(&mut self, now: u64, id: u64) -> bool {
        if now < self.cooldown {
            return false;
        }
        self.cooldown = now.saturating_add(Self::TIMEOUT);
        self.exchange = Some((id, now, false));
        true
    }
    pub fn sync(&mut self, now: u64, id: u64, initiator: bool, endpoint: SocketAddr) -> bool {
        self.sync_pair(now, id, initiator, endpoint, None)
    }

    /// Schedule at most one check per family. The socket driver drops the
    /// second check if the first address has already passed ICE.
    pub(crate) fn sync_pair(
        &mut self,
        now: u64,
        id: u64,
        initiator: bool,
        endpoint: SocketAddr,
        alternate: Option<SocketAddr>,
    ) -> bool {
        let Some((expected, start, local)) = self.exchange else {
            return false;
        };
        let elapsed = now.saturating_sub(start);
        if local != initiator || id != expected || elapsed > Self::TIMEOUT {
            return false;
        }
        self.exchange = None;
        self.punch = Some((
            now.saturating_add(if local { elapsed / 2 } else { 0 }),
            endpoint,
        ));
        self.alternate = alternate.filter(|addr| addr.is_ipv6() != endpoint.is_ipv6());
        true
    }
    pub fn due(&mut self, now: u64) -> Option<SocketAddr> {
        let (at, endpoint) = self.punch?;
        if now < at {
            return None;
        }
        let timely = now - at <= 1000;
        self.punch = self
            .alternate
            .take()
            .filter(|_| timely)
            .map(|addr| (now.saturating_add(Self::PROBE_INTERVAL_MS), addr));
        timely.then_some(endpoint)
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.punch.map(|(at, _)| at)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    pub node: Node,
    pub endpoint: SocketAddr,
}

pub struct Directory {
    local: Node,
    buckets: BTreeMap<u8, Vec<(Contact, u64)>>,
}

fn distance(a: &Node, b: &Node) -> Node {
    core::array::from_fn(|i| a[i] ^ b[i])
}

impl Directory {
    pub fn new(local: Node) -> Self {
        Self {
            local,
            buckets: BTreeMap::new(),
        }
    }

    pub fn verified(&mut self, contact: Contact, now: u64) {
        let xor = distance(&self.local, &contact.node);
        let Some(first) = xor.iter().position(|v| *v != 0) else {
            return;
        };
        let bit = first as u8 * 8 + xor[first].leading_zeros() as u8;
        let bucket = self.buckets.entry(bit).or_default();
        bucket.retain(|(c, t)| c.node != contact.node && now.saturating_sub(*t) < 45);
        if bucket.len() < K {
            bucket.push((contact, now));
        }
    }

    /// A lookup needs at most K sorted records regardless of the roster size.
    pub fn nearest(&self, want: &Node, exclude: &Node, now: u64) -> Vec<Contact> {
        self.ranked(want, now, |node| node != exclude).collect()
    }

    fn ranked(
        &self,
        want: &Node,
        now: u64,
        include: impl Fn(&Node) -> bool,
    ) -> impl Iterator<Item = Contact> {
        // Keep the sorted keys on the stack. Compare the XOR distance just
        // once per contact, even when searching a full bucket.
        let mut best = [None; K];
        let mut len = 0;
        for &(c, t) in self.buckets.values().flatten() {
            if now.saturating_sub(t) >= 45 || !include(&c.node) {
                continue;
            }
            let d = distance(want, &c.node);
            let i = best[..len]
                .partition_point(|entry: &Option<(Node, Contact)>| entry.as_ref().unwrap().0 < d);
            if i < K {
                best.copy_within(i..len.min(K - 1), i + 1);
                best[i] = Some((d, c));
                len = (len + 1).min(K);
            }
        }
        best.into_iter().flatten().map(|(_, contact)| contact)
    }
}

/// Separate directional credentials for connectivity checks and contact lists.
pub struct Credentials {
    pub ice: [u8; 32],
    gossip: [u8; 32],
}
impl Drop for Credentials {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.ice);
        crate::crypto::util::zeroize(&mut self.gossip);
    }
}
impl Credentials {
    pub fn new(secret: &Node, source: &Node, destination: &Node) -> Self {
        let derive = |label: &[u8]| {
            let mut h = Hmac::<Sha256>::new(secret);
            h.update(label);
            h.update(source);
            h.update(destination);
            let mut out = [0; 32];
            h.finalize_into(&mut out);
            out
        };
        Self {
            ice: derive(b"Corduit mesh ICE v1"),
            gossip: derive(b"Corduit mesh contacts v1"),
        }
    }

    /// Nonces must be fresh and unpredictable. The caller enforces per-sender
    /// monotonic sequence numbers and admits only keys from its local roster.
    pub fn seal(
        &self,
        source: Node,
        nonce: [u8; 24],
        sequence: u64,
        signal: Signal,
        contacts: &[Contact],
    ) -> Vec<u8> {
        let mut plain = Vec::with_capacity(50 + RECORD * contacts.len().min(K));
        plain.extend(sequence.to_be_bytes());
        plain.extend(signal.target);
        plain.push(signal.kind as u8);
        plain.push(signal.hops);
        plain.extend(signal.id.to_be_bytes());
        for c in contacts.iter().take(K) {
            plain.extend(c.node);
            let ip = match c.endpoint.ip() {
                core::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                core::net::IpAddr::V6(ip) => ip,
            };
            plain.extend(ip.octets());
            plain.extend(c.endpoint.port().to_be_bytes());
        }
        let mut wire = Vec::with_capacity(76 + plain.len());
        wire.extend(PREFIX);
        wire.extend(source);
        wire.extend(nonce);
        wire.extend(nacl_box::seal_precomputed(&self.gossip, &nonce, &plain));
        wire
    }

    pub fn open(&self, wire: &[u8], last: u64) -> Option<(u64, Signal, Vec<Contact>)> {
        sender(wire)?;
        let plain =
            nacl_box::open_precomputed(&self.gossip, wire[36..60].try_into().ok()?, &wire[60..])?;
        let sequence = u64::from_be_bytes(plain[..8].try_into().ok()?);
        if sequence <= last {
            return None;
        }
        let target = plain[8..40].try_into().ok()?;
        let kind = match plain[40] {
            0 => Kind::Find,
            1 => Kind::Found,
            2 => Kind::Gossip,
            3 => Kind::Flood,
            4 => Kind::Connect,
            5 => Kind::Accept,
            6 => Kind::Sync,
            _ => return None,
        };
        let hops = plain[41];
        if hops > 2 || (kind != Kind::Flood && hops != 0) {
            return None;
        }
        let id = u64::from_be_bytes(plain[42..50].try_into().ok()?);
        let mut out = Vec::with_capacity((plain.len() - 50) / RECORD);
        for r in plain[50..].as_chunks::<RECORD>().0 {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&r[32..48]).ok()?);
            let endpoint = SocketAddr::new(
                core::net::IpAddr::V6(ip).to_canonical(),
                u16::from_be_bytes([r[48], r[49]]),
            );
            out.push(Contact {
                node: r[..32].try_into().ok()?,
                endpoint,
            });
        }
        Some((
            sequence,
            Signal {
                kind,
                target,
                id,
                hops,
            },
            out,
        ))
    }
}

pub fn sender(wire: &[u8]) -> Option<Node> {
    let len = wire.len().checked_sub(HEADER)?;
    if len > K * RECORD || !len.is_multiple_of(RECORD) || !wire.starts_with(PREFIX) {
        return None;
    }
    wire[4..36].try_into().ok()
}

pub fn username(source: &Node, destination: &Node) -> [u8; 33] {
    let mut user = [b':'; 33];
    for (part, key) in [(0, destination), (17, source)] {
        let hex = key::format_node_public(key);
        user[part..part + 16].copy_from_slice(&hex.as_bytes()[8..24]);
    }
    user
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mesh_xor_lookup_is_bounded_and_credentials_are_directional() {
        let mut d = Directory::new([0; 32]);
        for i in 1..60 {
            d.verified(
                Contact {
                    node: [i; 32],
                    endpoint: "[2001:db8::1]:1234".parse().unwrap(),
                },
                1,
            );
        }
        let nearest = d.nearest(&[3; 32], &[1; 32], 10);
        assert_eq!(nearest[0].node, [3; 32]);
        assert_eq!(nearest.len(), K);
        assert!(d.nearest(&[3; 32], &[1; 32], 46).is_empty());
        let a = Credentials::new(&[9; 32], &[1; 32], &[2; 32]);
        let b = Credentials::new(&[9; 32], &[2; 32], &[1; 32]);
        let wire = a.seal(
            [1; 32],
            [2; 24],
            5,
            Signal::new(Kind::Find, [3; 32], 8),
            &nearest,
        );
        assert_eq!(a.open(&wire, 4).unwrap().2, nearest);
        assert!(a.open(&wire, 5).is_none() && b.open(&wire, 0).is_none());
        for i in 0..wire.len() {
            assert!(a.open(&wire[..i], 0).is_none());
        }
    }

    #[test]
    fn mesh_lookup_only_queries_verified_closer_contacts_and_expires() {
        let mut directory = Directory::new([0; 32]);
        let contact = |id| Contact {
            node: [id; 32],
            endpoint: "[2001:db8::1]:3478".parse().unwrap(),
        };
        directory.verified(contact(100), 0);
        let mut lookup = Lookup::new([3; 32], 111, 0);
        assert_eq!(lookup.advance(&directory, 0), [[100; 32]]);
        let found = Signal::new(Kind::Found, [3; 32], 111);
        assert!(!lookup.accept(&[100; 32], Signal::new(Kind::Found, [3; 32], 112), 100));
        assert!(lookup.accept(&[100; 32], found, 100));
        assert!(!lookup.accept(&[100; 32], found, 101));
        assert!(!lookup.accept(&[80; 32], found, 100));
        directory.verified(contact(4), 1);
        assert_eq!(lookup.advance(&directory, 1000), [[4; 32]]);
        assert!(lookup.advance(&directory, 2000).is_empty());
        assert!(lookup.expired(9000));
        assert!(!lookup.accept(&[4; 32], found, 9000));
    }

    #[test]
    fn mesh_lookup_visits_twelve_distinct_neighbours_across_buckets() {
        let mut directory = Directory::new([0; 32]);
        for i in 1..=15 {
            directory.verified(
                Contact {
                    node: [i; 32],
                    endpoint: "192.0.2.1:5000".parse().unwrap(),
                },
                0,
            );
        }
        let mut q = Lookup::new([16; 32], 3, 0);
        for round in 0..4 {
            let expected = (1..=3).map(|i| [round * 3 + i; 32]).collect::<Vec<_>>();
            assert_eq!(q.advance(&directory, u64::from(round) * 1000), expected);
        }
        assert!(q.expired(4000));
        assert!(q.advance(&directory, 4000).is_empty());
    }

    #[test]
    fn mesh_upgrade_bounds_dual_stack_probes_and_discards_expired_pairs() {
        let mut a = Upgrade::default();
        let v4 = "192.0.2.1:5555".parse().unwrap();
        let v6 = "[2001:db8::1]:6666".parse().unwrap();
        assert!(a.start(100, 1));
        assert!(a.sync_pair(140, 1, true, v4, Some(v6)));
        assert_eq!(a.due(159), None);
        assert_eq!(a.due(160), Some(v4));
        assert_eq!(a.deadline_ms(), Some(910));
        assert_eq!(a.due(909), None);
        assert_eq!(a.due(910), Some(v6));
        assert_eq!(a.deadline_ms(), None);
        assert!(a.accept(20000, 2));
        assert!(a.sync_pair(20100, 2, false, v6, Some(v4)));
        assert_eq!(a.due(21101), None);
        assert_eq!(a.deadline_ms(), None);
        assert!(a.accept(30000, 3));
        assert!(a.sync_pair(30010, 3, false, v4, Some(v4)));
        assert_eq!(a.due(30010), Some(v4));
        assert_eq!(a.deadline_ms(), None);
    }

    #[test]
    fn mesh_upgrade_only_retries_an_unanswered_request_on_an_alternate() {
        let mut a = Upgrade::default();
        let addr = "192.0.2.1:5555".parse().unwrap();
        assert!(a.start(100, 1));
        assert!(!a.start_or_retry(5100, 2, true));
        assert!(!a.start(5101, 2));
        assert!(a.start_or_retry(5101, 2, true));
        assert!(!a.sync(5120, 1, true, addr));
        assert!(a.sync(5120, 2, true, addr));
        assert!(!a.start_or_retry(11000, 3, true));
        assert!(a.start(20101, 4));
    }

    #[test]
    fn mesh_upgrade_uses_one_matching_sync_and_half_the_measured_rtt() {
        let (mut a, mut b) = (Upgrade::default(), Upgrade::default());
        let addr = "192.0.2.1:5555".parse().unwrap();
        assert!(a.start(100, 9) && b.accept(120, 9));
        assert!(!a.sync(140, 8, true, addr) && !a.sync(140, 9, false, addr));
        assert!(a.sync(140, 9, true, addr) && b.sync(160, 9, false, addr));
        assert!(a.due(159).is_none());
        assert_eq!((a.due(160), b.due(160)), (Some(addr), Some(addr)));
        assert!(!a.sync(161, 9, true, addr) && !a.start(162, 11));
        assert!(a.start(20000, 20));
        assert!(!a.sync(26000, 20, true, addr));
    }
}
