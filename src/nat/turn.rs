//! TURN over UDP with long-term credentials, Send/Data indications, and
//! bounded permissions. All times are monotonic milliseconds from the host.
//! One instance owns one server five-tuple. The caller filters server source
//! addresses and supplies fresh random transaction IDs for new requests.
use super::ice::{authenticated, field, value};
use super::stun::{self, Attribute, Message, MessageClass, Method, TransactionId};
use crate::crypto::{digest::Digest, hash::Md5};
use alloc::{vec, vec::Vec};
use core::net::SocketAddr;

const ALLOCATE: u16 = 3;
const REFRESH: u16 = 4;
const SEND: u16 = 6;
const DATA: u16 = 7;
const PERMIT: u16 = 8;
const USER: u16 = 6;
const LIFETIME: u16 = 0x0d;
const PEER: u16 = 0x12;
const PAYLOAD: u16 = 0x13;
const REALM: u16 = 0x14;
const NONCE: u16 = 0x15;
const RELAY: u16 = 0x16;
const FAMILY: u16 = 0x17;
const TRANSPORT: u16 = 0x19;
const MAX_DATA: usize = 65400;
const FIELDS: &[u16] = &[
    USER, LIFETIME, PEER, PAYLOAD, REALM, NONCE, RELAY, FAMILY, TRANSPORT, 0x8022,
];

fn address(kind: u16, addr: SocketAddr, id: &TransactionId) -> Attribute {
    let mut bytes = Vec::with_capacity(24);
    stun::encode_address_attribute(&mut bytes, kind, addr, Some(id));
    field(kind, &bytes[4..])
}

fn endpoint(m: &Message, kind: u16) -> Option<SocketAddr> {
    let bytes = value(m, kind)?;
    let addr = stun::decode_address(bytes, Some(&m.transaction_id)).ok()?;
    (addr.port() != 0
        && !addr.ip().is_unspecified()
        && !addr.ip().is_multicast()
        && !matches!(addr.ip().to_canonical(), core::net::IpAddr::V4(ip) if ip.is_broadcast())
        && bytes.len() == if addr.is_ipv4() { 8 } else { 20 })
    .then_some(addr)
}

struct Auth {
    realm: Vec<u8>,
    nonce: Vec<u8>,
    key: [u8; 16],
}

impl Drop for Auth {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.key);
    }
}

struct Request {
    id: TransactionId,
    kind: u16,
    wire: Vec<u8>,
    retry: u8,
    next: u64,
}

/// A single allocation for a bounded, operator-selected list of endpoints.
/// Credentials use the interoperable ASCII subset of the long-term profile.
pub struct Allocation {
    username: Vec<u8>,
    password: Vec<u8>,
    peers: Vec<SocketAddr>,
    auth: Option<Auth>,
    relay: Option<SocketAddr>,
    expires: u64,
    refresh: u64,
    permissions: u64,
    next: u64,
    pending: Option<Request>,
    challenges: u8,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        crate::crypto::util::zeroize(&mut self.password);
    }
}

impl Allocation {
    pub fn new(username: &str, password: &str, peers: &[SocketAddr]) -> Option<Self> {
        let valid =
            |v: &str| (1..=256).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic());
        if !valid(username)
            || !valid(password)
            || username.contains(':')
            || !(1..=32).contains(&peers.len()) || peers.iter().any(|p| {
            p.is_ipv4() != peers[0].is_ipv4()
                || p.port() == 0
                || p.ip().is_unspecified()
                || p.ip().is_multicast()
                || matches!(p.ip().to_canonical(), core::net::IpAddr::V4(ip) if ip.is_broadcast())
        }) {
            return None;
        }
        Some(Self {
            username: username.as_bytes().to_vec(),
            password: password.as_bytes().to_vec(),
            peers: peers.to_vec(),
            auth: None,
            relay: None,
            expires: 0,
            refresh: 0,
            permissions: 0,
            next: 0,
            pending: None,
            challenges: 0,
        })
    }

    pub fn relayed(&self, now: u64) -> Option<SocketAddr> {
        self.relay.filter(|_| now < self.expires)
    }

    pub fn ready(&self, now: u64) -> bool {
        self.relayed(now).is_some() && self.permissions > now
    }

    fn build(&self, kind: u16, id: TransactionId, release: bool) -> Vec<u8> {
        let mut m = Message::binding_request(id);
        m.method = Method::Other(kind);
        match kind {
            ALLOCATE => {
                m.attributes.push(field(TRANSPORT, &[17, 0, 0, 0]));
                if self.peers[0].is_ipv6() {
                    m.attributes.push(field(FAMILY, &[2, 0, 0, 0]));
                }
            }
            REFRESH => m.attributes.push(field(
                LIFETIME,
                &(if release { 0u32 } else { 600u32 }).to_be_bytes(),
            )),
            PERMIT => {
                for (i, peer) in self.peers.iter().enumerate() {
                    if !self.peers[..i].iter().any(|prev| prev.ip() == peer.ip()) {
                        m.attributes.push(address(PEER, *peer, &id));
                    }
                }
            }
            _ => unreachable!(),
        }
        if let Some(auth) = &self.auth {
            m.attributes.push(field(USER, &self.username));
            m.attributes.push(field(REALM, &auth.realm));
            m.attributes.push(field(NONCE, &auth.nonce));
            m.encode(Some(&auth.key))
        } else {
            m.encode(None)
        }
    }

    /// A lost response retransmits the identical transaction. Repeated failures
    /// are paced and a stale permission can never authorize a new datagram.
    pub fn poll(&mut self, now: u64, random: impl FnOnce() -> TransactionId) -> Option<&[u8]> {
        if self.relay.is_some() && now >= self.expires {
            self.reset(now);
        }
        if let Some(p) = self.pending.as_mut() {
            if now < p.next {
                return None;
            }
            if p.retry >= 5 {
                self.pending = None;
                self.next = now.saturating_add(5000);
                return None;
            }
            p.retry += 1;
            p.next = now.saturating_add((500 << p.retry).min(8000));
        } else {
            if now < self.next {
                return None;
            }
            let kind = if self.relay.is_none() {
                ALLOCATE
            } else if now >= self.refresh {
                REFRESH
            } else if now.saturating_add(60000) >= self.permissions {
                PERMIT
            } else {
                return None;
            };
            let id = random();
            self.pending = Some(Request {
                id,
                kind,
                wire: self.build(kind, id, false),
                retry: 0,
                next: now.saturating_add(500),
            });
        }
        self.pending.as_ref().map(|p| p.wire.as_slice())
    }

    fn reset(&mut self, next: u64) {
        self.auth = None;
        self.relay = None;
        self.expires = 0;
        self.refresh = 0;
        self.permissions = 0;
        self.pending = None;
        self.challenges = 0;
        self.next = next;
    }

    /// Deallocate explicitly on orderly shutdown, without waiting for a reply.
    pub fn release(&mut self, now: u64, id: TransactionId) -> Option<Vec<u8>> {
        self.relayed(now)?;
        let wire = self.build(REFRESH, id, true);
        self.reset(now);
        Some(wire)
    }

    pub fn send(
        &self,
        now: u64,
        id: TransactionId,
        to: SocketAddr,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        if !self.ready(now)
            || packet.is_empty()
            || packet.len() > MAX_DATA
            || !self.peers.contains(&to)
        {
            return None;
        }
        let mut m = Message::binding_request(id);
        m.method = Method::Other(SEND);
        m.class = MessageClass::Indication;
        m.attributes = vec![address(PEER, to, &id), field(PAYLOAD, packet)];
        Some(m.encode(None))
    }

    /// An indication is not proof of identity. Feed the extracted datagram into
    /// the authenticated tunnel before using it to affect any path or service.
    pub fn receive(&mut self, now: u64, bytes: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        if !(20..=65507).contains(&bytes.len())
            || u16::from_be_bytes([bytes[2], bytes[3]]) as usize != bytes.len() - 20
        {
            return None;
        }
        let indication = bytes[..2] == [0, 0x17];
        if indication && !self.ready(now) {
            return None;
        }
        // A delayed refresh response must not resurrect a lapsed allocation.
        if self.relay.is_some() && now >= self.expires {
            self.reset(now);
            return None;
        }
        if !indication
            && (bytes.len() > 4096 || self.pending.as_ref().is_none_or(|p| p.id.0 != bytes[8..20]))
        {
            return None;
        }
        let m = Message::decode_fields(bytes, FIELDS, false).ok()?;
        for k in [LIFETIME, RELAY, REALM, NONCE, PEER, PAYLOAD, 9] {
            if m.attributes
                .iter()
                .filter(|a| a.attribute_type() == k)
                .count()
                > 1
            {
                return None;
            }
        }
        if m.class == MessageClass::Indication && m.method == Method::Other(DATA) {
            let from = endpoint(&m, PEER)?;
            if !self.peers.contains(&from) {
                return None;
            }
            let data = m.attributes.into_iter().find_map(|a| match a {
                Attribute::Unknown {
                    attribute_type: PAYLOAD,
                    value,
                } => Some(value),
                _ => None,
            })?;
            return (1..=MAX_DATA).contains(&data.len()).then_some((from, data));
        }
        let pending = self.pending.as_ref()?;
        let kind = pending.kind;
        if m.transaction_id != pending.id || m.method != Method::Other(kind) {
            return None;
        }
        let verified = self
            .auth
            .as_ref()
            .is_some_and(|a| authenticated(bytes, &a.key));
        if m.class == MessageClass::ErrorResponse {
            let (code, _) = m.error_code()?;
            if (code == 401 && self.auth.is_none() && kind == ALLOCATE) || (code == 438 && verified)
            {
                let realm = value(&m, REALM)?;
                let nonce = value(&m, NONCE)?;
                if realm.is_empty()
                    || realm.len() > 127
                    || nonce.is_empty()
                    || nonce.len() > 763
                    || self.auth.as_ref().is_some_and(|a| a.realm != realm)
                {
                    return None;
                }
                if self.challenges >= 3 {
                    self.reset(now.saturating_add(30000));
                    return None;
                }
                let mut digest = Md5::new();
                for piece in [&self.username[..], b":", realm, b":", &self.password] {
                    digest.update(piece);
                }
                self.auth = Some(Auth {
                    realm: realm.to_vec(),
                    nonce: nonce.to_vec(),
                    key: digest.finalize(),
                });
                self.challenges += 1;
                self.pending = None;
                self.next = now;
            } else if verified {
                self.reset(now.saturating_add(5000));
            }
            return None;
        }
        if m.class != MessageClass::SuccessResponse || !verified {
            return None;
        }
        if kind == PERMIT {
            self.permissions = now.saturating_add(300000);
        } else {
            let seconds = u32::from_be_bytes(value(&m, LIFETIME)?.try_into().ok()?);
            if seconds == 0 {
                self.reset(now.saturating_add(5000));
                return None;
            }
            if kind == ALLOCATE {
                let relay = endpoint(&m, RELAY)?;
                if relay.is_ipv4() != self.peers[0].is_ipv4() {
                    return None;
                }
                self.relay = Some(relay);
            }
            let lifetime = u64::from(seconds) * 1000;
            self.expires = now.saturating_add(lifetime);
            self.refresh = now.saturating_add(lifetime / 2);
        }
        self.pending = None;
        self.challenges = 0;
        self.next = now;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> TransactionId {
        TransactionId([n; 12])
    }

    fn request(a: &mut Allocation, now: u64, n: u8, method: u16) -> Message {
        let bytes = a.poll(now, || id(n)).unwrap();
        let m = Message::decode_fields(bytes, FIELDS, false).unwrap();
        assert_eq!(m.transaction_id, id(n));
        assert_eq!(m.method, Method::Other(method));
        assert_eq!(m.class, MessageClass::Request);
        m
    }

    fn response(m: &Message, code: u16, mut attrs: Vec<Attribute>, key: Option<&[u8]>) -> Vec<u8> {
        let mut reply = Message::binding_request(m.transaction_id);
        reply.method = m.method;
        reply.class = if code == 0 {
            MessageClass::SuccessResponse
        } else {
            attrs.push(Attribute::ErrorCode {
                code,
                reason: "error".into(),
            });
            MessageClass::ErrorResponse
        };
        reply.attributes = attrs;
        reply.encode(key)
    }

    fn challenge(m: &Message, code: u16, nonce: &[u8], key: Option<&[u8]>) -> Vec<u8> {
        response(
            m,
            code,
            vec![field(REALM, b"test.invalid"), field(NONCE, nonce)],
            key,
        )
    }

    fn lifetime(seconds: u32) -> Attribute {
        field(LIFETIME, &seconds.to_be_bytes())
    }

    fn allocate(peer: SocketAddr) -> Allocation {
        let mut a = Allocation::new("test", "interoperability", &[peer]).unwrap();
        let first = request(&mut a, 0, 1, ALLOCATE);
        let original = a.pending.as_ref().unwrap().wire.clone();
        assert!(a.poll(499, || panic!()).is_none());
        assert_eq!(a.poll(500, || panic!()).unwrap(), original);
        a.receive(501, &challenge(&first, 401, b"first", None));
        let allocate = request(&mut a, 502, 2, ALLOCATE);
        let key = a.auth.as_ref().unwrap().key;
        assert!(authenticated(&a.pending.as_ref().unwrap().wire, &key));
        assert_eq!(value(&allocate, NONCE), Some(b"first".as_slice()));
        let relay = SocketAddr::new(peer.ip(), 52000);
        let attrs = vec![lifetime(600), address(RELAY, relay, &id(2))];
        for wrong in [None, Some(b"wrong credentials".as_slice())] {
            a.receive(503, &response(&allocate, 0, attrs.clone(), wrong));
            assert!(a.relayed(503).is_none());
        }
        a.receive(504, &response(&allocate, 0, attrs, Some(&key)));
        assert_eq!(a.relayed(504), Some(relay));
        assert!(!a.ready(504));
        let permit = request(&mut a, 505, 3, PERMIT);
        assert_eq!(endpoint(&permit, PEER), Some(peer));
        a.receive(506, &response(&permit, 0, vec![], Some(&key)));
        assert!(a.ready(506));
        a
    }

    #[test]
    fn turn_allocation_refresh_stale_nonce_expiry_and_release() {
        let peer = "192.0.2.5:4444".parse().unwrap();
        let mut a = allocate(peer);
        let key = a.auth.as_ref().unwrap().key;
        assert!(a.poll(240505, || panic!()).is_none());
        let renew = request(&mut a, 240506, 4, PERMIT);
        a.receive(240507, &challenge(&renew, 438, b"new", None));
        assert!(a.pending.is_some());
        a.receive(240508, &challenge(&renew, 438, b"new", Some(&key)));
        let retry = request(&mut a, 240509, 5, PERMIT);
        assert_eq!(value(&retry, NONCE), Some(b"new".as_slice()));
        a.receive(240510, &response(&renew, 0, vec![], Some(&key)));
        assert!(a.pending.is_some());
        a.receive(240511, &response(&retry, 0, vec![], Some(&key)));
        let refresh = request(&mut a, 300504, 6, REFRESH);
        a.receive(
            300505,
            &response(&refresh, 0, vec![lifetime(600)], Some(&key)),
        );
        assert!(a.ready(300506));
        assert_eq!(a.expires, 900505);
        assert!(!a.ready(540511));
        assert!(a.send(540511, id(7), peer, b"expired").is_none());
        let release = a.release(540512, id(8)).unwrap();
        assert!(authenticated(&release, &key));
        let release = Message::decode_fields(&release, FIELDS, false).unwrap();
        assert_eq!(release.method, Method::Other(REFRESH));
        assert_eq!(value(&release, LIFETIME), Some([0; 4].as_slice()));
        assert!(a.relayed(540513).is_none());
        assert!(a.release(540514, id(9)).is_none());
        let mut a = allocate(peer);
        let late = request(&mut a, 300504, 10, REFRESH);
        a.receive(600504, &response(&late, 0, vec![lifetime(600)], Some(&key)));
        assert!(a.relayed(600504).is_none());
        request(&mut a, 600505, 11, ALLOCATE);
    }

    #[test]
    fn turn_datagrams_are_bounded_and_pinned_to_permitted_endpoints() {
        for peer in ["192.0.2.5:4444", "[2001:db8::5]:4444"] {
            let peer = peer.parse().unwrap();
            let mut a = allocate(peer);
            let other = SocketAddr::new(peer.ip(), 4445);
            assert!(a.send(510, id(6), other, b"x").is_none());
            for n in [0, 1, 1420, MAX_DATA, MAX_DATA + 1] {
                let packet = vec![42; n];
                let valid = (1..=MAX_DATA).contains(&n);
                let wire = a.send(511, id(7), peer, &packet);
                assert_eq!(wire.is_some(), valid);
                if let Some(wire) = wire {
                    let m = Message::decode_fields(&wire, FIELDS, false).unwrap();
                    assert_eq!(m.method, Method::Other(SEND));
                    assert_eq!(endpoint(&m, PEER), Some(peer));
                    assert_eq!(value(&m, PAYLOAD), Some(packet.as_slice()));
                }
                let mut m = Message::binding_request(id(8));
                m.method = Method::Other(DATA);
                m.class = MessageClass::Indication;
                m.attributes = vec![address(PEER, other, &id(8)), field(PAYLOAD, &packet)];
                assert!(a.receive(512, &m.encode(None)).is_none());
                m.attributes[0] = address(PEER, peer, &id(8));
                let bytes = m.encode(None);
                assert!(a.receive(513, &bytes[..bytes.len() - 1]).is_none());
                assert_eq!(a.receive(514, &bytes), valid.then_some((peer, packet)));
                m.attributes.push(field(PAYLOAD, b"duplicate"));
                assert!(a.receive(515, &m.encode(None)).is_none());
            }
        }
    }
}
