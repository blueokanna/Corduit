//! One open control bistream per (local association, destination). All of them
//! share the connection's datagram queue and independent send/receive ID spaces.

use super::{
    QuicSession, Session, TargetAddr, UdpReplySink, encode_destination, remaining, transport_error,
};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::udp_sessions::SessionSink;
use crate::protocol::quic::{QuicRecvStream, QuicSendStream};
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Weak, mpsc};
use std::time::{Duration, Instant};

const MAX_ACTIVE: usize = 256;
const MAX_PENDING: usize = 64;
const REORDER_WINDOW: Duration = Duration::from_secs(3);
const IDLE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const MAX_PAYLOAD: usize = crate::protocol::quic::MAX_DATAGRAM_PAYLOAD - 2;

pub(super) fn request(target: &TargetAddr, size: usize) -> Result<Vec<u8>> {
    if size > MAX_PAYLOAD {
        return Err(Error::protocol(
            "ShadowQUIC UDP datagram exceeds packet size",
        ));
    }
    // The first SOCKSADDR requests an ephemeral bind. The second registers the peer.
    let mut bytes = vec![0x03];
    if matches!(target, TargetAddr::Ip(a) if a.is_ipv6()) {
        bytes.push(4);
        bytes.extend_from_slice(&[0; 18]);
    } else {
        bytes.push(1);
        bytes.extend_from_slice(&[0; 6]);
    }
    encode_destination(target, &mut bytes)?;
    Ok(bytes)
}

pub(super) enum Recipient {
    One(mpsc::SyncSender<Vec<u8>>, Instant),
    Stream(usize, SessionSink),
}

impl Recipient {
    pub(super) fn stream(sink: &Arc<UdpReplySink>) -> Self {
        Self::Stream(Arc::as_ptr(sink) as usize, SessionSink::new(sink))
    }

    fn active(&self) -> bool {
        match self {
            Self::One(_, end) => Instant::now() < *end,
            Self::Stream(_, sink) => sink.active(),
        }
    }

    fn same_owner(&self, other: &Self) -> bool {
        matches!((self, other), (Self::Stream(a, _), Self::Stream(b, _)) if a == b)
    }
}

// Every repeated declaration must bind the same SOCKSADDR and server ID.
// Comparing the complete wire address also rejects a resolved IP for a domain.
struct Control {
    address: Vec<u8>,
    offset: usize,
    id: [u8; 2],
    registered: Option<u16>,
}

impl Control {
    fn new(target: &TargetAddr) -> Result<Self> {
        let mut address = Vec::new();
        encode_destination(target, &mut address)?;
        Ok(Self {
            address,
            offset: 0,
            id: [0; 2],
            registered: None,
        })
    }

    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if self.offset < self.address.len() {
                if self.address[self.offset] != b {
                    return false;
                }
            } else {
                self.id[self.offset - self.address.len()] = b;
            }
            self.offset += 1;
            if self.offset == self.address.len() + 2 {
                self.offset = 0;
                let id = u16::from_be_bytes(self.id);
                if *self.registered.get_or_insert(id) != id {
                    return false;
                }
            }
        }
        true
    }
}

struct Association {
    target: TargetAddr,
    recipient: Recipient,
    send: QuicSendStream,
    recv: QuicRecvStream,
    control: Control,
    opened: Instant,
    last: Instant,
}

impl Drop for Association {
    fn drop(&mut self) {
        let _ = self.send.finish();
    }
}

impl Association {
    fn active(&self) -> bool {
        self.recipient.active() && self.last.elapsed() < IDLE
    }

    fn poll(&mut self) -> bool {
        let mut buf = [0; 1024];
        match self.recv.try_read(&mut buf) {
            Ok(Some(0)) | Err(_) => false,
            Ok(None) => true,
            Ok(Some(n)) => self.control.feed(&buf[..n]),
        }
    }
}

#[derive(Default)]
pub(super) struct Associations {
    table: Mutex<Table>,
    opening: Mutex<()>,
}

#[derive(Default)]
struct Table {
    entries: HashMap<u16, Association>,
    routes: HashMap<u16, u16>,
    retired: HashMap<u16, Instant>,
    pending: VecDeque<(Instant, Vec<u8>)>,
    next: u16,
    running: bool,
}

type Delivery = (Arc<UdpReplySink>, TargetAddr, Vec<u8>);

impl Table {
    fn remove(&mut self, client: u16) {
        if let Some(a) = self.entries.remove(&client)
            && let Some(server) = a.control.registered
            && self.routes.get(&server) == Some(&client)
        {
            self.routes.remove(&server);
            self.retired.insert(server, Instant::now());
        }
    }

    fn poll(&mut self) {
        self.retired.retain(|_, at| at.elapsed() < REORDER_WINDOW);
        let mut closed = Vec::new();
        for (&client, a) in &mut self.entries {
            if !a.active() || !a.poll() {
                closed.push(client);
                continue;
            }
            if let Some(server) = a.control.registered
                && (self.retired.contains_key(&server)
                    || *self.routes.entry(server).or_insert(client) != client)
            {
                closed.push(client);
            }
        }
        for client in closed {
            self.remove(client);
        }
    }

    fn allocate(&mut self) -> Result<u16> {
        if self.entries.len() >= MAX_ACTIVE {
            return Err(Error::network("ShadowQUIC UDP association limit reached"));
        }
        loop {
            self.next = self.next.wrapping_add(1);
            if !self.entries.contains_key(&self.next) {
                return Ok(self.next);
            }
        }
    }

    fn receive(&mut self, at: Instant, packet: Vec<u8>) -> Option<Delivery> {
        if at.elapsed() >= REORDER_WINDOW {
            return None;
        }
        let (id, data) = packet.split_first_chunk::<2>()?;
        let server = u16::from_be_bytes(*id);
        let Some(&client) = self.routes.get(&server) else {
            // DATAGRAM and STREAM frames can arrive in either order.
            if !self.retired.contains_key(&server)
                && self
                    .entries
                    .values()
                    .any(|a| a.control.registered.is_none() && a.opened <= at)
            {
                if self.pending.len() == MAX_PENDING {
                    self.pending.pop_front();
                }
                self.pending.push_back((at, packet));
            }
            return None;
        };
        let entry = self.entries.get_mut(&client)?;
        if at < entry.opened || !entry.active() {
            return None;
        }
        entry.last = Instant::now();
        match &entry.recipient {
            Recipient::Stream(_, sink) => {
                Some((sink.upgrade()?, entry.target.clone(), data.to_vec()))
            }
            Recipient::One(tx, _) => {
                let _ = tx.try_send(data.to_vec());
                self.remove(client);
                None
            }
        }
    }
}

impl Session {
    fn send_packet(&self, id: u16, data: &[u8]) -> Result<()> {
        let mut packet = Vec::with_capacity(2 + data.len());
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(data);
        self.connection
            .send_datagram(packet)
            .map_err(transport_error)
    }

    fn reuse(&self, target: &TargetAddr, recipient: &Recipient, data: &[u8]) -> Result<bool> {
        let mut table = self.udp.table.lock();
        let Some((&id, a)) = table
            .entries
            .iter_mut()
            .find(|(_, a)| a.target == *target && a.recipient.same_owner(recipient) && a.active())
        else {
            return Ok(false);
        };
        self.send_packet(id, data)?;
        a.last = Instant::now();
        Ok(true)
    }

    pub(super) fn submit(
        self: &Arc<Self>,
        target: &TargetAddr,
        mut request: Vec<u8>,
        data: &[u8],
        recipient: Recipient,
        end: Instant,
    ) -> Result<()> {
        if !self.connection.supports_datagrams() {
            return Err(Error::protocol(
                "ShadowQUIC server did not negotiate QUIC DATAGRAM",
            ));
        }
        // Existing associations need not wait for another stream's control ACK.
        if self.reuse(target, &recipient, data)? {
            return Ok(());
        }
        let _open = self
            .udp
            .opening
            .try_lock_until(end)
            .ok_or_else(|| Error::network("ShadowQUIC UDP setup timed out"))?;
        if self.reuse(target, &recipient, data)? {
            return Ok(());
        }
        let id = self.udp.table.lock().allocate()?;
        let (mut send, recv) = self
            .connection
            .open_bi_until(Some(end))
            .map_err(transport_error)?;
        request.extend_from_slice(&id.to_be_bytes());
        send.send_control(&request, end)?;
        remaining(end)?;
        let mut table = self.udp.table.lock();
        if !self.live() || !recipient.active() {
            return Err(Error::network("ShadowQUIC UDP association expired"));
        }
        if !table.running {
            let owner = Arc::downgrade(self);
            std::thread::Builder::new()
                .name("corduit-shadowquic-udp".into())
                .spawn(move || read_replies(owner))?;
            table.running = true;
        }
        let now = Instant::now();
        table.entries.insert(
            id,
            Association {
                target: target.clone(),
                recipient,
                send,
                recv,
                control: Control::new(target)?,
                opened: now,
                last: now,
            },
        );
        self.send_packet(id, data).inspect_err(|_| table.remove(id))
    }
}

fn read_replies(owner: Weak<Session>) {
    while let Some(session) = owner.upgrade() {
        let ready = session.connection.input_ready();
        let mut deliveries = Vec::new();
        {
            let mut table = session.udp.table.lock();
            table.poll();
            if !session.live() || table.entries.is_empty() {
                table.entries.clear();
                table.pending.clear();
                table.running = false;
                return;
            }
            for _ in 0..table.pending.len() {
                if let Some((at, packet)) = table.pending.pop_front()
                    && let Some(reply) = table.receive(at, packet)
                {
                    deliveries.push(reply);
                }
            }
            for _ in 0..MAX_PENDING {
                let Ok(Some(packet)) = session.connection.try_datagram() else {
                    break;
                };
                if let Some(reply) = table.receive(Instant::now(), packet) {
                    deliveries.push(reply);
                }
            }
        }
        drop(session);
        for (sink, target, data) in deliveries {
            sink.deliver(&target, &data);
        }
        ready.wait(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_bind_and_peer_are_distinct() {
        let target = TargetAddr::Domain("echo".into(), 0x1234);
        assert_eq!(
            request(&target, 0).unwrap(),
            b"\x03\x01\0\0\0\0\0\0\x03\x04echo\x12\x34"
        );
        assert!(request(&target, MAX_PAYLOAD + 1).is_err());
        let target = TargetAddr::Ip("[::1]:123".parse().unwrap());
        let command = request(&target, MAX_PAYLOAD).unwrap();
        assert_eq!(&command[..2], &[3, 4]);
        assert_eq!(&command[2..20], &[0; 18]);
        assert_eq!(
            &command[20..],
            &crate::protocol::Address::from(target).to_bytes().unwrap()[..]
        );
    }

    #[test]
    fn control_allows_split_and_repeated_headers_but_rejects_rebinding() {
        let target = TargetAddr::Domain("echo".into(), 0x1234);
        let header = b"\x03\x04echo\x12\x34\xfe\xdc";
        for split in 0..header.len() {
            let mut control = Control::new(&target).unwrap();
            assert!(control.feed(&header[..split]));
            assert_eq!(control.registered, None);
            assert!(control.feed(&header[split..]));
            assert_eq!(control.registered, Some(0xfedc));
            assert!(control.feed(&header.repeat(2)));
            assert!(!control.feed(b"\x03\x04echo\x12\x34\xfe\xdd"));
        }
        for wrong in [
            &b"\x01\x7f\0\0\x01\x12\x34\xfe\xdc"[..],
            b"\x03\x04echo\x12\x33\xfe\xdc",
            b"\x03\x04fake\x12\x34\xfe\xdc",
        ] {
            assert!(!Control::new(&target).unwrap().feed(wrong));
        }
    }
}
