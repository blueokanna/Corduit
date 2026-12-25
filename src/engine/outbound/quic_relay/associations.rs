//! A single reader owns the QUIC receive queues for all UDP users of a connection.
use super::{Fragments, remaining};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::udp_sessions::{SessionSink, matches_source};
use crate::engine::outbound::{TargetAddr, UdpReplySink};
use crate::protocol::quic::{QuicRecvStream, QuicSendStream, ReceivedDatagram};
use parking_lot::Mutex;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak, mpsc};
use std::time::{Duration, Instant};

const MAX_ACTIVE: usize = 256;
const MAX_IDS: usize = 1 << 16;
const IDLE: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(50);
const RETIRE: Duration = Duration::from_secs(30);

pub(in crate::engine::outbound) fn validate_udp(target: &TargetAddr, data: &[u8]) -> Result<()> {
    let limit = match target {
        TargetAddr::Domain(host, _) => {
            if host.is_empty()
                || host.len() > 255
                || host.contains(char::is_control)
                || host.contains(char::is_whitespace)
                || host.contains(['/', '[', ']', ':'])
            {
                return Err(Error::protocol("Invalid QUIC UDP host"));
            }
            65_507
        }
        _ => target.udp_payload_limit(),
    };
    if target.port() == 0 || data.len() > limit {
        return Err(Error::protocol(
            "Invalid QUIC UDP destination or datagram size",
        ));
    }
    Ok(())
}

pub(in crate::engine::outbound) struct Packet<'a> {
    pub assoc_id: u32,
    pub packet_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub target: Option<TargetAddr>,
    pub payload: &'a [u8],
}

type Delivery<'a> = (Arc<UdpReplySink>, TargetAddr, Cow<'a, [u8]>);
type Control = (QuicSendStream, QuicRecvStream);

pub(in crate::engine::outbound) enum Recipient {
    One(mpsc::SyncSender<Vec<u8>>, Instant),
    Many(usize, SessionSink),
}

struct Association {
    target: TargetAddr,
    recipient: Recipient,
    control: Option<Control>,
    last: Instant,
    closed: bool,
}

impl Drop for Association {
    fn drop(&mut self) {
        if let Some((send, _)) = &mut self.control {
            let _ = send.finish();
        }
    }
}

impl Association {
    fn live(&mut self) -> bool {
        let active = match &self.recipient {
            Recipient::One(_, end) => Instant::now() < *end,
            Recipient::Many(_, sink) => sink.active() && self.last.elapsed() < IDLE,
        };
        self.closed |= !active
            || self
                .control
                .as_mut()
                .is_some_and(|(_, recv)| !matches!(recv.try_read(&mut [0]), Ok(None)));
        !self.closed
    }
}

#[derive(Default)]
struct Table {
    entries: HashMap<u32, Association>,
    fragments: Fragments,
    running: bool,
    // Quarantine released IDs past the fragment lifetime, including IDs supplied by the peer.
    used: HashSet<u32>,
    retired: VecDeque<(Instant, u32)>,
}

impl Table {
    fn remove(&mut self, id: u32) -> Option<Association> {
        let session = self.entries.remove(&id)?;
        self.fragments.discard(id);
        self.retired.push_back((Instant::now(), id));
        Some(session)
    }

    fn sweep(&mut self, alive: bool) -> Vec<u32> {
        let expired: Vec<_> = self
            .entries
            .iter_mut()
            .filter_map(|(&id, entry)| (!alive || !entry.live()).then_some(id))
            .collect();
        for &id in &expired {
            self.remove(id);
        }
        self.fragments.expire(Instant::now());
        expired
    }

    fn admit(&mut self) -> Result<()> {
        while let Some(&(at, id)) = self.retired.front()
            && at.elapsed() >= RETIRE
        {
            self.retired.pop_front();
            self.used.remove(&id);
        }
        if self.entries.len() >= MAX_ACTIVE || self.used.len() >= MAX_IDS {
            return Err(Error::network("QUIC UDP association limit reached"));
        }
        Ok(())
    }

    fn existing(&mut self, target: &TargetAddr, sink: &Arc<UdpReplySink>) -> Option<u32> {
        let key = Arc::as_ptr(sink) as usize;
        self.entries.iter_mut().find_map(|(&id, entry)| {
            if matches!(entry.recipient, Recipient::Many(owner, _) if owner == key)
                && entry.target == *target
                && entry.live()
            {
                entry.last = Instant::now();
                Some(id)
            } else {
                None
            }
        })
    }

    // A synchronous sink can read the frame after the table lock is released.
    // Only retained fragments and replies crossing a channel need owned bytes.
    fn receive<'a>(&mut self, packet: Packet<'a>) -> Option<Delivery<'a>> {
        let id = packet.assoc_id;
        let entry = self.entries.get_mut(&id)?;
        if !entry.live()
            || packet
                .target
                .as_ref()
                .is_some_and(|src| !matches_source(&entry.target, src))
        {
            return None;
        }
        let (source, data) = if packet.frag_total == 1 {
            (packet.target?, Cow::Borrowed(packet.payload))
        } else {
            let (source, data) = self.fragments.add(
                (id, packet.packet_id),
                packet.frag_id,
                packet.frag_total,
                packet.target,
                packet.payload,
            )?;
            (source, Cow::Owned(data))
        };
        validate_udp(&source, &data).ok()?;
        entry.last = Instant::now();
        match &entry.recipient {
            Recipient::One(tx, _) => {
                let _ = tx.try_send(data.into_owned());
                None
            }
            Recipient::Many(_, sink) => {
                let sink = sink.upgrade()?;
                let address = sink.reply_source(&entry.target, &source).clone();
                Some((sink, address, data))
            }
        }
    }
}

#[derive(Default)]
pub(in crate::engine::outbound) struct Associations {
    table: Mutex<Table>,
    opening: Mutex<()>,
}

#[cfg(any(feature = "tuic", feature = "hysteria2"))]
impl Associations {
    pub(in crate::engine::outbound) fn allocate_id(&self, max: u32) -> Result<u32> {
        let table = self.table.lock();
        let start = crate::engine::random::u32() & max;
        (0..=table.used.len() as u32)
            .map(|offset| start.wrapping_add(offset) & max)
            .find(|id| !table.used.contains(id))
            .ok_or_else(|| Error::network("QUIC UDP association IDs exhausted"))
    }
}

pub(in crate::engine::outbound) trait UdpRelay:
    Sized + Send + Sync + 'static
{
    type Reader: Default;
    fn associations(&self) -> &Associations;
    fn wait_input(&self, timeout: Duration);
    fn is_alive(&self) -> bool;
    fn open_udp(&self, target: &TargetAddr, end: Instant) -> Result<(u32, Option<Control>)>;
    fn dissociate(&self, _id: u32, _end: Instant) {}
    fn send_udp_until(&self, id: u32, target: &TargetAddr, data: &[u8], end: Instant)
    -> Result<()>;
    fn poll(&self, reader: &mut Self::Reader) -> Result<Option<ReceivedDatagram>>;
    fn parse<'a>(&self, frame: &'a [u8]) -> Result<Packet<'a>>;

    fn check_alive(&self) -> Result<()> {
        if !self.is_alive() {
            return Err(Error::network("QUIC UDP connection closed"));
        }
        Ok(())
    }

    fn register(
        self: &Arc<Self>,
        target: &TargetAddr,
        recipient: Recipient,
        end: Instant,
    ) -> Result<u32> {
        let sessions = self.associations();
        self.check_alive()?;
        sessions.table.lock().admit()?;
        remaining(end)?;
        let (id, control) = self.open_udp(target, end)?;
        let mut entry = Association {
            target: target.clone(),
            recipient,
            control,
            last: Instant::now(),
            closed: false,
        };
        let mut table = sessions.table.lock();
        remaining(end)?;
        if !self.is_alive() || !entry.live() {
            return Err(Error::network("QUIC UDP association closed during setup"));
        }
        if table.used.contains(&id) {
            return Err(Error::protocol(
                "Duplicate or recently retired QUIC UDP association",
            ));
        }
        if !table.running {
            let owner = Arc::downgrade(self);
            std::thread::Builder::new()
                .name("corduit-quic-udp".into())
                .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                .spawn(move || read_replies(owner))
                .map_err(|e| Error::network(format!("QUIC UDP reader: {e}")))?;
            table.running = true;
        }
        table.used.insert(id);
        table.entries.insert(id, entry);
        Ok(id)
    }

    fn unregister(&self, id: u32, end: Instant) {
        let entry = self.associations().table.lock().remove(id);
        if entry.is_some() && self.is_alive() {
            self.dissociate(id, end.min(Instant::now() + Duration::from_secs(1)));
        }
    }

    fn submit(
        self: &Arc<Self>,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        end: Instant,
    ) -> Result<()> {
        let sessions = self.associations();
        let existing = || sessions.table.lock().existing(target, sink);
        let id = if let Some(id) = existing() {
            id
        } else {
            // Never hold the receive table across the server's session negotiation.
            let _opening = sessions
                .opening
                .try_lock_until(end)
                .ok_or_else(|| Error::network("QUIC UDP setup timed out"))?;
            match existing() {
                Some(id) => id,
                None => self.register(
                    target,
                    Recipient::Many(Arc::as_ptr(sink) as usize, SessionSink::new(sink)),
                    end,
                )?,
            }
        };
        self.check_alive()
            .and_then(|()| self.send_udp_until(id, target, data, end))
            .inspect_err(|_| self.unregister(id, end))?;
        if !self.is_alive()
            || !sessions
                .table
                .lock()
                .entries
                .get_mut(&id)
                .is_some_and(Association::live)
        {
            self.unregister(id, end);
            return Err(Error::network("QUIC UDP association closed during send"));
        }
        Ok(())
    }

    fn exchange(
        self: &Arc<Self>,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<Vec<u8>> {
        let (tx, rx) = mpsc::sync_channel(1);
        let id = {
            let _opening = self
                .associations()
                .opening
                .try_lock_until(end)
                .ok_or_else(|| Error::network("QUIC UDP setup timed out"))?;
            self.register(target, Recipient::One(tx, end), end)?
        };
        let result = self.check_alive().and_then(|()| {
            self.send_udp_until(id, target, data, end)?;
            rx.recv_timeout(remaining(end)?)
                .map_err(|e| Error::network(format!("QUIC UDP reply: {e}")))
        });
        // The reader also reaps expired requests and can still send Dissociate after a timeout.
        if Instant::now() < end {
            self.unregister(id, end);
        }
        // An answer may have been queued before the network changed while
        // the caller was still in send_udp_until or waiting to be scheduled.
        let reply = result?;
        self.check_alive()?;
        Ok(reply)
    }
}

#[test]
fn closed_connections_reject_registration_and_queued_one_shot_answers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct Relay {
        sessions: Associations,
        closed: AtomicBool,
    }
    impl UdpRelay for Relay {
        type Reader = ();
        fn associations(&self) -> &Associations {
            &self.sessions
        }
        fn is_alive(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
        }
        fn wait_input(&self, _: Duration) {
            std::thread::yield_now();
        }
        fn open_udp(&self, _: &TargetAddr, _: Instant) -> Result<(u32, Option<Control>)> {
            assert!(self.is_alive(), "opened on a retired network");
            Ok((1, None))
        }
        fn send_udp_until(&self, id: u32, target: &TargetAddr, _: &[u8], _: Instant) -> Result<()> {
            // Queue a valid response before send returns, then retire the network.
            self.sessions.table.lock().receive(Packet {
                assoc_id: id,
                packet_id: 1,
                frag_id: 0,
                frag_total: 1,
                target: Some(target.clone()),
                payload: b"stale",
            });
            self.closed.store(true, Ordering::Release);
            Ok(())
        }
        fn poll(&self, _: &mut ()) -> Result<Option<ReceivedDatagram>> {
            Ok(None)
        }
        fn parse<'a>(&self, _: &'a [u8]) -> Result<Packet<'a>> {
            unreachable!()
        }
    }
    let relay = Arc::new(Relay::default());
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let end = Instant::now() + Duration::from_secs(2);
    assert!(relay.exchange(&target, b"query", end).is_err());
    assert!(relay.sessions.table.lock().entries.is_empty());
    assert!(relay.exchange(&target, b"again", end).is_err());
    let sink = UdpReplySink::new(|_, _| panic!("late delivery"));
    assert!(relay.submit(&target, b"again", &sink, end).is_err());
}

#[test]
fn association_capacity_recovers_after_idle_expiry_without_reusing_recent_ids() {
    let mut table = Table::default();
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let sink = UdpReplySink::new(|_, _| panic!("unexpected delivery"));
    for id in 0..MAX_ACTIVE as u32 {
        table.admit().unwrap();
        table.used.insert(id);
        table.entries.insert(
            id,
            Association {
                target: target.clone(),
                recipient: Recipient::Many(Arc::as_ptr(&sink) as usize, SessionSink::new(&sink)),
                control: None,
                last: Instant::now(),
                closed: false,
            },
        );
    }
    assert!(table.admit().is_err());
    table.fragments.add((0, 1), 0, 2, Some(target), &[1]);
    table.entries.get_mut(&0).unwrap().last -= IDLE;
    assert_eq!(table.sweep(true), [0]);
    table.admit().unwrap();
    assert!(table.fragments.add((0, 1), 1, 2, None, &[2]).is_none());
    assert!(table.used.contains(&0));
    table.retired.front_mut().unwrap().0 -= RETIRE;
    table.admit().unwrap();
    assert!(!table.used.contains(&0));
    assert_eq!(table.sweep(false).len(), MAX_ACTIVE - 1);
    assert!(table.entries.is_empty());
}

fn read_replies<R: UdpRelay>(owner: Weak<R>) {
    let mut reader = R::Reader::default();
    let mut sweep = Instant::now();
    while let Some(relay) = owner.upgrade() {
        let sessions = relay.associations();
        let alive = relay.is_alive();
        if !alive || Instant::now() >= sweep {
            let expired = sessions.table.lock().sweep(alive);
            if alive {
                let end = Instant::now() + Duration::from_secs(1);
                for id in expired {
                    relay.dissociate(id, end);
                }
            }
            sweep = Instant::now() + POLL;
        }
        {
            let mut table = sessions.table.lock();
            if table.entries.is_empty() {
                table.running = false;
                return;
            }
        }
        match relay.poll(&mut reader) {
            Ok(Some(frame)) => {
                if let Ok(packet) = relay.parse(&frame)
                    && relay.is_alive()
                {
                    let id = packet.assoc_id;
                    let delivery = sessions.table.lock().receive(packet);
                    if let Some((sink, target, data)) = delivery
                        && relay.is_alive()
                        && !sink.deliver_shared(&target, &data)
                    {
                        // The callback ran without the table lock. A concurrent
                        // sender may already have retired this association.
                        let mut table = sessions.table.lock();
                        if let Some(entry) = table.entries.get_mut(&id)
                            && matches!(entry.recipient, Recipient::Many(key, _) if key == Arc::as_ptr(&sink) as usize)
                        {
                            entry.closed = true;
                            sweep = Instant::now();
                        }
                    }
                }
            }
            Ok(None) => {
                relay.wait_input(POLL);
            }
            Err(_) => {
                let mut table = sessions.table.lock();
                table.sweep(false);
                table.running = false;
                return;
            }
        }
    }
}

#[test]
fn fragmented_domain_reply_reports_only_the_verified_source_when_requested() {
    use crate::engine::outbound::ReplyAddress;
    let target = TargetAddr::Domain("resolver.invalid".into(), 53);
    let source = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
    for prefer_ip in [false, true] {
        let sink = UdpReplySink::with_source_preference(
            Default::default(),
            if prefer_ip {
                ReplyAddress::RequireIp
            } else {
                ReplyAddress::Original
            },
            |_, _| unreachable!(),
        );
        let mut table = Table::default();
        table.entries.insert(
            42,
            Association {
                target: target.clone(),
                recipient: Recipient::Many(1, SessionSink::new(&sink)),
                control: None,
                last: Instant::now(),
                closed: false,
            },
        );
        let bytes = [0, 1];
        let fragment = |frag_id, target| Packet {
            assoc_id: 42,
            packet_id: 1,
            frag_id,
            frag_total: 2,
            target,
            payload: std::slice::from_ref(&bytes[usize::from(frag_id)]),
        };
        assert!(table.receive(fragment(1, None)).is_none());
        let invalid = TargetAddr::Ip("[2001:db8::1]:54".parse().unwrap());
        assert!(table.receive(fragment(0, Some(invalid))).is_none());
        let (_, addr, payload) = table.receive(fragment(0, Some(source.clone()))).unwrap();
        assert_eq!(&addr, if prefer_ip { &source } else { &target });
        assert!(matches!(payload, Cow::Owned(_)));
        assert_eq!(&*payload, [0, 1]);
        let (_, addr, payload) = table
            .receive(Packet {
                frag_total: 1,
                payload: &bytes,
                ..fragment(0, Some(source.clone()))
            })
            .unwrap();
        assert_eq!(&addr, if prefer_ip { &source } else { &target });
        assert!(std::ptr::eq(payload.as_ref(), &bytes[..]));
    }
}

#[test]
fn one_shot_recipients_ignore_unknown_associations() {
    let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
    let mut table = Table::default();
    let mut pending = Vec::new();
    for id in [1, 2] {
        let (tx, rx) = mpsc::sync_channel(1);
        pending.push((id, rx));
        table.entries.insert(
            id,
            Association {
                target: target.clone(),
                recipient: Recipient::One(tx, Instant::now() + Duration::from_secs(5)),
                control: None,
                last: Instant::now(),
                closed: false,
            },
        );
    }
    for id in [3, 2, 1] {
        table.receive(Packet {
            assoc_id: id,
            packet_id: 1,
            frag_id: 0,
            frag_total: 1,
            target: Some(target.clone()),
            payload: &[id as u8],
        });
    }
    for (id, rx) in pending {
        assert_eq!(rx.try_recv().unwrap(), [id as u8]);
    }
}
