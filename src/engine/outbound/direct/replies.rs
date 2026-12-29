//! Per-outbound polling for nonblocking UDP sinks. Admission never waits for
//! a reply, and the registry lock is released before delivery or deregistration.
use super::{DIRECT_UDP_POLL, DirectUdpSession, READER_NAME, Result, UdpSession, datagram};
use crate::common::cancel::CancelRegistration;
use crate::common::readiness::{Events, PollSet};
use crate::common::stream::RELAY_THREAD_STACK;
use crate::engine::outbound::udp_sessions::{Register, Registration, spawn_reader};
use parking_lot::Mutex;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Instant;

const GROUP_SIZE: usize = 4;
const READ: Events = Events {
    read: true,
    write: false,
};

#[derive(Default, Clone)]
pub(super) struct Pool(Arc<Mutex<Vec<Mailbox>>>);

struct Reader {
    session: Arc<DirectUdpSession>,
    index: Option<usize>,
    _wake_on_cancel: Option<CancelRegistration>,
    _guard: Registration<DirectUdpSession>,
}

struct Mailbox {
    wake: Arc<UdpSocket>,
    pending: Vec<Reader>,
    count: usize,
}

fn signal_socket() -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.connect(socket.local_addr()?)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

impl Pool {
    pub(super) fn wake(&self) {
        for group in self.0.lock().iter() {
            let _ = group.wake.send(&[1]);
        }
    }

    pub(super) fn schedule(
        &self,
        session: Arc<DirectUdpSession>,
        register: Register<DirectUdpSession>,
    ) -> Result<()> {
        let mut groups = self.0.lock();
        let group = if let Some(g) = groups.iter_mut().find(|g| g.count < GROUP_SIZE) {
            g
        } else {
            // A working UDP flow must not depend on IPv4 loopback availability.
            let Ok(socket) = signal_socket() else {
                drop(groups);
                return spawn_reader(
                    READER_NAME,
                    session,
                    DirectUdpSession::read_replies,
                    register,
                );
            };
            let wake = Arc::new(socket);
            let signal = wake.clone();
            let pool = self.clone();
            std::thread::Builder::new()
                .name(READER_NAME.into())
                .stack_size(RELAY_THREAD_STACK)
                .spawn(move || {
                    let worker = Worker { pool, signal };
                    if let Err(error) = worker.run() {
                        tracing::warn!("DIRECT UDP polling failed: {error}");
                    }
                })?;
            groups.push(Mailbox {
                wake,
                pending: Vec::new(),
                count: 0,
            });
            groups.last_mut().unwrap()
        };
        let wake_on_cancel = session.sink.cancel.as_ref().and_then(|token| {
            let wake = Arc::downgrade(&group.wake);
            token.on_cancel_scoped(move || {
                if let Some(wake) = wake.upgrade() {
                    let _ = wake.send(&[1]);
                }
            })
        });
        group.pending.push(Reader {
            session,
            index: None,
            _wake_on_cancel: wake_on_cancel,
            _guard: register(),
        });
        group.count += 1;
        if group.pending.len() == 1 && group.count > 1 {
            let _ = group.wake.send(&[1]);
        }
        Ok(())
    }
}

struct Worker {
    pool: Pool,
    signal: Arc<UdpSocket>,
}

impl Worker {
    fn position(&self, groups: &[Mailbox]) -> Option<usize> {
        groups
            .iter()
            .position(|g| Arc::ptr_eq(&self.signal, &g.wake))
    }

    fn collect(&self, readers: &mut Vec<Reader>) -> bool {
        let mut groups = self.pool.0.lock();
        let Some(i) = self.position(&groups) else {
            return false;
        };
        readers.append(&mut groups[i].pending);
        groups[i].count = readers.len();
        if readers.is_empty() {
            groups.swap_remove(i);
            return false;
        }
        true
    }

    fn run(&self) -> io::Result<()> {
        let mut readers = Vec::with_capacity(GROUP_SIZE);
        let mut poll = PollSet::default();
        let mut sweep = Instant::now();
        let mut collect = true;
        let mut wake = None;
        loop {
            if collect {
                if !self.collect(&mut readers) {
                    return Ok(());
                }
                poll.clear();
                wake = poll.watch(self.signal.as_ref(), READ);
                for reader in &mut readers {
                    reader.index = poll.watch(&reader.session.socket, READ);
                }
            }
            match poll.poll(DIRECT_UDP_POLL.saturating_sub(sweep.elapsed())) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            collect = poll.ready(wake).read;
            if collect {
                let _ = self.signal.recv(&mut [0]);
            }
            // Lost wakeups are bounded by the same sweep as idle sessions.
            if sweep.elapsed() >= DIRECT_UDP_POLL {
                sweep = Instant::now();
                collect = true;
            }
            let before = readers.len();
            readers.retain(|r| {
                if !poll.ready(r.index).read {
                    return !collect || r.session.live();
                }
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    r.session.receive(datagram::recv_ready(&r.session.socket))
                }))
                .unwrap_or_else(|payload| {
                    crate::common::drop_panic_payload(payload);
                    tracing::error!("DIRECT UDP reply callback panicked, retiring session");
                    false
                })
            });
            collect |= readers.len() != before;
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Admission holds the session table before locking the pool.
        let retired = {
            let mut groups = self.pool.0.lock();
            self.position(&groups).map(|i| groups.swap_remove(i))
        };
        drop(retired);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::connection_tracker::ConnectionTracker;
    use crate::engine::outbound::{DirectOutbound, OutboundProxy, TargetAddr, UdpReplySink};
    use std::sync::mpsc;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(4);

    fn direct() -> DirectOutbound {
        DirectOutbound::new(nextjson::from_str(r#"{"type":"direct","tag":"local"}"#).unwrap())
    }

    fn wait_for(condition: impl Fn() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(start.elapsed() < TIMEOUT, "UDP reader did not retire");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn cancelling_a_retained_association_releases_its_direct_udp_slots() {
        let outbound = direct();
        let origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        origin.set_read_timeout(Some(TIMEOUT)).unwrap();
        let target = TargetAddr::Ip(origin.local_addr().unwrap());
        let cancel = crate::common::CancellationToken::new();
        let sink = UdpReplySink::nonblocking(Arc::default(), Some(cancel.clone()), |_, _| {});
        outbound.udp_submit(&target, b"open", &sink).unwrap();
        assert_eq!(origin.recv(&mut [0; 4]).unwrap(), 4);
        assert_eq!(outbound.udp_sessions.live(), 1);
        cancel.cancel();
        wait_for(|| outbound.udp_sessions.live() == 0);
        assert!(outbound.udp_submit(&target, b"closed", &sink).is_err());
        assert_eq!(outbound.udp_sessions.live(), 0);
    }

    #[test]
    fn shared_direct_readers_bound_groups_isolate_peers_and_retire() {
        let outbound = direct();
        let tracker = Arc::new(ConnectionTracker::new());
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let v6 = UdpSocket::bind("[::1]:0").unwrap();
        let mut flows = Vec::new();
        for i in 0..GROUP_SIZE * 2 + 1 {
            let server = if i % 2 == 0 { &v4 } else { &v6 };
            server.set_read_timeout(Some(TIMEOUT)).unwrap();
            let target = TargetAddr::Ip(server.local_addr().unwrap());
            let (tx, rx) = mpsc::channel();
            let sink = UdpReplySink::nonblocking(tracker.clone(), None, move |addr, bytes| {
                tx.send((addr.clone(), bytes.to_vec(), std::thread::current().id()))
                    .unwrap();
            });
            outbound.udp_submit(&target, &[i as u8], &sink).unwrap();
            let mut buf = [0; 2];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], &[i as u8]);
            flows.push((server, peer, target, sink, rx));
        }
        let sizes = || {
            outbound
                .readers
                .0
                .lock()
                .iter()
                .map(|g| g.count)
                .collect::<Vec<_>>()
        };
        assert_eq!(sizes(), [GROUP_SIZE, GROUP_SIZE, 1]);
        let mut threads = std::collections::HashSet::new();
        for (i, (server, peer, ..)) in flows.iter().enumerate().rev() {
            server.send_to(&[], peer).unwrap();
            for j in 0..20 {
                server.send_to(&[i as u8, j], peer).unwrap();
            }
        }
        for (i, (_, _, target, _, rx)) in flows.iter().enumerate() {
            let (addr, payload, worker) = rx.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(&addr, target);
            assert!(payload.is_empty());
            threads.insert(worker);
            for j in 0..20 {
                let (addr, payload, reader) = rx.recv_timeout(TIMEOUT).unwrap();
                assert_eq!(&addr, target);
                assert_eq!(payload, [i as u8, j]);
                assert_eq!(reader, worker);
            }
        }
        assert_eq!(threads.len(), 3);
        assert_eq!(tracker.route_totals().1, 40 * flows.len() as u64);
        drop(flows.remove(0));
        wait_for(|| sizes().iter().sum::<usize>() == flows.len());
        outbound.disconnect().unwrap();
        wait_for(|| sizes().is_empty());
        assert_eq!(outbound.udp_sessions.live(), 0);
    }

    #[test]
    fn shared_direct_reader_reconnect_discards_delayed_packets_and_expires_idle_peers() {
        let outbound = direct();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(TIMEOUT)).unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let tracker = Arc::new(ConnectionTracker::new());
        tracker.set_relay_timeouts(&crate::engine::config::GeneralConfig {
            udp_idle_timeout_secs: 1,
            ..Default::default()
        });
        let sink = UdpReplySink::nonblocking(tracker, None, move |_, data| {
            tx.send(data.to_vec()).unwrap();
        });
        let open = || {
            outbound.udp_submit(&target, b"open", &sink).unwrap();
            let peer = server.recv_from(&mut [0; 8]).unwrap().1;
            // Wait for a concurrent stale guard to release the table's write lock.
            let session = outbound
                .udp_sessions
                .get_or_open::<fn(Arc<DirectUdpSession>)>(&sink, &target, READER_NAME, |_| {
                    panic!("missing published session")
                })
                .unwrap();
            (peer, session)
        };
        // Hold the old socket open so its local port cannot be recycled.
        let (old_peer, old) = open();
        outbound.disconnect().unwrap();
        let (peer, current) = open();
        assert_ne!(old_peer, peer);
        assert!(old.try_send(b"stale").is_err());
        server.send_to(b"late", old_peer).unwrap();
        server.send_to(b"current", peer).unwrap();
        assert_eq!(rx.recv_timeout(TIMEOUT).unwrap(), b"current");
        wait_for(|| {
            outbound
                .readers
                .0
                .lock()
                .iter()
                .map(|g| g.count)
                .sum::<usize>()
                == 1
        });
        assert_eq!(outbound.udp_sessions.live(), 1);
        assert_eq!(open().0, peer);
        assert!(rx.try_recv().is_err());
        // Force an idle sweep without waiting for the production timeout.
        if let Some(then) = Instant::now().checked_sub(Duration::from_secs(1)) {
            *current.last_active.lock() = then;
            outbound.readers.wake();
        } else {
            // Some platforms cannot backdate an instant past system boot.
            outbound.disconnect().unwrap();
        }
        wait_for(|| outbound.readers.0.lock().is_empty());
        assert_eq!(outbound.udp_sessions.live(), 0);
    }

    #[test]
    fn shared_direct_reader_keeps_other_sessions_after_a_callback_panics() {
        struct ReplyPanic;

        impl Drop for ReplyPanic {
            fn drop(&mut self) {
                panic!("fixture payload destructor");
            }
        }

        let outbound = direct();
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(TIMEOUT)).unwrap();
        let target = TargetAddr::Ip(server.local_addr().unwrap());
        let failed = UdpReplySink::nonblocking(Arc::default(), None, |_, _| {
            std::panic::panic_any(ReplyPanic);
        });
        let (tx, rx) = mpsc::channel();
        let healthy = UdpReplySink::nonblocking(Arc::default(), None, move |_, bytes| {
            tx.send(bytes.to_vec()).unwrap();
        });
        let ordinary = UdpReplySink::new(|_, _| {});
        let submit = |sink| {
            outbound.udp_submit(&target, b"open", sink).unwrap();
            server.recv_from(&mut [0; 8]).unwrap().1
        };
        let bad = submit(&failed);
        let good = submit(&healthy);
        submit(&ordinary);
        assert_eq!(outbound.readers.0.lock()[0].count, 2);
        server.send_to(b"fail", bad).unwrap();
        wait_for(|| outbound.udp_sessions.live() == 2);
        server.send_to(b"ok", good).unwrap();
        assert_eq!(rx.recv_timeout(TIMEOUT).unwrap(), b"ok");
        assert_eq!(submit(&healthy), good);
        drop((failed, healthy, ordinary));
        wait_for(|| outbound.udp_sessions.live() == 0);
    }
}
