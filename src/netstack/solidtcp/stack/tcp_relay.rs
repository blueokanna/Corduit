//! Nonblocking SOCKS streams shared by a bounded group of TUN flows.
use super::{
    PROXY_WRITE_STALL_TIMEOUT, ProxySlot, Result, SolidTcpError, StackProxy, TcpConnection,
    is_transient,
};
#[cfg(any(unix, windows))]
use crate::common::readiness::{Events, PollSet};
use parking_lot::{Mutex, RwLock};
use std::io::{self, Read};
use std::net::{Ipv4Addr, Shutdown, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const GROUP_SIZE: usize = 32;
const RECHECK: Duration = Duration::from_secs(1);
static PARALLELISM: LazyLock<usize> =
    LazyLock::new(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(8)));

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy, Default)]
struct Events {
    read: bool,
    write: bool,
}

struct Wake {
    socket: UdpSocket,
    pending: AtomicBool,
}

impl Wake {
    fn notify(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let _ = self.socket.send(&[1]);
        }
    }
}

struct Signal {
    wake: Arc<Wake>,
    dirty: AtomicBool,
}

impl std::task::Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.wake.notify();
        }
    }
}

#[derive(Default)]
pub(super) struct Pool(Mutex<Vec<Worker>>);

impl Pool {
    #[cfg(test)]
    pub(super) fn worker_count(&self) -> usize {
        self.0
            .lock()
            .iter()
            .filter(|w| w.group.strong_count() > 0)
            .count()
    }

    pub(super) fn insert(
        &self,
        proxy: &StackProxy,
        conn: Arc<RwLock<TcpConnection>>,
        socket: TcpStream,
        slot: ProxySlot,
    ) -> Result<()> {
        socket.set_nonblocking(true)?;
        let mut workers = self.0.lock();
        if !proxy.running.load(Ordering::Acquire) || conn.read().is_closed() {
            return Ok(());
        }
        workers.retain(|worker| !worker.task.is_finished());
        let least = workers
            .iter()
            .filter_map(|w| w.group.upgrade())
            .min_by_key(|group| group.live.load(Ordering::Relaxed));
        let target = least.filter(|group| {
            let live = group.live.load(Ordering::Relaxed);
            live == 0 || (live < GROUP_SIZE && workers.len() >= *PARALLELISM)
        });
        let mut group = match target {
            Some(group) => group,
            None => Self::start(&mut workers, proxy)?,
        };
        loop {
            let mut inbox = group.inbox.lock();
            if let Some(pending) = inbox.as_mut() {
                let signal = Arc::new(Signal {
                    wake: Arc::clone(&group.wake),
                    dirty: AtomicBool::new(true),
                });
                let mut connection = conn.write();
                if connection.is_closed() {
                    return Ok(());
                }
                connection.attach_relay(Arc::clone(&signal).into());
                drop(connection);
                pending.push(Flow {
                    conn,
                    socket,
                    signal,
                    _slot: slot,
                    interests: Events::default(),
                    ready: Events::default(),
                    #[cfg(any(unix, windows))]
                    index: None,
                    deadline: None,
                    stalled: None,
                    write_closed: false,
                });
                group.live.fetch_add(1, Ordering::Relaxed);
                drop(inbox);
                group.wake.notify();
                return Ok(());
            }
            // The idle worker retired between selection and taking its inbox lock.
            drop(inbox);
            group = Self::start(&mut workers, proxy)?;
        }
    }

    fn start(workers: &mut Vec<Worker>, proxy: &StackProxy) -> io::Result<Arc<Group>> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        let group = Arc::new(Group {
            wake: Arc::new(Wake {
                socket,
                pending: AtomicBool::new(false),
            }),
            inbox: Mutex::new(Some(Vec::new())),
            live: AtomicUsize::new(0),
            proxy: proxy.clone(),
        });
        let owner = Arc::clone(&group);
        let task = std::thread::Builder::new()
            .name("tun-tcp-relay".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut flows = Vec::new();
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    owner.run(&mut flows)
                })) {
                    Ok(Ok(())) => (),
                    Ok(Err(error)) => tracing::warn!(%error, "TUN TCP poll stopped"),
                    Err(_) => tracing::error!("TUN TCP worker panicked"),
                }
                if let Some(mut pending) = owner.inbox.lock().take() {
                    flows.append(&mut pending);
                }
                for flow in flows {
                    owner.proxy.reset_tcp_flow(&flow.conn);
                }
            })?;
        workers.push(Worker {
            group: Arc::downgrade(&group),
            task,
        });
        Ok(group)
    }

    pub(super) fn stop(&self) {
        let mut workers = self.0.lock();
        for worker in workers.iter() {
            if let Some(group) = worker.group.upgrade() {
                group.wake.notify();
            }
        }
        for worker in workers.drain(..) {
            if worker.task.join().is_err() {
                tracing::error!("Could not join TUN TCP worker");
            }
        }
    }
}

struct Worker {
    // Retired groups release their wake socket even if no new flow arrives.
    group: Weak<Group>,
    task: JoinHandle<()>,
}

struct Group {
    wake: Arc<Wake>,
    inbox: Mutex<Option<Vec<Flow>>>,
    live: AtomicUsize,
    proxy: StackProxy,
}

impl Group {
    fn run(&self, flows: &mut Vec<Flow>) -> io::Result<()> {
        let mut scratch = [0u8; 16 * 1024];
        #[cfg(any(unix, windows))]
        let mut poll = PollSet::default();
        let mut recheck = Instant::now() + RECHECK;
        while self.proxy.running.load(Ordering::Acquire) {
            let now = Instant::now();
            let sweep = now >= recheck;
            // Clear before reading the inbox and dirty bits so a concurrent producer
            // either appears in this pass or leaves a wakeup for the next one.
            let notified = self.wake.pending.swap(false, Ordering::AcqRel) || sweep;
            if notified {
                let mut inbox = self.inbox.lock();
                flows.append(inbox.as_mut().unwrap());
                if flows.is_empty() && sweep {
                    *inbox = None;
                    return Ok(());
                }
            }
            if sweep {
                recheck = now + RECHECK;
            }
            let mut deadline = recheck;
            #[cfg(any(unix, windows))]
            let wake = {
                poll.clear();
                poll.watch(
                    &self.wake.socket,
                    Events {
                        read: true,
                        write: false,
                    },
                )
            };
            flows.retain_mut(|flow| {
                if (notified && flow.signal.dirty.load(Ordering::Acquire))
                    || flow.ready.read
                    || flow.ready.write
                    || flow.deadline.is_some_and(|t| t <= now)
                {
                    match flow.advance(&self.proxy, &mut scratch, now) {
                        Ok(true) => (),
                        outcome => {
                            if let Err(error) = outcome {
                                tracing::debug!(%error, "TUN TCP stream failed");
                                self.proxy.reset_tcp_flow(&flow.conn);
                            } else {
                                let key = flow.conn.read().key;
                                self.proxy.tcp_manager.remove_if_current(key, &flow.conn);
                            }
                            self.live.fetch_sub(1, Ordering::Relaxed);
                            return false;
                        }
                    }
                }
                if let Some(due) = flow.deadline {
                    deadline = deadline.min(due);
                }
                #[cfg(any(unix, windows))]
                {
                    flow.index = poll.watch(&flow.socket, flow.interests);
                }
                true
            });
            if !self.proxy.running.load(Ordering::Acquire) {
                break;
            }
            #[cfg(any(unix, windows))]
            {
                match poll.poll(deadline.saturating_duration_since(Instant::now())) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                }
                if poll.ready(wake).read {
                    while self.wake.socket.recv(&mut [0]).is_ok() {}
                }
                for flow in &mut *flows {
                    flow.ready = poll.ready(flow.index);
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                std::thread::sleep(Duration::from_millis(10));
                while self.wake.socket.recv(&mut [0]).is_ok() {}
                for flow in &mut *flows {
                    flow.ready = flow.interests;
                }
            }
        }
        Ok(())
    }
}

struct Flow {
    conn: Arc<RwLock<TcpConnection>>,
    socket: TcpStream,
    signal: Arc<Signal>,
    _slot: ProxySlot,
    interests: Events,
    ready: Events,
    #[cfg(any(unix, windows))]
    index: Option<usize>,
    deadline: Option<Instant>,
    stalled: Option<Instant>,
    write_closed: bool,
}

impl Flow {
    fn advance(&mut self, proxy: &StackProxy, scratch: &mut [u8], now: Instant) -> Result<bool> {
        let mut conn = self.conn.write();
        // Producers hold this same lock. A later change will set the bit again.
        self.signal.dirty.store(false, Ordering::Release);
        if conn.reader_finished() {
            return Ok(false);
        }
        let tx = proxy.tun_tx.as_ref().ok_or(SolidTcpError::DeviceNotReady)?;
        let send = |packet: Vec<u8>| -> Result<()> {
            let len = packet.len();
            tx.send_owned(packet)
                .map_err(|_| SolidTcpError::ChannelClosed)?;
            proxy.stats.record_sent(len);
            Ok(())
        };
        if conn.upload_ready() && (self.ready.write || !self.interests.write) {
            match conn.write_upload(&mut self.socket) {
                Ok(_) => {
                    self.stalled = None;
                    if let Some(packet) = conn.reopen_window() {
                        send(packet?)?;
                    }
                }
                Err(e) if is_transient(&e) => (),
                Err(e) => return Err(e.into()),
            }
        }
        if conn.upload_ready() {
            let due = self.stalled.get_or_insert(now + PROXY_WRITE_STALL_TIMEOUT);
            if now >= *due {
                return Err(io::Error::from(io::ErrorKind::TimedOut).into());
            }
        } else if !self.write_closed && conn.upload_finished() {
            let _ = self.socket.shutdown(Shutdown::Write);
            self.write_closed = true;
        }
        if self.ready.read && conn.can_read_proxy() {
            let len = scratch.len().min(conn.send_capacity());
            match self.socket.read(&mut scratch[..len]) {
                Ok(0) => conn.finish_response(),
                Ok(n) => {
                    if !conn.enqueue_response(&scratch[..n]) {
                        return Err(SolidTcpError::ChannelClosed);
                    }
                }
                Err(e) if is_transient(&e) => (),
                Err(e) => return Err(e.into()),
            }
        }
        let mut exhausted = true;
        for _ in 0..16 {
            let Some(packet) = conn.next_response_packet(now) else {
                exhausted = false;
                break;
            };
            send(packet?)?;
        }
        self.deadline = if exhausted {
            Some(now)
        } else {
            conn.response_deadline()
                .into_iter()
                .chain(self.stalled)
                .min()
        };
        self.interests = Events {
            read: conn.can_read_proxy(),
            write: conn.upload_ready(),
        };
        Ok(!conn.reader_finished())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{SolidStack, TcpFlags, TcpInfo, TransportInfo, parse_packet};
    use super::*;
    use socket2::SockRef;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        SockRef::from(&listener).set_recv_buffer_size(8192).unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        (sender, peer)
    }

    fn attach(
        stack: &SolidStack,
        socket: TcpStream,
        port: u16,
        bytes: &[u8],
    ) -> Arc<RwLock<TcpConnection>> {
        let mut segment = TcpInfo {
            src_port: port,
            dst_port: 443,
            seq: 123,
            ack: 0,
            flags: TcpFlags::syn_only(),
            window: 4096,
            mss: None,
            payload_len: 0,
        };
        let conn = stack
            .tcp_manager
            .handle_syn(
                (Ipv4Addr::LOCALHOST, port).into(),
                (Ipv4Addr::new(203, 0, 113, 1), 443).into(),
                &segment,
                None,
            )
            .unwrap();
        segment.seq += 1;
        segment.ack = conn.read().snd_nxt();
        segment.flags = TcpFlags::psh_ack();
        segment.payload_len = bytes.len();
        conn.write().process(&segment, bytes).unwrap();
        stack
            .tcp_relays
            .insert(
                &stack.clone_for_proxy(),
                Arc::clone(&conn),
                socket,
                ProxySlot::acquire().unwrap(),
            )
            .unwrap();
        conn
    }

    #[test]
    fn a_blocked_socket_cannot_stall_its_group_or_lose_the_queued_suffix() {
        let (tx, _rx) = mpsc::channel();
        let mut stack = SolidStack::with_defaults();
        stack.set_tun_tx(tx);
        stack.start();
        let (mut socket, mut peer) = socket_pair();
        SockRef::from(&peer).set_recv_buffer_size(8192).unwrap();
        SockRef::from(&socket).set_send_buffer_size(4096).unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut sent = 0;
        let padding = [0x5a; 16384];
        // A delayed ACK can free the send buffer after a transient WouldBlock.
        // Wait for sustained backpressure before handing this flow to the relay.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match socket.write(&padding) {
                Ok(0) => panic!("socket closed while filling send buffer"),
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let writable = Events {
                        read: false,
                        write: true,
                    };
                    let [ready] = crate::common::readiness::wait(
                        [&socket],
                        [writable],
                        Duration::from_millis(250),
                    )
                    .unwrap();
                    if !ready.write {
                        break;
                    }
                }
                Err(e) => panic!("could not fill send buffer: {e}"),
            }
            assert!(sent < 8 * 1024 * 1024 && Instant::now() < deadline);
        }
        let payload: Vec<u8> = (0..65535).map(|i| (i % 251) as u8).collect();
        let slow = attach(&stack, socket, 40000, &payload);
        let mut others = Vec::new();
        for i in 1..=*PARALLELISM {
            let (sender, mut receiver) = socket_pair();
            attach(&stack, sender, 40000 + i as u16, b"ready");
            let mut data = [0; 5];
            receiver.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ready");
            others.push(receiver);
        }
        assert_eq!(stack.tcp_relays.worker_count(), *PARALLELISM);
        assert!(slow.read().queued_bytes() > 0);
        let mut data = vec![0; sent + payload.len()];
        peer.read_exact(&mut data).unwrap();
        assert!(data[..sent].iter().all(|&b| b == 0x5a));
        assert_eq!(&data[sent..], &payload);
        stack.stop();
    }

    #[test]
    fn a_permanent_write_failure_resets_and_releases_only_its_flow() {
        let (tx, rx) = mpsc::channel();
        let mut stack = SolidStack::with_defaults();
        stack.set_tun_tx(tx);
        stack.start();
        let (sender, _receiver) = socket_pair();
        sender.shutdown(Shutdown::Write).unwrap();
        let failed = attach(&stack, sender, 41000, b"pending");
        let packet = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(parse_packet(&packet).unwrap().transport, TransportInfo::Tcp(t) if t.flags.rst && t.dst_port == 41000)
        );
        assert!(failed.read().is_closed());
        assert_eq!(stack.connection_count(), 0);
        let deadline = Instant::now() + Duration::from_secs(3);
        while stack.tcp_relays.worker_count() != 0 {
            assert!(
                Instant::now() < deadline,
                "relay held its wake socket after retirement"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        stack.stop();
    }
}
