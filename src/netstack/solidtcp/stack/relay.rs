//! One receive loop per stack. A connected loopback socket wakes poll on admission and stop.
use super::{
    NatKey, Result, SolidStack, SolidTcpError, StackProxy, UdpAssociation, UdpManager, build_udp,
    socks5_udp_header_len,
};
use crate::common::datagram::Frame;
#[cfg(any(unix, windows))]
use crate::common::readiness::{Events, PollSet};
use crate::netstack::solidtcp::udp::UdpSession;
use parking_lot::{Condvar, Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const MAX_ASSOCIATIONS: usize = 1024;
const MAX_OPENING: usize = 64;
const MAX_DIALERS: usize = 4;
const MAX_PENDING_BYTES: usize = 1024 * 1024;
const MAX_PENDING_PER_FLOW: usize = 8;
const RECHECK: Duration = Duration::from_secs(1);
const WORKER_IDLE: Duration = Duration::from_secs(3);

fn missing_lease(stack: &SolidStack, key: NatKey) -> Result<()> {
    stack.stats.udp_lease_drops.fetch_add(1, Ordering::Relaxed);
    stack.stats.record_dropped();
    if matches!(key.dst.ip(), std::net::IpAddr::V4(ip) if !stack.fake_ip_pool.is_allocatable(ip)) {
        tracing::debug!(address = %key.dst, "Dropping UDP to a reserved TUN address outside DNS interception");
    } else if let Some(suppressed) = stack.fake_ip_miss_log.admit() {
        tracing::warn!(address=%key.dst,suppressed,"Dropping UDP without a matching fake-IP lease or live association");
    }
    Ok(())
}

struct Pending {
    deadline: Instant,
    dscp: u8,
    domain: Option<Arc<str>>,
    frames: Vec<OutboundFrame>,
}

struct OutboundFrame {
    frame: Frame,
    payload_len: usize,
    original_len: usize,
}

struct Active {
    domain: Option<Arc<str>>,
    transport: UdpAssociation,
    session: Arc<RwLock<UdpSession>>,
}

impl Active {
    fn send(&self, packet: OutboundFrame, shared: &Shared) -> Result<bool> {
        let mut session = self.session.write();
        if !session.is_active() || session.is_timed_out(shared.idle) {
            return Ok(false);
        }
        self.transport.send(packet.frame, packet.original_len)?;
        session.record_sent(packet.payload_len);
        shared.sessions.count_sent(packet.payload_len);
        Ok(true)
    }

    fn expired(&self, timeout: Duration) -> bool {
        let session = self.session.read();
        !session.is_active() || session.is_timed_out(timeout)
    }
}

#[derive(Default)]
struct Table {
    flows: HashMap<NatKey, Arc<Active>>,
    opening: HashMap<NatKey, Pending>,
    queue: VecDeque<NatKey>,
    dialers: usize,
    pending_bytes: usize,
}

#[derive(Default)]
pub(super) struct Relays {
    worker: Mutex<Option<Worker>>,
}

impl Relays {
    pub(super) fn submit(
        &self,
        stack: &SolidStack,
        key: NatKey,
        domain: Option<Arc<str>>,
        payload: &[u8],
        dscp: u8,
        headers: &[u8],
    ) -> Result<()> {
        let mut state = self.worker.lock();
        if !stack.is_running() {
            return Err(SolidTcpError::DeviceNotReady);
        }
        // Admission and retirement commit under the same lock. A worker that
        // has decided to exit cannot accept a final packet into a dead queue.
        let current = state.as_ref().and_then(|worker| worker.shared.upgrade());
        let fake =
            matches!(key.dst.ip(),std::net::IpAddr::V4(ip) if stack.fake_ip_pool.is_fake_ip(ip));
        // A lease can expire during a live UDP exchange. Only the original
        // tuple may continue, and only on its existing transport. Never let
        // recycling an address change the destination of an open association.
        if fake && domain.is_none() && current.is_none() {
            return missing_lease(stack, key);
        }
        let fresh;
        let (shared, mut table) = 'admit: {
            if let Some(live) = &current {
                let table = live.table.lock();
                if live.running.load(Ordering::Acquire)
                    && !state.as_ref().unwrap().task.is_finished()
                {
                    break 'admit (live, table);
                }
            }
            if let Some(previous) = state.take() {
                previous.stop();
            }
            drop(current);
            let (worker, live) = Worker::start(stack)?;
            *state = Some(worker);
            fresh = live;
            (&fresh, fresh.table.lock())
        };
        let worker = state.as_mut().unwrap();
        let frame = |name: Option<&str>| OutboundFrame {
            frame: UdpAssociation::frame(key.dst, name, payload, headers),
            payload_len: payload.len(),
            original_len: headers.len(),
        };
        if let Some(flow) = table.flows.get(&key) {
            if fake && domain.is_some() && flow.domain != domain && !flow.expired(shared.idle) {
                return missing_lease(stack, key);
            }
            let name = if fake {
                flow.domain.as_deref()
            } else {
                domain.as_deref()
            };
            if flow.send(frame(name), shared)? {
                return Ok(());
            }
            shared.sessions.remove_if_current(key, &flow.session);
            table.flows.remove(&key);
            shared.notify();
        }
        if fake && (domain.is_none() || table.opening.get(&key).is_some_and(|p| p.domain != domain))
        {
            return missing_lease(stack, key);
        }
        match table.opening.get(&key) {
            Some(pending) if pending.frames.len() >= MAX_PENDING_PER_FLOW => {
                stack
                    .stats
                    .udp_relay_admission_drops
                    .fetch_add(1, Ordering::Relaxed);
                return Err(SolidTcpError::UdpError("UDP flow queue full".into()));
            }
            None if table.opening.len() >= MAX_OPENING
                || table.flows.len() + table.opening.len()
                    >= MAX_ASSOCIATIONS.min(stack.config.udp.max_sessions) =>
            {
                stack
                    .stats
                    .udp_relay_admission_drops
                    .fetch_add(1, Ordering::Relaxed);
                return Err(SolidTcpError::UdpError(
                    "UDP association limit reached".into(),
                ));
            }
            _ => {}
        }
        let frame = frame(domain.as_deref());
        let bytes = frame.frame.capacity();
        if bytes > MAX_PENDING_BYTES - table.pending_bytes {
            stack
                .stats
                .udp_relay_admission_drops
                .fetch_add(1, Ordering::Relaxed);
            return Err(SolidTcpError::UdpError(
                "UDP handshake byte limit reached".into(),
            ));
        }
        if let Some(pending) = table.opening.get_mut(&key) {
            pending.frames.push(frame);
        } else {
            if table.dialers < MAX_DIALERS && table.dialers <= table.opening.len() {
                worker.dialers.retain(|task| !task.is_finished());
                let dialer = Arc::clone(shared);
                let task = std::thread::Builder::new()
                    .name("tun-udp-open".into())
                    .stack_size(256 * 1024)
                    .spawn(move || dialer.dial())?;
                table.dialers += 1;
                worker.dialers.push(task);
            }
            table.opening.insert(
                key,
                Pending {
                    deadline: Instant::now() + super::PROXY_HANDSHAKE_TIMEOUT,
                    dscp,
                    domain,
                    frames: vec![frame],
                },
            );
            table.queue.push_back(key);
            shared.jobs.notify_one();
        }
        table.pending_bytes += bytes;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn retired(&self) -> bool {
        self.worker.lock().as_ref().is_some_and(|worker| {
            worker.shared.upgrade().is_none()
                && worker.task.is_finished()
                && worker.dialers.iter().all(JoinHandle::is_finished)
        })
    }

    pub(super) fn stop(&self) {
        if let Some(worker) = self.worker.lock().take() {
            worker.stop();
        }
    }
}

struct Worker {
    shared: Weak<Shared>,
    dialers: Vec<JoinHandle<()>>,
    task: JoinHandle<()>,
}

impl Worker {
    fn start(stack: &SolidStack) -> io::Result<(Self, Arc<Shared>)> {
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        wake.connect(wake.local_addr()?)?;
        wake.set_nonblocking(true)?;
        let shared = Arc::new(Shared {
            table: Mutex::default(),
            jobs: Condvar::new(),
            wake,
            running: AtomicBool::new(true),
            proxy: stack.clone_for_proxy(),
            sessions: Arc::clone(&stack.udp_manager),
            idle: stack
                .config
                .udp
                .session_timeout
                .min(super::UDP_ASSOCIATION_IDLE),
        });
        let reader = Arc::clone(&shared);
        let task = std::thread::Builder::new()
            .name("tun-udp-replies".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                if let Err(error) = reader.run() {
                    tracing::warn!(%error, "TUN UDP reply worker stopped");
                }
            })?;
        let worker = Self {
            shared: Arc::downgrade(&shared),
            dialers: Vec::new(),
            task,
        };
        Ok((worker, shared))
    }

    fn stop(self) {
        if let Some(shared) = self.shared.upgrade() {
            let guard = shared.table.lock();
            shared.running.store(false, Ordering::Release);
            shared.jobs.notify_all();
            drop(guard);
            shared.notify();
        }
        for task in self.dialers.into_iter().chain([self.task]) {
            if task.join().is_err() {
                tracing::error!("TUN UDP worker panicked");
            }
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        for (key, flow) in &self.table.get_mut().flows {
            self.sessions.remove_if_current(*key, &flow.session);
        }
    }
}

struct Shared {
    table: Mutex<Table>,
    jobs: Condvar,
    wake: UdpSocket,
    running: AtomicBool,
    proxy: StackProxy,
    sessions: Arc<UdpManager>,
    idle: Duration,
}

impl Shared {
    fn notify(&self) {
        let _ = self.wake.send(&[1]);
    }

    fn open(&self, deadline: Instant, flow: super::Flow) -> Result<UdpAssociation> {
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|t| !t.is_zero())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
        };
        let socket = crate::common::socket::connect(
            &self.proxy.proxy_addr,
            remaining()?.min(Duration::from_secs(1)),
        )?;
        self.proxy
            .open_udp_association(socket, flow, &self.running, remaining()?)
    }

    fn dial(&self) {
        loop {
            let (key, deadline, dscp) = {
                let mut table = self.table.lock();
                self.jobs.wait_while_for(
                    &mut table,
                    |t| t.queue.is_empty() && self.running.load(Ordering::Acquire),
                    WORKER_IDLE,
                );
                if !self.running.load(Ordering::Acquire) || table.queue.is_empty() {
                    table.dialers -= 1;
                    return;
                }
                let key = table.queue.pop_front().unwrap();
                let pending = &table.opening[&key];
                (key, pending.deadline, pending.dscp)
            };
            let flow = super::Flow {
                src: key.src,
                dst: key.dst,
                dscp,
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.open(deadline, flow)
            }))
            .unwrap_or_else(|_| Err(SolidTcpError::UdpError("UDP handshake panicked".into())));
            let mut table = self.table.lock();
            if !self.running.load(Ordering::Acquire) {
                return;
            }
            let pending = table.opening.remove(&key).unwrap();
            table.pending_bytes -= pending
                .frames
                .iter()
                .map(|packet| packet.frame.capacity())
                .sum::<usize>();
            let result = result.and_then(|transport| {
                let session = self.sessions.get_or_create_session(
                    key.src,
                    key.dst,
                    pending.domain.as_deref().map(str::to_owned),
                )?;
                if let Some(feedback) = &transport.feedback {
                    let _ = feedback.session.set(Arc::downgrade(&session));
                }
                Ok(Active {
                    transport,
                    session,
                    domain: pending.domain,
                })
            });
            let flow = match result {
                Ok(flow) => flow,
                Err(error) => {
                    tracing::debug!(%error, ?key, "UDP association failed");
                    for _ in pending.frames {
                        self.proxy.stats.record_dropped();
                    }
                    continue;
                }
            };
            // Drain the bounded prefix before publishing the flow to newer senders.
            let mut sent = false;
            for frame in pending.frames {
                if matches!(flow.send(frame, self), Ok(true)) {
                    sent = true;
                } else {
                    self.proxy.stats.record_dropped();
                }
            }
            if !sent || flow.expired(self.idle) {
                self.sessions.remove_if_current(key, &flow.session);
                continue;
            }
            table.flows.insert(key, Arc::new(flow));
            let admitted = deadline - super::PROXY_HANDSHAKE_TIMEOUT;
            self.proxy
                .stats
                .udp_relay_open_ns
                .fetch_add(admitted.elapsed().as_nanos() as u64, Ordering::Relaxed);
            self.proxy
                .stats
                .udp_relay_opened
                .fetch_add(1, Ordering::Relaxed);
            drop(table);
            self.notify();
        }
    }

    fn run(&self) -> io::Result<()> {
        let mut active = Vec::new();
        let mut refresh = true;
        let mut next_sweep = Instant::now();
        let mut empty_since = None;
        #[cfg(any(unix, windows))]
        let (mut poll, mut wake) = (PollSet::default(), None);
        while self.running.load(Ordering::Acquire) {
            let sweep = Instant::now() >= next_sweep;
            if refresh || sweep {
                active.clear();
                let mut table = self.table.lock();
                if sweep {
                    table.flows.retain(|key, flow| {
                        if !flow.expired(self.idle) {
                            return true;
                        }
                        self.sessions.remove_if_current(*key, &flow.session);
                        false
                    });
                    next_sweep =
                        Instant::now() + self.idle.clamp(Duration::from_millis(50), RECHECK);
                }
                if table.flows.is_empty() && table.opening.is_empty() {
                    let since = empty_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= WORKER_IDLE {
                        self.running.store(false, Ordering::Release);
                        self.jobs.notify_all();
                        return Ok(());
                    }
                    next_sweep = *since + WORKER_IDLE;
                } else if empty_since.take().is_some() {
                    next_sweep =
                        Instant::now() + self.idle.clamp(Duration::from_millis(50), RECHECK);
                }
                active.extend(
                    table
                        .flows
                        .iter()
                        .map(|(&key, flow)| (key, Arc::clone(flow), None::<usize>, None::<usize>)),
                );
                drop(table);
                #[cfg(any(unix, windows))]
                {
                    poll.clear();
                    let read = Events {
                        read: true,
                        write: false,
                    };
                    wake = poll.watch(&self.wake, read);
                    for (_, flow, data, control) in &mut active {
                        *data = poll.watch(&flow.transport.socket, read);
                        *control = poll.watch(&flow.transport.control, read);
                    }
                }
            }
            #[cfg(any(unix, windows))]
            {
                match poll.poll(next_sweep.saturating_duration_since(Instant::now())) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                }
                refresh = poll.ready(wake).read;
            }
            #[cfg(not(any(unix, windows)))]
            {
                std::thread::sleep(Duration::from_millis(10));
                refresh = true;
            }
            if refresh {
                for _ in 0..MAX_ASSOCIATIONS {
                    if self.wake.recv(&mut [0]).is_err() {
                        break;
                    }
                }
            }
            for (key, flow, data, control) in &active {
                if !self.running.load(Ordering::Acquire) {
                    return Ok(());
                }
                #[cfg(any(unix, windows))]
                let (ready, closed) = (poll.ready(*data).read, poll.ready(*control).read);
                #[cfg(not(any(unix, windows)))]
                let (ready, closed) = (
                    true,
                    !matches!(flow.transport.control.peek(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock),
                );
                if closed || (ready && self.drain(*key, flow).is_err()) {
                    let mut table = self.table.lock();
                    // Poll may still reference the previous association for this tuple.
                    if table
                        .flows
                        .get(key)
                        .is_some_and(|current| Arc::ptr_eq(current, flow))
                    {
                        table.flows.remove(key);
                        self.sessions.remove_if_current(*key, &flow.session);
                    }
                    refresh = true;
                }
            }
        }
        Ok(())
    }

    fn drain(&self, key: NatKey, flow: &Active) -> io::Result<()> {
        for _ in 0..8 {
            let buf = match crate::common::datagram::recv_ready(&flow.transport.socket) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            let Some(header) = socks5_udp_header_len(&buf) else {
                continue;
            };
            let payload = &buf[header..];
            let Ok(packet) = build_udp(
                key.dst.ip(),
                key.src.ip(),
                key.dst.port(),
                key.src.port(),
                payload,
            ) else {
                continue;
            };
            let mut session = flow.session.write();
            if !session.is_active() || session.is_timed_out(self.idle) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            session.record_recv(payload.len());
            self.sessions.count_recv(payload.len());
            let len = packet.len();
            if let Some(tx) = &self.proxy.tun_tx {
                tx.send_owned(packet)
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                self.proxy.stats.record_sent(len);
            }
        }
        Ok(())
    }
}
