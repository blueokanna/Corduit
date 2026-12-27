//! Native UDP listeners share bounded queues and flow ownership. The protocol
//! supplies the destination and the wire format of replies.
use super::session::Session;
use crate::common::{CancellationToken, datagram::Frame, stream::RELAY_THREAD_STACK};
use crate::engine::connection_tracker::{ConnectionHandle, ConnectionTracker};
use crate::engine::error::Result;
use crate::engine::outbound::{ReplyAddress, TargetAddr, UdpReplySink};
use crate::engine::routing::{DatagramProtocols, Network, RouteDecision};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const WORKERS: usize = 4;
const QUEUE: usize = 16;
const FLOWS: usize = 128;
const POLL: Duration = Duration::from_millis(100);

// Transport address is routing metadata. A validated protocol session can
// keep its queue and origin mapping when the peer's NAT port changes.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub(super) enum Client {
    Socket(SocketAddr),
    Session([u8; 16]),
}

type Flows = Arc<Mutex<HashMap<(Client, TargetAddr), Flow>>>;

pub(super) trait Protocol: Send + Sync + 'static {
    type Metadata: Send;

    fn receive(
        &self,
        socket: &UdpSocket,
        buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr, Self::Metadata)>>;
    fn prepare<'a>(
        &self,
        peer: SocketAddr,
        _meta: &mut Self::Metadata,
        packet: &'a mut [u8],
    ) -> Result<(Client, &'a [u8])> {
        Ok((Client::Socket(peer), packet))
    }
    fn decode<'a>(
        &self,
        meta: Self::Metadata,
        packet: &'a mut [u8],
    ) -> Result<(TargetAddr, &'a [u8])>;
    fn respond(
        &self,
        client: Client,
        target: &TargetAddr,
        source: &TargetAddr,
        data: &[u8],
    ) -> bool;
    fn shutdown(&self) {}
}

struct Flow {
    active: Arc<Mutex<Instant>>,
    idle_timeout: Duration,
    handle: ConnectionHandle,
    cancel: CancellationToken,
    sink: Arc<UdpReplySink>,
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub(super) struct Datagrams<P: Protocol> {
    protocol: Arc<P>,
    stop: CancellationToken,
    receiver: Option<JoinHandle<()>>,
    tables: Vec<Flows>,
}

impl<P: Protocol> Drop for Datagrams<P> {
    fn drop(&mut self) {
        self.stop.cancel();
        self.protocol.shutdown();
        if let Some(thread) = self.receiver.take() {
            let _ = thread.join();
        }
        // A blocked outbound owns neither the listener nor the registration.
        for table in &self.tables {
            let flows = std::mem::take(&mut *table.lock());
            drop(flows);
        }
    }
}

impl<P: Protocol> Datagrams<P> {
    pub(super) fn start(
        socket: UdpSocket,
        protocol: P,
        session: Session,
        ready: Arc<RwLock<bool>>,
    ) -> Result<Self> {
        socket.set_read_timeout(Some(POLL))?;
        socket.set_write_timeout(Some(POLL))?;
        let protocol = Arc::new(protocol);
        let mut runtime = Self {
            protocol: protocol.clone(),
            stop: CancellationToken::new(),
            receiver: None,
            tables: Vec::with_capacity(WORKERS),
        };
        let mut queues = Vec::with_capacity(WORKERS);
        let tracker = session.outbounds.connection_tracker();
        for _ in 0..WORKERS {
            let (tx, rx) = mpsc::sync_channel(QUEUE);
            let worker = Worker {
                protocol: protocol.clone(),
                session: session.clone(),
                stop: runtime.stop.clone(),
                flows: Arc::default(),
                protocols: DatagramProtocols::with_idle_timeout(tracker.udp_idle_timeout()),
                tracker: tracker.clone(),
            };
            runtime.tables.push(worker.flows.clone());
            thread::Builder::new()
                .name("corduit-udp-submit".into())
                .stack_size(RELAY_THREAD_STACK)
                .spawn(move || worker.run(rx))?;
            queues.push(tx);
        }
        let stop = runtime.stop.clone();
        runtime.receiver = Some(
            thread::Builder::new()
                .name("corduit-udp-listener".into())
                .stack_size(RELAY_THREAD_STACK)
                .spawn(move || {
                    let hash = RandomState::new();
                    let mut buf = vec![0; u16::MAX as usize];
                    while !stop.is_cancelled() {
                        match protocol.receive(&socket, &mut buf) {
                            Ok(Some((n, peer, mut meta)))
                                if ready.try_read().is_some_and(|r| *r) =>
                            {
                                let Ok((client, payload)) =
                                    protocol.prepare(peer, &mut meta, &mut buf[..n])
                                else {
                                    continue;
                                };
                                let shard = hash.hash_one(client) as usize % WORKERS;
                                let _ = queues[shard].try_send((
                                    peer,
                                    client,
                                    meta,
                                    Frame::copy_from(payload),
                                ));
                            }
                            Ok(_) => (),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::TimedOut
                                        | ErrorKind::WouldBlock
                                        | ErrorKind::Interrupted
                                        | ErrorKind::ConnectionReset
                                ) => {}
                            Err(_) => {
                                stop.wait(POLL);
                            }
                        }
                    }
                })?,
        );
        Ok(runtime)
    }
}

struct Worker<P> {
    protocol: Arc<P>,
    session: Session,
    stop: CancellationToken,
    flows: Flows,
    protocols: DatagramProtocols<(Client, TargetAddr)>,
    tracker: Arc<ConnectionTracker>,
}

impl<P: Protocol> Worker<P> {
    fn run(mut self, rx: mpsc::Receiver<(SocketAddr, Client, P::Metadata, Frame)>) {
        let mut sweep = Instant::now();
        while !self.stop.is_cancelled() {
            if sweep.elapsed() >= Duration::from_secs(1) {
                self.protocols
                    .set_idle_timeout(self.tracker.udp_idle_timeout());
                self.flows.lock().retain(|_, flow| {
                    !flow.cancel.is_cancelled() && flow.active.lock().elapsed() < flow.idle_timeout
                });
                sweep = Instant::now();
            }
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok((peer, client, meta, mut packet)) => {
                    self.session.peer = peer;
                    if let Ok((target, payload)) = self.protocol.decode(meta, &mut packet) {
                        self.submit(client, target, payload);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    fn submit(&mut self, client: Client, target: TargetAddr, payload: &[u8]) {
        if self.stop.is_cancelled() {
            return;
        }
        let key = (client, target.clone());
        let protocol = self.protocols.inspect_from(
            &self.session.router,
            &key,
            &target,
            payload,
            self.session.peer.ip(),
            None,
        );
        if protocol.deferred() {
            return;
        }
        let decision = self
            .session
            .route_for_delivery(&target, Network::Udp, false, &protocol);
        let Some(proxy) = self
            .session
            .outbounds
            .get_proxy(&decision.outbound)
            .filter(|p| p.supports_udp())
        else {
            self.flows.lock().remove(&key);
            return;
        };
        let (sink, cancel, fresh) = {
            let mut flows = self.flows.lock();
            if self.stop.is_cancelled() {
                return;
            }
            if flows.get(&key).is_some_and(|f| {
                f.cancel.is_cancelled()
                    || f.handle.connection().outbound_tag != decision.outbound
                    || f.active.lock().elapsed() >= f.idle_timeout
            }) {
                flows.remove(&key);
            }
            let full = flows.len() >= FLOWS;
            let (flow, fresh) = match flows.entry(key.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => (entry.into_mut(), false),
                std::collections::hash_map::Entry::Vacant(_) if full => return,
                std::collections::hash_map::Entry::Vacant(entry) => {
                    (entry.insert(self.open(client, &target, &decision)), true)
                }
            };
            (flow.sink.clone(), flow.cancel.clone(), fresh)
        };
        let mut uploaded = 0;
        let sent = !cancel.is_cancelled()
            && protocol
                .submit(proxy.as_ref(), &target, payload, &sink, |len| {
                    uploaded += len
                })
                .is_ok();
        if !sent && uploaded == 0 {
            if fresh {
                self.flows.lock().remove(&key);
            }
        } else if let Some(flow) = self.flows.lock().get(&key) {
            flow.handle.add_upload(uploaded as u64);
            *flow.active.lock() = Instant::now();
        }
    }

    fn open(&self, client: Client, target: &TargetAddr, decision: &RouteDecision) -> Flow {
        let tracker = self.tracker.clone();
        let idle_timeout = tracker.udp_idle_timeout();
        let tracked = tracker.track(self.session.record(target, true, Some(decision)));
        let handle = ConnectionHandle::new(tracker.clone(), tracked.clone());
        let cancel = tracked.cancellation_token();
        let active = Arc::new(Mutex::new(Instant::now()));
        let seen = active.clone();
        let stopped = cancel.clone();
        let stop = self.stop.clone();
        let protocol = self.protocol.clone();
        let target = target.clone();
        let address = match client {
            Client::Socket(_) => ReplyAddress::Original,
            Client::Session(_) => ReplyAddress::PreferIp,
        };
        let sink = UdpReplySink::with_source_preference(tracker, address, move |source, data| {
            if !stop.is_cancelled()
                && !stopped.is_cancelled()
                && protocol.respond(client, &target, source, data)
            {
                tracked.add_download(data.len() as u64);
                *seen.lock() = Instant::now();
            }
        });
        Flow {
            idle_timeout,
            active,
            handle,
            cancel,
            sink,
        }
    }
}
