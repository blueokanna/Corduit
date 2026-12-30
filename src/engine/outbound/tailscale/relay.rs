//! One TLS owner per active DERP region. A slow TLS handshake, read or write
//! cannot hold the UDP driver or a netmap lock. Private service publishers
//! also listen on their configured alternate regions for isolated callers.
use super::*;
use crate::common::driver_wake::DriverWake;
use crate::protocol::tailscale::map::DerpRegion;
use std::sync::atomic::AtomicU8;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

const REGIONS: usize = 8;
const QUEUE_BYTES: usize = 256 * 1024;
const IDLE: Duration = Duration::from_secs(90);
const DIAL: Duration = Duration::from_secs(5);
const HEARTBEAT: Duration = Duration::from_secs(30);

const CONNECTING: u8 = 0;
const CONNECTED: u8 = 1;
const UNHEALTHY: u8 = 2;
const UNAVAILABLE: u8 = 3;

#[derive(Clone, Copy)]
pub(super) struct Source {
    pub(super) key: [u8; 32],
    pub(super) region: i64,
    pub(super) connection: u64,
}

/// A region Pong only confirms our link to the server. A private peer may
/// disappear or restart behind that server while its session keys still look
/// valid. Keep one passive WireGuard timer per peer, never an idle ping loop.
#[derive(Default)]
pub(super) enum Activity {
    #[default]
    Idle,
    ReplyDue(Instant),
    Awaiting(Instant),
    Departed,
}

impl Activity {
    const REPLY: Duration = Duration::from_secs(crate::protocol::wireguard::KEEPALIVE_TIMEOUT);
    const SILENCE: Duration = Duration::from_secs(
        crate::protocol::wireguard::KEEPALIVE_TIMEOUT + crate::protocol::wireguard::REKEY_TIMEOUT,
    );

    pub(super) fn sent(&mut self, now: Instant) {
        if !matches!(self, Self::Awaiting(_) | Self::Departed) {
            *self = Self::Awaiting(now + Self::SILENCE);
        }
    }

    pub(super) fn received(&mut self, data: bool, now: Instant) {
        if matches!(self, Self::ReplyDue(_) | Self::Departed) {
            return;
        }
        if data {
            *self = Self::ReplyDue(now + Self::REPLY);
        } else {
            *self = Self::Idle;
        }
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if matches!(self, Self::Awaiting(at) if now >= *at) {
            *self = Self::Departed;
        }
    }

    pub(super) fn stale(&self, now: Instant) -> bool {
        matches!(self, Self::Departed) || matches!(self, Self::Awaiting(at) if now >= *at)
    }
}

#[derive(Default)]
struct RegionStats {
    state: AtomicU8,
    // Zero while disconnected. Unlike the local connection count, this ID
    // also changes when an idle region is retired and opened again.
    connection: AtomicU64,
    connections: AtomicU64,
    send_drops: AtomicU64,
    receive_drops: AtomicU64,
    pings: AtomicU64,
    peer_gone: AtomicU64,
}

#[derive(nextjson::NsonSerialize)]
pub struct RegionStatus {
    pub id: i64,
    pub preferred: bool,
    pub state: &'static str,
    pub connections: u64,
    pub send_drops: u64,
    pub receive_drops: u64,
    pub pings: u64,
    pub peer_gone: u64,
}

// Only redundant datagrams cross two worker queues. Share their existing
// allocation without adding reference counting to ordinary relay traffic.
enum Payload {
    Owned(Vec<u8>),
    Shared(Arc<Vec<u8>>),
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Owned(bytes) => bytes,
            Self::Shared(bytes) => bytes,
        }
    }
}

struct Packet {
    dst: [u8; 32],
    data: Payload,
    // Only private WireGuard transport is bound to an authenticated link.
    connection: u64,
    created: Instant,
    generation: u64,
    service_revision: Option<u64>,
}

impl Packet {
    // The IP stack reserves room for WireGuard framing. Move that allocation
    // into the queue, including its small alignment slack. Do not let a short
    // packet retain an oversized backing buffer against the regional budget.
    fn payload(mut data: Vec<u8>, limit: usize) -> Option<Vec<u8>> {
        if data.len() > limit {
            return None;
        }
        if data.capacity() > limit {
            data.shrink_to_fit();
        }
        Some(data)
    }

    fn current(&self, runtime: &Runtime, connection: u64) -> bool {
        (self.connection == 0 || self.connection == connection)
            && self.created.elapsed() <= HANDSHAKE_RETRY
            && runtime.active()
            && self.service_revision.is_none_or(|revision| {
                runtime
                    .policy
                    .as_ref()
                    .is_some_and(|policy| policy.lock().revision() == Some(revision))
            })
            && self.generation == runtime.generation.load(Ordering::Acquire)
    }
}

struct Link {
    region: Arc<DerpRegion>,
    preferred: bool,
    stats: Arc<RegionStats>,
    used: Instant,
    outbound: SyncSender<Packet>,
    wake: Arc<DriverWake>,
    inbound: Receiver<(u64, DerpEvent)>,
    cancel: CancellationToken,
    worker: JoinHandle<()>,
}

impl Link {
    fn send(&self, packet: Packet) -> std::result::Result<(), TrySendError<Packet>> {
        self.outbound.try_send(packet)?;
        self.wake.notify();
        Ok(())
    }
}

struct WorkerIo {
    rx: Receiver<Packet>,
    tx: SyncSender<(u64, DerpEvent)>,
    wake: Arc<DriverWake>,
    // Both stacks are serviced by the same driver. Reuse one of its signal
    // sockets for all regions, with no per-packet access to the link list.
    driver: Option<Arc<IpLink>>,
}

#[derive(Default)]
pub(super) struct Relays {
    home: Option<i64>,
    pub(super) redundant_udp: bool,
    // Private rosters have no control server to announce a home change.
    // Both sides try the same configured region order during an outage.
    private_regions: Vec<i64>,
    // Sorted by the netmap's BTreeMap. Resolve the peer's home without
    // locking the control plane on every relayed datagram.
    managed_regions: Vec<i64>,
    links: Vec<Link>,
    retiring: Vec<JoinHandle<()>>,
    maintenance: Option<Instant>,
}

impl Relays {
    // Both local IP stacks emit UDP directly after the IP header. Never
    // replicate TCP, keepalives, discovery or handshake traffic.
    pub(super) fn protects_udp(&self, packet: &[u8]) -> bool {
        self.redundant_udp
            && self.private_regions.len() >= 2
            && match packet.first().map(|b| b >> 4) {
                Some(4) => {
                    packet.len() >= 28
                        && packet[0] == 0x45
                        && packet[9] == 17
                        && packet[6] & 0x3f == 0
                        && packet[7] == 0
                }
                Some(6) => packet.len() >= 48 && packet[6] == 17,
                _ => false,
            }
    }

    pub(super) fn available(&self) -> bool {
        self.home.is_some()
    }

    pub(super) fn status(&self) -> Vec<RegionStatus> {
        let mut result: Vec<_> = self
            .links
            .iter()
            .map(|link| RegionStatus {
                id: link.region.id,
                preferred: link.preferred,
                state: match link.stats.state.load(Ordering::Acquire) {
                    CONNECTING => "connecting",
                    CONNECTED => "connected",
                    UNHEALTHY => "unhealthy",
                    _ => "unavailable",
                },
                connections: link.stats.connections.load(Ordering::Relaxed),
                send_drops: link.stats.send_drops.load(Ordering::Relaxed),
                receive_drops: link.stats.receive_drops.load(Ordering::Relaxed),
                pings: link.stats.pings.load(Ordering::Relaxed),
                peer_gone: link.stats.peer_gone.load(Ordering::Relaxed),
            })
            .collect();
        result.sort_unstable_by_key(|s| s.id);
        result
    }

    fn retire(&mut self, index: usize) {
        let link = self.links.swap_remove(index);
        link.cancel.cancel();
        link.wake.notify();
        self.retiring.push(link.worker);
    }

    pub(super) fn sync(&mut self, snapshot: &ControlMap, private: bool) {
        let map = &snapshot.network;
        self.home = map.home_region().map(|r| r.id);
        self.private_regions.clear();
        self.managed_regions.clear();
        if private {
            self.private_regions.extend(map.derp.keys().copied());
        } else {
            self.managed_regions.extend(
                map.derp
                    .values()
                    .chain(snapshot.peer_only.values())
                    .filter(|r| r.can_relay())
                    .map(|r| r.id),
            );
            if !snapshot.peer_only.is_empty() {
                self.managed_regions.sort_unstable();
            }
        }
        for i in (0..self.links.len()).rev() {
            let l = &self.links[i];
            if snapshot.region(l.region.id) != Some(l.region.as_ref())
                || l.preferred != (Some(l.region.id) == self.home)
            {
                self.retire(i);
            }
        }
        self.maintenance = None;
    }

    fn usable(&self, id: i64) -> bool {
        !self.links.iter().any(|l| {
            l.region.id == id
                && matches!(
                    l.stats.state.load(Ordering::Acquire),
                    UNAVAILABLE | UNHEALTHY
                )
        })
    }

    fn destination(&self, primary: i64) -> i64 {
        if self.private_regions.len() < 2 || self.usable(primary) {
            return primary;
        }
        self.private_regions
            .iter()
            .copied()
            .find(|&id| self.usable(id))
            .unwrap_or(primary)
    }

    pub(super) fn selected(&self, peer: &PeerState) -> i64 {
        if peer.relay_override != 0 && self.usable(peer.relay_override) {
            return peer.relay_override;
        }
        self.destination(peer.info.home_derp)
    }

    /// Only a completed private WireGuard handshake can install a return
    /// region. Managed peers continue using their advertised home region.
    pub(super) fn confirmed(&self, peer: &mut PeerState, source: Option<Source>) {
        peer.relay_connection = 0;
        peer.relay_region = 0;
        if let Some(from) = source.filter(|s| self.private_regions.contains(&s.region)) {
            peer.relay_connection = from.connection;
            peer.relay_region = from.region;
            peer.relay_override = if from.region == peer.info.home_derp {
                0
            } else {
                from.region
            };
        }
    }

    pub(super) fn confirm_responder(&self, peer: &mut PeerState, mut source: Option<Source>) {
        let connection = std::mem::take(&mut peer.unconfirmed_connection);
        // Confirmation authenticates the keypair. Which copy wins the race
        // must not change the region that completed the handshake. A retired
        // connection cannot be revived, even under the same region ID.
        if self.redundant_udp
            && connection != 0
            && let Some(from) = &mut source
            && from.connection != connection
            && let Some(link) = self.links.iter().find(|link| {
                link.stats.connection.load(Ordering::Acquire) == connection
                    && link.stats.state.load(Ordering::Acquire) == CONNECTED
            })
        {
            from.region = link.region.id;
            from.connection = connection;
        }
        self.confirmed(peer, source);
    }

    /// Losing our TLS connection may have delivered PeerGone to the other
    /// device. Even a reconnect to the same region needs a fresh handshake
    /// before we can expect a reply to the first application datagram.
    pub(super) fn needs_handshake(&self, peer: &PeerState) -> bool {
        if !peer.use_derp || self.private_regions.is_empty() {
            return false;
        }
        let region = self.selected(peer);
        peer.relay_connection == 0
            || !self.links.iter().any(|link| {
                link.region.id == region
                    && link.stats.connection.load(Ordering::Acquire) == peer.relay_connection
            })
    }

    // A service reply can outlive the primary connection that carried its
    // request. An alternate can still deliver the existing session's UDP
    // ciphertext. Do not bind that reply to a replacement TLS connection
    // in the original region or change the peer's negotiated return path.
    fn udp_paths(&self, peer: &PeerState) -> impl Iterator<Item = (usize, u64)> + '_ {
        let selected = self.selected(peer);
        let original = peer.relay_region;
        let confirmed = peer.relay_connection;
        std::iter::once(selected)
            .chain(
                self.private_regions
                    .iter()
                    .copied()
                    .filter(move |&id| id != selected),
            )
            .filter_map(move |id| {
                let i = self.links.iter().position(|l| l.region.id == id)?;
                let stats = &self.links[i].stats;
                let connection = stats.connection.load(Ordering::Acquire);
                (connection != 0
                    && (id != original || (connection == confirmed && id == selected))
                    && stats.state.load(Ordering::Acquire) == CONNECTED)
                    .then_some((i, connection))
            })
    }

    pub(super) fn has_udp_path(&self, peer: &PeerState) -> bool {
        peer.use_derp && peer.relay_connection != 0 && self.udp_paths(peer).next().is_some()
    }

    pub(super) fn route(&self, peer: &PeerState) -> Option<i64> {
        if !self.private_regions.is_empty() {
            return Some(self.selected(peer));
        }
        let id = peer.info.home_derp;
        if self.home == Some(id) || self.managed_regions.binary_search(&id).is_ok() {
            Some(id)
        } else {
            self.home
        }
    }

    pub(super) fn next_private_region(&self, current: i64) -> Option<i64> {
        let regions = &self.private_regions;
        let index = regions.iter().position(|&id| id == current)?;
        regions[index + 1..]
            .iter()
            .chain(&regions[..index])
            .copied()
            .find(|&id| self.usable(id))
    }

    pub(super) fn advance_peer(&self, peer: &mut PeerState) {
        if let Some(id) = self.next_private_region(self.selected(peer)) {
            peer.relay_override = if id == peer.info.home_derp { 0 } else { id };
        }
    }

    /// A departure describes only this server's view. Never invalidate keys,
    /// routes or a direct path. The queue outlives a TLS reconnect, so a
    /// notification must match both the selected region and its live socket.
    pub(super) fn peer_gone(&self, index: usize, connection: u64, peer: &mut PeerState) {
        if connection != 0
            && !self.private_regions.is_empty()
            && peer.use_derp
            && self.links[index].stats.connection.load(Ordering::Acquire) == connection
            && self.links[index].region.id == self.selected(peer)
        {
            let lost = self.links[index].region.id;
            self.advance_peer(peer);
            let alternate = self.redundant_udp
                && lost == peer.relay_region
                && self.selected(peer) != lost
                && self.has_udp_path(peer);
            if peer.tunnel.session.is_some() && !alternate {
                peer.activity = Activity::Departed;
            }
        }
    }

    fn open(&mut self, id: i64, runtime: &Arc<Runtime>, keys: &DriverKeys) -> Option<usize> {
        if let Some(i) = self.links.iter().position(|l| l.region.id == id) {
            return Some(i);
        }
        if self.links.len() + self.retiring.len() >= REGIONS {
            // Repeated requests for one region must not evict further links
            // while the previous eviction is still freeing a worker slot.
            if !self.retiring.is_empty() {
                return None;
            }
            if let Some((i, link)) = self
                .links
                .iter()
                .enumerate()
                .filter(|(_, l)| !l.preferred)
                .min_by_key(|(_, l)| l.used)
                && (Some(id) == self.home || link.used.elapsed() > Duration::from_secs(10))
            {
                self.retire(i);
            }
            return None;
        }
        let region = Arc::new(runtime.netmap.lock().region(id)?.clone());
        let preferred = self.home == Some(id);
        let limit = (keys.mtu + 48).max(1500);
        let capacity = (QUEUE_BYTES / limit).clamp(1, 128);
        let (outbound, rx) = mpsc::sync_channel(capacity);
        let (tx, inbound) = mpsc::sync_channel(capacity);
        let wake = Arc::new(DriverWake::new());
        let io = WorkerIo {
            rx,
            tx,
            wake: wake.clone(),
            driver: runtime.links.lock().first().cloned(),
        };
        let cancel = CancellationToken::new();
        let stop = cancel.clone();
        let stats = Arc::new(RegionStats::default());
        let worker_stats = stats.clone();
        let private = zeroize::Zeroizing::new(keys.node_private);
        let roots = keys.extra_roots.clone();
        let nodes = region.clone();
        let state = runtime.clone();
        let dial = crate::common::socket::DialContext::current();
        let worker = std::thread::Builder::new()
            .name(format!("corduit-derp-{id}"))
            .spawn(move || {
                dial.scope(|| {
                    let mut backoff = Duration::from_millis(250);
                    let mut cursor = 0;
                    let mut retry_until = None;
                    while !stop.is_cancelled() && state.active() {
                        let start = Instant::now();
                        let end = start + DIAL;
                        let mut connected = false;
                        let mut restart_delay = None;
                        for index in 0..nodes.nodes.len() {
                            if stop.is_cancelled() || Instant::now() >= end {
                                break;
                            }
                            let node = &nodes.nodes[cursor % nodes.nodes.len()];
                            cursor = cursor.wrapping_add(1);
                            if node.stun_only {
                                continue;
                            }
                            let left = end.saturating_duration_since(Instant::now());
                            let attempt = Instant::now()
                                + (left / (nodes.nodes.len() - index) as u32)
                                    .max(Duration::from_millis(500))
                                    .min(left);
                            match DerpClient::connect_region(
                                node,
                                &private,
                                &roots,
                                attempt,
                                preferred,
                                &stop,
                                Some(&io.wake),
                            ) {
                                Err(e) => tracing::debug!(region=id, %e, "DERP connection failed"),
                                Ok(mut client) => {
                                    connected = true;
                                    worker_stats.connections.fetch_add(1, Ordering::Relaxed);
                                    let since = Instant::now();
                                    pump(&mut client, &stop, &io, limit, &state, &worker_stats);
                                    worker_stats.connection.store(0, Ordering::Release);
                                    worker_stats.state.store(UNAVAILABLE, Ordering::Release);
                                    retry_until = None;
                                    if let Some((delay, window)) = client.restart_advice() {
                                        let delay = delay.clamp(Duration::from_millis(100), DIAL);
                                        restart_delay = Some(delay);
                                        if !window.is_zero() {
                                            cursor = cursor.wrapping_sub(1);
                                            retry_until =
                                                Some(Instant::now() + delay + window.min(DIAL));
                                        }
                                    }
                                    if since.elapsed() > Duration::from_secs(15) {
                                        backoff = Duration::from_millis(250);
                                    }
                                    break;
                                }
                            }
                        }
                        if !connected {
                            worker_stats.state.store(UNAVAILABLE, Ordering::Release);
                            tracing::debug!(region = id, "DERP region unavailable");
                        }
                        let retrying = retry_until.is_some_and(|end| Instant::now() < end);
                        let delay = restart_delay.unwrap_or(if retrying {
                            Duration::from_millis(250)
                        } else {
                            backoff
                        });
                        if stop.wait(delay) {
                            break;
                        }
                        if !retrying {
                            backoff = (backoff * 2).min(Duration::from_secs(8));
                        }
                    }
                })
            })
            .map_err(|err| tracing::warn!(%err,region=id,"Cannot start DERP worker"))
            .ok()?;
        let index = self.links.len();
        self.links.push(Link {
            region,
            preferred,
            stats,
            used: Instant::now(),
            outbound,
            wake,
            inbound,
            cancel,
            worker,
        });
        Some(index)
    }

    pub(super) fn maintain(&mut self, runtime: &Arc<Runtime>, keys: &DriverKeys) {
        let now = Instant::now();
        if self.maintenance.is_some_and(|t| now < t) {
            return;
        }
        self.maintenance = Some(now + Duration::from_secs(1));
        for i in (0..self.retiring.len()).rev() {
            if self.retiring[i].is_finished() {
                let _ = self.retiring.swap_remove(i).join();
            }
        }
        let serving =
            !self.private_regions.is_empty() && (!keys.services.is_empty() || self.redundant_udp);
        for i in (0..self.links.len()).rev() {
            let l = &self.links[i];
            if l.worker.is_finished() || (!serving && !l.preferred && l.used.elapsed() > IDLE) {
                self.retire(i);
            }
        }
        if let Some(home) = self.home {
            self.open(home, runtime, keys);
            // A healthy home tells us nothing about which regions a caller
            // can reach. Without a control plane an inbound-only publisher
            // cannot learn that the caller lost its path until it listens.
            if serving {
                for index in 0..self.private_regions.len() {
                    let id = self.private_regions[index];
                    if id != home {
                        self.open(id, runtime, keys);
                    }
                }
                return;
            }
            let fallback = self.destination(home);
            if fallback != home
                && let Some(i) = self.open(fallback, runtime, keys)
            {
                self.links[i].used = now;
            }
        }
    }

    pub(super) fn count(&self) -> usize {
        self.links.len()
    }
    pub(super) fn event(&mut self, index: usize) -> Option<(i64, u64, DerpEvent)> {
        let link = self.links.get_mut(index)?;
        let (connection, event) = link.inbound.try_recv().ok()?;
        link.used = Instant::now();
        Some((link.region.id, connection, event))
    }
}

impl Drop for Relays {
    fn drop(&mut self) {
        while !self.links.is_empty() {
            self.retire(0);
        }
        for worker in self.retiring.drain(..) {
            let _ = worker.join();
        }
    }
}

fn pump(
    client: &mut DerpClient,
    stop: &CancellationToken,
    io: &WorkerIo,
    limit: usize,
    runtime: &Runtime,
    stats: &RegionStats,
) {
    static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(1);
    let connection = NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed);
    stats.connection.store(connection, Ordering::Release);
    let mut next_ping = Instant::now() + HEARTBEAT;
    let mut unhealthy = client.is_unhealthy();
    let publish = |unhealthy| {
        stats.state.store(
            if unhealthy { UNHEALTHY } else { CONNECTED },
            Ordering::Release,
        )
    };
    publish(unhealthy);
    while !stop.is_cancelled() && !client.is_closed() {
        // Inbound traffic alone cannot confirm that our writes reach DERP.
        // Only a matching Pong clears an outstanding ping.
        let now = Instant::now();
        if now >= next_ping {
            if client.keepalive().is_err() {
                return;
            }
            stats.pings.fetch_add(1, Ordering::Relaxed);
            next_ping = now + HEARTBEAT;
        }
        let send_until = now + POLL;
        io.wake.arm_queue();
        for n in 1..=32 {
            let Ok(p) = io.rx.try_recv() else { break };
            if stop.is_cancelled() {
                return;
            }
            if !p.current(runtime, connection)
                || client.send_packet(&p.dst, p.data.as_ref()).is_err()
            {
                stats.send_drops.fetch_add(1, Ordering::Relaxed);
                if client.is_closed() {
                    return;
                }
            }
            if n == 32 || Instant::now() >= send_until {
                // A single wake can cover more packets than one send turn.
                io.wake.disarm();
                break;
            }
        }
        let event = client.poll();
        if unhealthy != client.is_unhealthy() {
            unhealthy = client.is_unhealthy();
            publish(unhealthy);
        }
        match event {
            Err(e) => {
                tracing::debug!(%e,"DERP receive failed");
                return;
            }
            Ok(Some(DerpEvent::Restarting)) => return,
            Ok(Some(event)) => {
                if matches!(event, DerpEvent::PeerGone { .. }) {
                    stats.peer_gone.fetch_add(1, Ordering::Relaxed);
                }
                if matches!(&event,DerpEvent::Packet{data,..} if data.len()>limit) {
                    stats.receive_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match io.tx.try_send((connection, event)) {
                    Ok(()) => {
                        if let Some(link) = &io.driver {
                            link.wake.notify();
                        }
                    }
                    Err(TrySendError::Full(_)) => {
                        stats.receive_drops.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            Ok(None) => {}
        }
    }
}

impl DataDriver {
    /// Queue the same authenticated WireGuard datagram on two live TLS links.
    /// Each copy carries the same receiver index and counter, so only the first
    /// can pass the session's replay window, even across a concurrent rekey.
    pub(super) fn enqueue_redundant_udp(
        &mut self,
        dst: &[u8; 32],
        data: Vec<u8>,
        service_revision: Option<u64>,
    ) {
        let Some(generation) = self.seen_generation else {
            return;
        };
        let Some(peer) = self.peers.get_mut(dst) else {
            return;
        };
        if peer.relay_connection == 0
            || !self.derp.redundant_udp
            || !peer.use_derp
            || self.derp.private_regions.len() < 2
            || peer.activity.stale(Instant::now())
        {
            return;
        }
        let Some(data) = Packet::payload(data, (self.keys.mtu + 48).max(1500)) else {
            return;
        };
        let (first, second) = {
            let mut paths = self.derp.udp_paths(peer);
            let Some(first) = paths.next() else { return };
            (first, paths.next())
        };
        let created = Instant::now();
        let mut send = |(i, connection): (usize, u64), data| {
            let link = &mut self.derp.links[i];
            link.used = created;
            if link
                .send(Packet {
                    dst: *dst,
                    data,
                    connection,
                    created,
                    generation,
                    service_revision,
                })
                .is_ok()
            {
                peer.activity.sent(created);
            } else {
                link.stats.send_drops.fetch_add(1, Ordering::Relaxed);
            }
        };
        if let Some(other) = second {
            let data = Arc::new(data);
            send(first, Payload::Shared(data.clone()));
            send(other, Payload::Shared(data));
        } else {
            send(first, Payload::Owned(data));
        }
    }

    pub(super) fn enqueue_relay(
        &mut self,
        dst: &[u8; 32],
        bytes: Vec<u8>,
        service_revision: Option<u64>,
    ) -> bool {
        let Some(id) = self.peers.get(dst).and_then(|peer| self.derp.route(peer)) else {
            return false;
        };
        self.enqueue_in_region(id, dst, bytes, service_revision)
    }

    pub(super) fn enqueue_in_region(
        &mut self,
        id: i64,
        dst: &[u8; 32],
        bytes: Vec<u8>,
        service_revision: Option<u64>,
    ) -> bool {
        let Some(generation) = self.seen_generation else {
            return false;
        };
        let Some(data) = Packet::payload(bytes, (self.keys.mtu + 48).max(1500)) else {
            return false;
        };
        let Some(i) = self.derp.open(id, &self.runtime, &self.keys) else {
            return false;
        };
        let private_transport =
            !self.derp.private_regions.is_empty() && data.starts_with(&[4, 0, 0, 0]);
        let connection = if private_transport {
            let Some(peer) = self.peers.get(dst).filter(|p| p.relay_connection != 0) else {
                return false;
            };
            peer.relay_connection
        } else {
            0
        };
        let expects_reply = private_transport && data.len() > 32;
        let link = &mut self.derp.links[i];
        link.used = Instant::now();
        let admitted = link
            .send(Packet {
                dst: *dst,
                data: Payload::Owned(data),
                connection,
                created: link.used,
                generation,
                service_revision,
            })
            .is_ok();
        if !admitted {
            link.stats.send_drops.fetch_add(1, Ordering::Relaxed);
        } else if expects_reply && let Some(peer) = self.peers.get_mut(dst) {
            peer.activity.sent(link.used);
        }
        admitted
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::protocol::tailscale::map::DerpNode;
    use std::net::TcpListener;

    // A single real TLS stream passes unchanged until the test drops the
    // bridge. Close the listener after accept so redial cannot silently win.
    pub(crate) struct Bridge {
        streams: [std::net::TcpStream; 2],
        workers: Vec<JoinHandle<()>>,
    }

    impl Bridge {
        pub(crate) fn accept(gate: TcpListener, target: SocketAddr, end: Instant) -> Self {
            assert!(target.ip().is_loopback());
            gate.set_nonblocking(true).unwrap();
            let downstream = loop {
                match gate.accept() {
                    Ok((s, _)) => break s,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end =>
                    {
                        std::thread::sleep(POLL);
                    }
                    Err(e) => panic!("DERP accept: {e}"),
                }
            };
            downstream.set_nonblocking(false).unwrap();
            let upstream = std::net::TcpStream::connect(target).unwrap();
            let streams = [downstream, upstream];
            let workers = (0..2)
                .map(|i| {
                    let mut read = streams[i].try_clone().unwrap();
                    let mut write = streams[1 - i].try_clone().unwrap();
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut read, &mut write);
                        let _ = write.shutdown(std::net::Shutdown::Write);
                    })
                })
                .collect();
            Self { streams, workers }
        }
    }

    impl Drop for Bridge {
        fn drop(&mut self) {
            for stream in &self.streams {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            for worker in self.workers.drain(..) {
                worker.join().unwrap();
            }
        }
    }

    fn driver(nodes: Vec<DerpNode>) -> DataDriver {
        driver_with_service(nodes, None)
    }

    fn driver_with_service(nodes: Vec<DerpNode>, serving: Option<Arc<AtomicBool>>) -> DataDriver {
        let runtime = Arc::new(Runtime::new(
            courierust::courierust_net::outbound::generation(),
            serving,
        ));
        runtime
            .netmap
            .lock()
            .network
            .derp
            .insert(1, DerpRegion { id: 1, nodes });
        let node_private = key::generate_private_key().unwrap();
        let keys = DriverKeys {
            node_private,
            node_public: key::public_from_private(&node_private),
            disco_private: [0; 32],
            disco_public: [0; 32],
            local_endpoints: vec![],
            extra_roots: Arc::from([]),
            mtu: 1280,
            services: Arc::from([]),
        };
        let mut driver = DataDriver::new(
            runtime,
            None,
            None,
            UdpSocket::bind("127.0.0.1:0").unwrap(),
            None,
            keys,
        );
        driver.sync_netmap();
        driver.derp.maintain(&driver.runtime, &driver.keys);
        driver
    }

    fn node(addr: SocketAddr, pin: String) -> DerpNode {
        assert!(addr.ip().is_loopback());
        DerpNode {
            name: "test".into(),
            host_name: "localhost".into(),
            ipv4: Some(addr.ip()),
            ipv6: None,
            derp_port: addr.port(),
            stun_port: -1,
            stun_only: false,
            cert_name: Some(format!("sha256-raw:{pin}")),
        }
    }

    fn queued() -> Packet {
        Packet {
            dst: [1; 32],
            data: Payload::Owned(vec![0; 1500]),
            connection: 0,
            created: Instant::now(),
            generation: 0,
            service_revision: None,
        }
    }

    #[test]
    fn derp_queue_reuses_framed_packets_and_bounds_retained_capacity() {
        let mut packet = Vec::with_capacity(1424);
        packet.resize(1420, 7);
        let original = packet.as_ptr();
        let moved = Packet::payload(packet, 1500).unwrap();
        assert_eq!(moved.as_ptr(), original);
        assert_eq!(moved, [7; 1420]);
        let mut oversized = Vec::with_capacity(65536);
        oversized.extend_from_slice(&moved);
        let trimmed = Packet::payload(oversized, 1500).unwrap();
        assert!(trimmed.capacity() <= 1500);
        assert_eq!(trimmed, moved);
        assert!(Packet::payload(vec![1; 1501], 1500).is_none());
    }

    #[test]
    fn derp_passive_keepalive_deadlines_cannot_slide_under_continuous_load() {
        let now = Instant::now();
        let mut activity = Activity::Idle;
        activity.sent(now);
        activity.sent(now + Duration::from_secs(9));
        assert!(!activity.stale(now + Activity::REPLY));
        assert!(activity.stale(now + Activity::SILENCE));
        activity.received(false, now);
        assert!(matches!(activity, Activity::Idle));
        activity.received(true, now);
        activity.received(true, now + Duration::from_secs(9));
        activity.received(false, now + Duration::from_secs(9));
        assert!(matches!(activity, Activity::ReplyDue(at) if at == now + Activity::REPLY));
        activity.sent(now);
        assert!(matches!(activity, Activity::Awaiting(_)));
        activity.expire(now + Activity::SILENCE);
        activity.received(false, now + Activity::SILENCE);
        assert!(matches!(activity, Activity::Departed));
    }

    #[test]
    fn derp_replay_and_delayed_transport_cannot_rollback_the_active_session() {
        use crate::protocol::wireguard::{HandshakeResponse, timestamp_from_unix};
        let mut d = driver(vec![]);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = client.local_addr().unwrap();
        let private = key::generate_private_key().unwrap();
        let remote = key::public_from_private(&private);
        d.runtime.netmap.lock().network.peers.insert(
            2,
            Peer {
                id: 2,
                name: "remote.mesh".into(),
                key: remote,
                home_derp: 0,
                online: true,
                endpoints: vec![addr],
                allowed_ips: vec![],
                disco_key: None,
            },
        );
        d.runtime.generation.fetch_add(1, Ordering::Release);
        d.sync_netmap();
        d.derp.private_regions = vec![1, 2];
        let mut old: Option<(Vec<u8>, Vec<u8>)> = None;
        let via = |key| {
            Some(Source {
                key,
                region: 2,
                connection: 91,
            })
        };
        for time in 1..=3 {
            let mut handshake =
                HandshakeState::new_initiator(private, remote, d.keys.node_public, None).unwrap();
            let stamp = timestamp_from_unix(time, 0).unwrap();
            let init = handshake.create_initiation(stamp).unwrap().to_bytes();
            d.handle_initiation(&init, None, via([0x77; 32]));
            assert_ne!(d.peers[&remote].latest_initiation, Some(stamp));
            d.handle_initiation(&init, Some(addr), None);
            let mut reply = [0; 128];
            let n = client.recv(&mut reply).unwrap();
            let session = WireguardSession::new(
                handshake
                    .consume_response(&HandshakeResponse::from_bytes(&reply[..n]).unwrap())
                    .unwrap(),
            );
            let next = d.peers[&remote].unconfirmed.clone().unwrap();
            let confirmation = session.create_keepalive().unwrap();
            let mut damaged = confirmation.clone();
            damaged[16] ^= 1;
            d.handle_transport(&damaged, Some(addr), None);
            d.handle_transport(&damaged, None, via(remote));
            d.handle_transport(&confirmation, None, via([0x77; 32]));
            assert_eq!(d.peers[&remote].relay_override, 0);
            assert!(d.peers[&remote].unconfirmed.is_some());
            assert_eq!(d.peers[&remote].tunnel.session.is_none(), time == 1);
            d.handle_transport(&confirmation, Some(addr), None);
            assert!(d.peers[&remote].unconfirmed.is_none());
            let current = d.peers[&remote].tunnel.session.clone().unwrap();
            assert!(Arc::ptr_eq(&current, &next));
            assert_eq!(d.session_indices.len(), time.min(2) as usize);
            d.handle_initiation(&init, None, via(remote));
            if let Some((previous, delayed)) = old.take() {
                d.handle_initiation(&previous, None, via(remote));
                d.handle_transport(&delayed, None, via(remote));
            }
            let peer = &d.peers[&remote];
            assert!(Arc::ptr_eq(peer.tunnel.session.as_ref().unwrap(), &current));
            assert!(!peer.use_derp);
            assert_eq!(peer.latest_initiation, Some(stamp));
            let keepalive = session.create_keepalive().unwrap();
            d.handle_transport(&keepalive, None, via([0x77; 32]));
            assert!(!d.peers[&remote].use_derp);
            d.handle_transport(&keepalive, None, via(remote));
            assert!(d.peers[&remote].use_derp);
            // A valid packet on a confirmed keypair can indicate reachability
            // but cannot replace the negotiated private return region.
            assert_eq!(d.peers[&remote].relay_override, 0);
            assert_eq!(d.peers[&remote].relay_connection, 0);
            d.handle_transport(&keepalive, Some(addr), None);
            assert!(d.peers[&remote].use_derp);
            old = Some((init, session.create_keepalive().unwrap()));
        }
        // On a silent relay, the next payload must wait for a new keypair,
        // even after a retry picks UDP and an old keepalive reaches us.
        d.peers.get_mut(&remote).unwrap().activity = Activity::Awaiting(Instant::now());
        // Delivery can precede both the next timer poll and the next send.
        d.handle_transport(&old.unwrap().1, Some(addr), None);
        d.runtime.generation.fetch_add(1, Ordering::Release);
        d.sync_netmap();
        d.send_ip_packet(&remote, vec![0; 40]);
        let peer = d.peers.get_mut(&remote).unwrap();
        assert!(matches!(peer.activity, Activity::Departed));
        peer.use_derp = false;
        d.send_ip_packet(&remote, vec![0; 48]);
        let peer = d.peers.get_mut(&remote).unwrap();
        assert_eq!(peer.pending_bytes, 88);
        assert!(peer.tunnel.handshake_state.is_some());
        for (created, _) in &mut peer.pending {
            *created -= SETUP + Duration::from_secs(1);
        }
        peer.next_handshake = Instant::now();
        d.service_timers();
        let peer = &d.peers[&remote];
        assert!(peer.pending.is_empty());
        assert_eq!(peer.pending_bytes, 0);
        assert!(peer.tunnel.session.is_some());
        assert!(peer.tunnel.handshake_state.is_none());
        assert!(d.handshake_indices.is_empty() && d.timer_work.is_empty());
        d.service_timers();
        assert!(d.timer_work.is_empty());

        let peer = d.peers.get_mut(&remote).unwrap();
        for slot in [&mut peer.tunnel.session, &mut peer.previous] {
            let session = Arc::get_mut(slot.as_mut().unwrap()).unwrap();
            session.created_at -=
                Duration::from_secs(crate::protocol::wireguard::REJECT_AFTER_TIME);
        }
        d.service_timers();
        let peer = &d.peers[&remote];
        assert!(peer.tunnel.session.is_none() && peer.previous.is_none());
        assert!(d.session_indices.is_empty());

        // A published service can initiate a fresh handshake without queuing
        // the reply. Only a timeout should clear this receiver index.
        d.start_handshake(&remote, Instant::now());
        d.service_timers();
        assert_eq!(d.handshake_indices.len(), 1);
        d.peers.get_mut(&remote).unwrap().next_handshake = Instant::now();
        d.service_timers();
        assert!(d.handshake_indices.is_empty() && d.timer_work.is_empty());
    }

    fn install_remote(d: &mut DataDriver) -> [u8; 32] {
        let remote = key::public_from_private(&key::generate_private_key().unwrap());
        d.runtime.netmap.lock().network.peers.insert(
            2,
            Peer {
                id: 2,
                name: "remote.mesh".into(),
                key: remote,
                home_derp: 1,
                online: true,
                endpoints: vec![],
                allowed_ips: vec![],
                disco_key: None,
            },
        );
        d.runtime.generation.fetch_add(1, Ordering::Release);
        d.sync_netmap();
        remote
    }

    #[test]
    fn derp_peer_only_destination_survives_deltas_but_not_revocation() {
        let mut d = driver(vec![]);
        let remote = install_remote(&mut d);
        let mut snapshot = ControlMap::default();
        let json = |s: &str| nextjson::from_str(s).unwrap();
        snapshot
            .apply(&json(
                r#"{"DERPMap":{"Regions":{
            "1":{"RegionID":1,"NoMeasureNoHome":true,"Nodes":[{"HostName":"peer.example"}]},
            "2":{"RegionID":2,"Nodes":[{"HostName":"local.example"}]}
        }}}"#,
            ))
            .unwrap();
        snapshot.apply(&json(r#"{"Node":{"HomeDERP":1}}"#)).unwrap();
        d.derp.sync(&snapshot, false);
        assert_eq!(d.derp.home, Some(2));
        assert_eq!(d.derp.route(&d.peers[&remote]), Some(1));
        snapshot.apply(&json(r#"{"DERPMap":{"Regions":{"2":{"RegionID":2,"Nodes":[{"HostName":"local.example"}]}}}}"#)).unwrap();
        d.derp.sync(&snapshot, false);
        assert_eq!(d.derp.route(&d.peers[&remote]), Some(2));
        assert!(snapshot.region(1).is_none());
    }

    #[test]
    fn derp_redundancy_only_covers_unfragmented_private_udp() {
        let mut relays = Relays::default();
        relays.private_regions.extend([1, 2]);
        let mut v4 = [0u8; 28];
        let mut v6 = [0u8; 48];
        v4[0] = 0x45;
        v6[0] = 0x60;
        v4[9] = 17;
        v6[6] = 17;
        assert!(!relays.protects_udp(&v4));
        relays.redundant_udp = true;
        assert!(relays.protects_udp(&v4) && relays.protects_udp(&v6));
        assert!(!relays.protects_udp(&v4[..27]) && !relays.protects_udp(&v6[..47]));
        v4[6] = 0x20;
        v6[6] = 44;
        assert!(!relays.protects_udp(&v4) && !relays.protects_udp(&v6));
        v4[6] = 0;
        v4[9] = 6;
        v6[6] = 6;
        assert!(!relays.protects_udp(&v4) && !relays.protects_udp(&v6));
        assert!(!relays.protects_udp(&[]) && !relays.protects_udp(&[4; 32]));
        relays.private_regions.pop();
        v4[9] = 17;
        assert!(!relays.protects_udp(&v4));
    }

    fn redundant_links(d: &mut DataDriver) -> [mpsc::Receiver<Packet>; 3] {
        d.derp.private_regions = vec![1, 2, 3];
        d.derp.redundant_udp = true;
        [1, 2, 3].map(|id| {
            let (outbound, rx) = mpsc::sync_channel(1);
            let stats = Arc::new(RegionStats::default());
            stats.connection.store(40 + id as u64, Ordering::Release);
            stats.state.store(CONNECTED, Ordering::Release);
            d.derp.links.push(Link {
                region: Arc::new(DerpRegion { id, nodes: vec![] }),
                preferred: id == 1,
                stats,
                used: Instant::now(),
                outbound,
                wake: Arc::new(DriverWake::default()),
                inbound: mpsc::sync_channel(1).1,
                cancel: CancellationToken::new(),
                worker: std::thread::spawn(|| {}),
            });
            rx
        })
    }

    #[test]
    fn derp_redundant_departures_preserve_only_a_live_alternate() {
        let mut d = driver(vec![]);
        let remote = install_remote(&mut d);
        let _links = redundant_links(&mut d);
        let peer = d.peers.get_mut(&remote).unwrap();
        peer.tunnel.session = Some(Arc::new(WireguardSession::new(
            crate::protocol::wireguard::TransportKeys {
                send_key: [1; 32],
                recv_key: [2; 32],
                send_index: 3,
                recv_index: 4,
            },
        )));
        let primary = Some(Source {
            key: remote,
            region: 1,
            connection: 41,
        });
        d.derp.confirmed(peer, primary);
        d.derp.peer_gone(0, 40, peer);
        assert!(!d.derp.needs_handshake(peer));
        for _ in 0..2 {
            d.derp.peer_gone(0, 41, peer);
            assert_eq!(d.derp.selected(peer), 2);
            assert!(d.derp.needs_handshake(peer));
            assert!(!peer.activity.stale(Instant::now()));
            assert_eq!(
                d.derp.udp_paths(peer).collect::<Vec<_>>(),
                [(1, 42), (2, 43)]
            );
        }
        d.derp.links[2]
            .stats
            .state
            .store(UNAVAILABLE, Ordering::Release);
        d.derp.peer_gone(1, 42, peer);
        assert!(matches!(peer.activity, Activity::Departed));
        d.derp.confirmed(peer, primary);
        d.derp.peer_gone(0, 41, peer);
        assert!(matches!(peer.activity, Activity::Departed));
        for state in [UNHEALTHY, UNAVAILABLE, CONNECTED] {
            d.derp.links[1].stats.state.store(state, Ordering::Release);
            d.derp.links[1].stats.connection.store(0, Ordering::Release);
            d.derp.confirmed(peer, primary);
            peer.activity = Activity::Idle;
            d.derp.peer_gone(0, 41, peer);
            assert!(matches!(peer.activity, Activity::Departed));
        }
        d.derp.links.truncate(1);
        d.derp.confirmed(peer, primary);
        peer.activity = Activity::Idle;
        d.derp.peer_gone(0, 41, peer);
        assert!(matches!(peer.activity, Activity::Departed));
    }

    #[test]
    fn derp_redundant_copies_are_bounded_and_revoked_together() {
        let mut d = driver_with_service(vec![], Some(Arc::new(AtomicBool::new(true))));
        let remote = install_remote(&mut d);
        let policy = d.runtime.policy.as_ref().unwrap();
        *policy.lock() = Policy::private(&Netmap::default(), &HashMap::new());
        let [primary, backup, spare] = redundant_links(&mut d);
        let send = |d: &mut DataDriver| d.enqueue_redundant_udp(&remote, vec![4; 60], Some(0));
        send(&mut d);
        assert!(primary.try_recv().is_err() && backup.try_recv().is_err());
        let first_copy = Some(Source {
            key: remote,
            region: 2,
            connection: 42,
        });
        let peer = d.peers.get_mut(&remote).unwrap();
        peer.unconfirmed_connection = 41;
        d.derp.confirm_responder(peer, first_copy);
        assert_eq!(d.derp.selected(peer), 1);
        assert_eq!(peer.relay_connection, 41);
        assert_eq!(peer.unconfirmed_connection, 0);
        send(&mut d);
        let b = backup.try_recv().unwrap();
        assert!(spare.try_recv().is_err());
        send(&mut d);
        assert!(backup.try_recv().is_ok());
        assert_eq!(d.derp.status()[0].send_drops, 1);
        let a = primary.try_recv().unwrap();
        assert_eq!((a.created, a.dst), (b.created, b.dst));
        assert_eq!(a.data.as_ref(), &[4; 60]);
        assert!(std::ptr::eq(a.data.as_ref(), b.data.as_ref()));
        assert!(a.current(&d.runtime, 41) && b.current(&d.runtime, 42));
        assert!(!a.current(&d.runtime, 43));
        *d.runtime.policy.as_ref().unwrap().lock() = Policy::default();
        assert!(!a.current(&d.runtime, 41) && !b.current(&d.runtime, 42));
        d.derp.links[0]
            .stats
            .connection
            .store(44, Ordering::Release);
        d.derp.links[2]
            .stats
            .state
            .store(UNHEALTHY, Ordering::Release);
        send(&mut d);
        assert!(primary.try_recv().is_err() && spare.try_recv().is_err());
        assert_eq!(backup.try_recv().unwrap().connection, 42);
        let peer = d.peers.get_mut(&remote).unwrap();
        peer.unconfirmed_connection = 41;
        d.derp.confirm_responder(peer, first_copy);
        assert_eq!(d.derp.selected(peer), 2);
        assert_eq!(peer.relay_connection, 42);
        d.peers.get_mut(&remote).unwrap().use_derp = false;
        send(&mut d);
        assert!(backup.try_recv().is_err());
        let peer = d.peers.get_mut(&remote).unwrap();
        peer.use_derp = true;
        peer.activity = Activity::Departed;
        send(&mut d);
        assert!(backup.try_recv().is_err());
    }

    #[test]
    fn derp_peer_gone_and_health_only_change_the_affected_private_path() {
        let mut d = driver(vec![]);
        let remote = install_remote(&mut d);

        let (tx, inbound) = mpsc::sync_channel(65);
        let (outbound, _rx) = mpsc::sync_channel(1);
        let stats = Arc::new(RegionStats::default());
        d.derp.links.push(Link {
            region: Arc::new(DerpRegion {
                id: 1,
                nodes: vec![],
            }),
            preferred: true,
            stats: stats.clone(),
            used: Instant::now(),
            outbound,
            wake: Arc::new(DriverWake::default()),
            inbound,
            cancel: CancellationToken::new(),
            worker: std::thread::spawn(|| {}),
        });
        let from = |region| {
            Some(Source {
                key: remote,
                region,
                connection: 41,
            })
        };
        let notify = |d: &mut DataDriver, connection| {
            tx.try_send((connection, DerpEvent::PeerGone { source: remote }))
                .unwrap();
            d.poll_derp();
            d.derp.selected(&d.peers[&remote])
        };
        stats.connection.store(41, Ordering::Release);
        assert_eq!(notify(&mut d, 41), 1); // managed map
        d.derp.confirmed(d.peers.get_mut(&remote).unwrap(), from(2));
        assert_eq!(d.derp.selected(&d.peers[&remote]), 1);
        assert!(!d.derp.needs_handshake(&d.peers[&remote]));
        d.derp.private_regions = vec![1, 2, 3];
        d.derp.confirmed(d.peers.get_mut(&remote).unwrap(), from(2));
        assert_eq!(d.derp.selected(&d.peers[&remote]), 2);
        assert!(d.derp.needs_handshake(&d.peers[&remote]));
        d.derp.confirmed(d.peers.get_mut(&remote).unwrap(), from(1));
        assert_eq!(d.peers[&remote].relay_override, 0);
        assert!(!d.derp.needs_handshake(&d.peers[&remote]));
        stats.state.store(UNHEALTHY, Ordering::Release);
        assert_eq!(d.derp.selected(&d.peers[&remote]), 2);
        assert!(d.derp.needs_handshake(&d.peers[&remote]));
        stats.state.store(CONNECTED, Ordering::Release);
        assert_eq!(d.derp.selected(&d.peers[&remote]), 1);
        assert!(!d.derp.needs_handshake(&d.peers[&remote]));
        stats.connection.store(42, Ordering::Release);
        assert!(d.derp.needs_handshake(&d.peers[&remote]));
        d.peers.get_mut(&remote).unwrap().use_derp = false;
        assert!(!d.derp.needs_handshake(&d.peers[&remote]));
        assert_eq!(notify(&mut d, 42), 1);
        d.peers.get_mut(&remote).unwrap().use_derp = true;
        assert_eq!(notify(&mut d, 41), 1); // same region, earlier connection
        assert_eq!(notify(&mut d, 42), 2);
        assert_eq!(notify(&mut d, 42), 2); // late repeat from the old region
        assert!(d.peers[&remote].info.online);
        assert_eq!(d.derp.destination(1), 1); // no global failover

        for _ in 0..65 {
            tx.try_send((42, DerpEvent::PeerGone { source: remote }))
                .unwrap();
        }
        assert!(d.poll_derp());
        assert!(d.poll_derp());
        assert!(!d.poll_derp());
        assert!(d.derp.event(0).is_none());
    }

    #[test]
    fn derp_queued_service_packets_expire_and_follow_revocation() {
        let runtime = Runtime::new(
            courierust::courierust_net::outbound::generation(),
            Some(Arc::new(AtomicBool::new(true))),
        );
        let mut packet = queued();
        assert!(packet.current(&runtime, 1));
        packet.connection = 1;
        assert!(!packet.current(&runtime, 2));
        packet.service_revision = Some(0);
        assert!(!packet.current(&runtime, 1));
        *runtime.policy.as_ref().unwrap().lock() =
            Policy::private(&Netmap::default(), &HashMap::new());
        assert!(packet.current(&runtime, 1));
        assert!(!packet.current(&runtime, 2));
        packet.service_revision = Some(1);
        assert!(!packet.current(&runtime, 1));
        packet.service_revision = Some(0);
        runtime.generation.fetch_add(1, Ordering::Release);
        assert!(!packet.current(&runtime, 1));
        packet.generation = 1;
        packet.created -= HANDSHAKE_RETRY;
        assert!(!packet.current(&runtime, 1));
    }

    #[test]
    fn derp_retiring_workers_still_count_against_the_region_limit() {
        let stall = TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = node(stall.local_addr().unwrap(), "00".repeat(32));
        let mut d = driver(vec![relay.clone()]);
        let extra = REGIONS as i64 + 1;
        for id in 2..=extra {
            d.runtime.netmap.lock().network.derp.insert(
                id,
                DerpRegion {
                    id,
                    nodes: vec![relay.clone()],
                },
            );
        }
        for id in 2..extra {
            assert!(d.derp.open(id, &d.runtime, &d.keys).is_some());
        }
        assert_eq!(d.derp.count(), REGIONS);
        assert!(d.derp.open(extra, &d.runtime, &d.keys).is_none());
        assert!(d.derp.retiring.is_empty());
        d.derp.links[1].used -= IDLE;
        d.derp.links[2].used -= Duration::from_secs(20);
        assert!(d.derp.open(extra, &d.runtime, &d.keys).is_none());
        assert_eq!(d.derp.retiring.len(), 1);
        assert_eq!(d.derp.count(), REGIONS - 1);
        assert!(d.derp.open(extra, &d.runtime, &d.keys).is_none());
        assert_eq!(d.derp.retiring.len(), 1);
        assert_eq!(d.derp.count(), REGIONS - 1);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !d.derp.retiring[0].is_finished() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(POLL);
        }
        d.derp.maintenance = None;
        d.derp.maintain(&d.runtime, &d.keys);
        assert!(d.derp.retiring.is_empty());
        assert!(d.derp.open(extra, &d.runtime, &d.keys).is_some());
        assert_eq!(d.derp.count(), REGIONS);
        assert!(d.derp.links.iter().any(|l| l.region.id == 1 && l.preferred));
        assert!(!d.derp.links.iter().any(|l| l.region.id == 2));
    }

    #[test]
    fn derp_stalled_tls_keeps_udp_responsive_and_shutdown_interrupts_the_worker() {
        let stall = TcpListener::bind("127.0.0.1:0").unwrap();
        stall.set_nonblocking(true).unwrap();
        let driver = driver(vec![node(stall.local_addr().unwrap(), "00".repeat(32))]);
        let end = Instant::now() + Duration::from_secs(3);
        let client = loop {
            if let Ok((client, _)) = stall.accept() {
                break client;
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        };
        client.set_nonblocking(false).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(client.peek(&mut [0; 8]).unwrap() > 0);
        let link = &driver.derp.links[0];
        for _ in 0..128 {
            assert!(link.send(queued()).is_ok());
        }
        assert!(matches!(link.send(queued()), Err(TrySendError::Full(_))));
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert!(driver.send_udp(other.local_addr().unwrap(), b"direct"));
        let mut data = [0; 6];
        assert_eq!(other.recv(&mut data).unwrap(), 6);
        assert_eq!(&data, b"direct");
        let start = Instant::now();
        drop(driver);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    #[ignore = "requires an isolated pinned Tailscale derpserver"]
    fn derp_official_two_workers_sustain_simultaneous_traffic() {
        let server = node(
            std::env::var("CORDUIT_DERP_ENDPOINT")
                .unwrap()
                .parse()
                .unwrap(),
            std::env::var("CORDUIT_DERP_PIN").unwrap(),
        );
        let ends = [driver(vec![server.clone()]), driver(vec![server])];
        let links = ends.each_ref().map(|d| &d.derp.links[0]);
        let deadline = Instant::now() + SETUP;
        while links
            .iter()
            .any(|l| l.stats.state.load(Ordering::Acquire) != CONNECTED)
        {
            assert!(Instant::now() < deadline, "region setup failed");
            std::thread::sleep(POLL);
        }
        // Keep both directions busy independently of the peer's application.
        // Stay below the official server's default 32-packet delivery queue.
        const WINDOW: u32 = 24;
        const COUNT: u32 = 2048;
        let payload = |side: usize, seq: u32| {
            let mut data = [side as u8; 1420];
            data[..4].copy_from_slice(&seq.to_be_bytes());
            data
        };
        let send = |side: usize, seq: u32| {
            assert!(
                links[side]
                    .send(Packet {
                        dst: ends[1 - side].keys.node_public,
                        data: Payload::Owned(payload(side, seq).to_vec()),
                        connection: 0,
                        created: Instant::now(),
                        generation: 0,
                        service_revision: None,
                    })
                    .is_ok()
            );
        };
        for seq in 0..WINDOW {
            send(0, seq);
            send(1, seq);
        }
        for seq in 0..COUNT {
            for (side, link) in links.iter().enumerate() {
                let left = deadline.saturating_duration_since(Instant::now());
                let (connection, DerpEvent::Packet { source, data }) =
                    link.inbound.recv_timeout(left).unwrap()
                else {
                    panic!("unexpected event on side {side}");
                };
                assert_eq!(connection, link.stats.connection.load(Ordering::Acquire));
                assert_eq!(source, ends[1 - side].keys.node_public);
                assert!(
                    data == payload(1 - side, seq),
                    "out of order on side {side} at {seq}"
                );
                if seq + WINDOW < COUNT {
                    send(1 - side, seq + WINDOW);
                }
            }
        }
        for link in links {
            assert_eq!(link.stats.connections.load(Ordering::Relaxed), 1);
            assert_eq!(link.stats.send_drops.load(Ordering::Relaxed), 0);
            assert_eq!(link.stats.receive_drops.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    #[ignore = "requires an isolated pinned Tailscale derpserver"]
    fn derp_official_bidirectional_batches() {
        let server = node(
            std::env::var("CORDUIT_DERP_ENDPOINT")
                .unwrap()
                .parse()
                .unwrap(),
            std::env::var("CORDUIT_DERP_PIN").unwrap(),
        );
        let private = key::generate_private_key().unwrap();
        let dst = key::public_from_private(&private);
        let mut other = DerpClient::connect(&server, &private, &[], Instant::now() + DIAL).unwrap();
        let driver = driver(vec![server]);
        let link = &driver.derp.links[0];
        let local = driver.keys.node_public;
        let deadline = Instant::now() + Duration::from_secs(25);
        while link.stats.state.load(Ordering::Acquire) != CONNECTED {
            assert!(Instant::now() < deadline, "region failed to connect");
            std::thread::sleep(Duration::from_millis(1));
        }

        // One warmup batch. A new batch starts only after the previous one
        // traversed both TLS connections in both directions, in order.
        const BATCH: u32 = 8;
        const SIZE: usize = 1420;
        let payload = |index: u32| {
            let mut packet = [index as u8; SIZE];
            packet[..4].copy_from_slice(&index.to_be_bytes());
            packet
        };
        let mut times = [0u128; 128];
        for batch in 0..=times.len() {
            let indices = batch as u32 * BATCH..(batch as u32 + 1) * BATCH;
            let start = Instant::now();
            for index in indices.clone() {
                assert!(
                    link.send(Packet {
                        dst,
                        data: Payload::Owned(payload(index).to_vec()),
                        connection: 0,
                        created: start,
                        generation: 0,
                        service_revision: None,
                    })
                    .is_ok()
                );
            }
            for index in indices.clone() {
                loop {
                    assert!(Instant::now() < deadline, "missing packet {index}");
                    if let Some(DerpEvent::Packet { source, data }) = other.poll().unwrap() {
                        assert_eq!(source, local);
                        assert_eq!(data, payload(index));
                        other.send_packet(&source, &data).unwrap();
                        break;
                    }
                }
            }
            for index in indices {
                let left = deadline.saturating_duration_since(Instant::now());
                let (connection, DerpEvent::Packet { source, data }) =
                    link.inbound.recv_timeout(left).unwrap()
                else {
                    panic!("unexpected control event");
                };
                assert_eq!(connection, link.stats.connection.load(Ordering::Acquire));
                assert_eq!(source, dst);
                assert_eq!(data, payload(index));
            }
            if batch > 0 {
                times[batch - 1] = start.elapsed().as_nanos();
            }
        }
        assert_eq!(link.stats.connections.load(Ordering::Relaxed), 1);
        assert_eq!(link.stats.send_drops.load(Ordering::Relaxed), 0);
        assert_eq!(link.stats.receive_drops.load(Ordering::Relaxed), 0);
        println!("derp_batch packets={BATCH} bytes_per_packet={SIZE} round_trip_ns={times:?}");
    }

    #[test]
    #[ignore = "requires an isolated pinned Tailscale derpserver and two idle keepalive intervals"]
    fn derp_official_idle_keepalive_queue_revocation_and_ordered_load() {
        let server = node(
            std::env::var("CORDUIT_DERP_ENDPOINT")
                .unwrap()
                .parse()
                .unwrap(),
            std::env::var("CORDUIT_DERP_PIN").unwrap(),
        );
        let private = key::generate_private_key().unwrap();
        let public = key::public_from_private(&private);
        let deadline = Instant::now() + Duration::from_secs(95);
        let mut other = DerpClient::connect(&server, &private, &[], Instant::now() + DIAL).unwrap();
        let driver = driver_with_service(vec![server], Some(Arc::new(AtomicBool::new(true))));
        let link = &driver.derp.links[0];
        let policy = driver.runtime.policy.as_ref().unwrap();
        let queue = |data: &[u8], service_revision, created| {
            assert!(
                link.send(Packet {
                    dst: public,
                    data: Payload::Owned(data.into()),
                    connection: 0,
                    created,
                    generation: 0,
                    service_revision
                })
                .is_ok()
            );
        };
        // Hold the lock while enqueuing so the worker can only check the
        // original revision after the actual filter removal has committed.
        {
            let mut guard = policy.lock();
            *guard = Policy::private(&Netmap::default(), &HashMap::new());
            let revision = guard.revision().unwrap();
            queue(b"revoked", Some(revision), Instant::now());
            guard
                .apply(
                    &nextjson::json!({"PacketFilters":{"*":null}}),
                    &Netmap::default(),
                    driver.keys.node_public,
                )
                .unwrap();
            assert_ne!(guard.revision(), Some(revision));
            queue(
                b"expired",
                guard.revision(),
                Instant::now() - HANDSHAKE_RETRY,
            );
            queue(b"valid", guard.revision(), Instant::now());
        }
        let receive = |peer: &mut DerpClient, want: &[u8]| loop {
            assert!(Instant::now() < deadline, "missing relayed payload");
            if let Some(DerpEvent::Packet { source, data }) = peer.poll().unwrap() {
                assert_eq!(source, driver.keys.node_public);
                assert_eq!(data, want);
                break;
            }
        };
        receive(&mut other, b"valid");
        assert_eq!(link.stats.send_drops.load(Ordering::Relaxed), 2);
        let idle = Instant::now();
        while idle.elapsed() < Duration::from_secs(63) {
            assert!(other.poll().unwrap().is_none());
        }
        for batch in 0..128u32 {
            let payload = |i: u32| {
                let seq = batch * 8 + i;
                let mut bytes = [0; 1420];
                bytes[..4].copy_from_slice(&seq.to_be_bytes());
                bytes[4..].fill(seq as u8);
                bytes
            };
            for i in 0..8 {
                queue(&payload(i), None, Instant::now());
            }
            for i in 0..8 {
                receive(&mut other, &payload(i));
            }
        }
        let stats = driver.derp.status();
        assert_eq!(stats[0].connections, 1);
        assert_eq!(stats[0].state, "connected");
        assert_eq!(stats[0].send_drops, 2);
        assert_eq!(stats[0].receive_drops, 0);
        assert!(stats[0].pings >= 2);
    }

    #[test]
    #[ignore = "requires two independent pinned Tailscale derpserver instances"]
    fn derp_official_reconnect_switches_region_nodes_and_resumes_delivery() {
        let official = |addr: &str, pin: &str| {
            node(
                std::env::var(addr).unwrap().parse().unwrap(),
                std::env::var(pin).unwrap(),
            )
        };
        let a = official("CORDUIT_DERP_ENDPOINT", "CORDUIT_DERP_PIN");
        let b = official("CORDUIT_DERP_SECOND", "CORDUIT_DERP_SECOND_PIN");
        let private = key::generate_private_key().unwrap();
        let public = key::public_from_private(&private);
        let end = Instant::now() + Duration::from_secs(15);
        let mut first = DerpClient::connect(&a, &private, &[], end).unwrap();
        let mut second = DerpClient::connect(&b, &private, &[], end).unwrap();
        let gate = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut entry = a.clone();
        entry.derp_port = gate.local_addr().unwrap().port();
        let mut driver = driver(vec![entry, b]);
        let bridge = Bridge::accept(gate, SocketAddr::new(a.ipv4.unwrap(), a.derp_port), end);
        let send = |peer: &mut DerpClient, driver: &mut DataDriver, bytes: &[u8]| {
            loop {
                assert!(Instant::now() < end, "DERP worker never delivered packet");
                peer.send_packet(&driver.keys.node_public, bytes).unwrap();
                std::thread::sleep(Duration::from_millis(25));
                while let Some((_, _, event)) = driver.derp.event(0) {
                    if let DerpEvent::Packet { source, data } = event
                        && data == bytes
                    {
                        assert_eq!(source, public);
                        return;
                    }
                }
                let _ = peer.poll().unwrap();
            }
        };
        send(&mut first, &mut driver, b"before");
        drop(bridge);
        send(&mut second, &mut driver, b"after");
        driver.derp.links[0]
            .send(Packet {
                dst: public,
                data: Payload::Owned(b"reply".to_vec()),
                ..queued()
            })
            .ok()
            .unwrap();
        loop {
            assert!(Instant::now() < end);
            if let Some(DerpEvent::Packet { data, source }) = second.poll().unwrap() {
                assert_eq!(source, driver.keys.node_public);
                assert_eq!(data, b"reply");
                break;
            }
        }
    }
}
