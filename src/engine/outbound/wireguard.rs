//! WireGuard transport shared by all flows of one outbound generation.
//! The driver is the sole reader of the outer UDP socket. The inner IP
//! interface owns TCP state, checksums, peer selection and UDP demultiplexing.

mod outer;

use super::ip_stack::{self as stack, IpLink};

use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::{queued, transient};
use crate::common::socket::{resolve_host, udp_bind_for};
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::config::chain_options::compatible_peer;
use crate::engine::config::vpn_options::wireguard::Options;
#[cfg(test)]
pub(super) use crate::engine::config::vpn_options::wireguard::decode_base64_key;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::wireguard::amnezia::Kind;
use crate::protocol::wireguard::{
    HandshakeFlight, REKEY_TIMEOUT, WireGuardTunnel, WireguardSession,
};
use courierust::courierust_net::outbound::generation;
pub(super) use outer::Outer;
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(10);
const REKEY: Duration = Duration::from_secs(REKEY_TIMEOUT);
pub(super) const POLL: Duration = Duration::from_millis(5);

pub struct WireguardOutbound {
    tag: String,
    options: Options,
    pub(super) link: Mutex<Option<Arc<Link>>>,
}

pub(super) struct Link {
    inner: Arc<IpLink>,
    pub(super) session: Mutex<std::sync::Weak<WireguardSession>>,
}

impl std::ops::Deref for Link {
    type Target = Arc<IpLink>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("WireGuard connection timed out"))
}

fn protocol(e: crate::protocol::wireguard::WireGuardError) -> Error {
    Error::protocol(format!("WireGuard: {e}"))
}

impl WireguardOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = Options::parse(&config)?;
        Ok(Self {
            tag: config.tag,
            options,
            link: Mutex::new(None),
        })
    }

    pub(super) fn open_hop(
        &self,
        next: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        // WireGuard carries IP packets. Never resolve a later proxy on the host.
        if !self.options.accepts_hop(next) {
            return Err(Error::config(
                "WireGuard requires a compatible next hop or in-tunnel DNS",
            ));
        }
        let token = cancel.cloned().unwrap_or_default();
        let link = self.connected(end, &token)?;
        let remote = self.destination(next, end, &link, &token)?;
        let stream = link.tcp(remote, end, &token, None)?;
        if let Some(cancel) = cancel {
            stream.cancel_on(cancel);
        }
        Ok(Box::new(stream))
    }

    fn destination(
        &self,
        target: &TargetAddr,
        deadline: Instant,
        link: &Link,
        token: &CancellationToken,
    ) -> Result<SocketAddr> {
        let valid = |addr: &SocketAddr| {
            addr.port() != 0
                && self
                    .options
                    .locals()
                    .any(|local| compatible_peer(local, addr.ip()))
        };
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(valid),
            TargetAddr::Domain(host, port) if !self.options.dns.is_empty() => {
                let ip = stack::dns::resolve(
                    &self.options.dns,
                    &link.inner,
                    host,
                    deadline,
                    token,
                    |_| true,
                )?;
                Some(SocketAddr::new(ip, *port)).filter(valid)
            }
            TargetAddr::Domain(host, port) => {
                crate::common::socket::resolve_destination(host, *port, remaining(deadline)?)?
                    .into_iter()
                    .find(valid)
            }
        }
        .ok_or_else(|| Error::network("WireGuard target has no compatible unicast address"))
    }

    pub(super) fn connected(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Arc<Link>> {
        let mut current = loop {
            if cancel.is_cancelled() {
                return Err(Error::network("WireGuard connection cancelled"));
            }
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        if let Some(link) = current.as_ref().filter(|link| link.reusable()) {
            return Ok(link.clone());
        }
        if let Some(old) = current.take() {
            old.stop();
        }
        let network = crate::common::socket::transport::begin_dial();
        let endpoints = resolve_host(
            &self.options.server,
            self.options.port,
            remaining(deadline)?,
        )?;
        let mut failure = Error::network("WireGuard endpoint unavailable");
        for (i, endpoint) in endpoints.iter().enumerate() {
            if cancel.is_cancelled() || network != generation() {
                return Err(Error::network("WireGuard connection cancelled"));
            }
            let share = remaining(deadline)? / (endpoints.len() - i) as u32;
            match self.handshake(*endpoint, Instant::now() + share, cancel, network) {
                Ok((outer, tunnel)) => {
                    let mtu = self.options.mtu;
                    let inner = match (self.options.local_address, self.options.secondary) {
                        (IpAddr::V4(ip), Some(ipv6)) => IpLink::dual_stack(ip, ipv6, mtu, network)?,
                        (local, _) => IpLink::new(local, mtu, network),
                    };
                    let link = Arc::new(Link::new(inner, &tunnel));
                    let worker = link.clone();
                    std::thread::Builder::new()
                        .name("corduit-wireguard".into())
                        .spawn(move || {
                            struct Guard(Arc<Link>);
                            impl Drop for Guard {
                                fn drop(&mut self) {
                                    self.0.stop();
                                }
                            }
                            let guard = Guard(worker);
                            if let Err(err) = guard.0.drive(outer, tunnel, mtu) {
                                tracing::debug!(%err,"WireGuard driver stopped");
                            }
                        })?;
                    *current = Some(link.clone());
                    return Ok(link);
                }
                Err(err) => failure = err,
            }
        }
        Err(failure)
    }

    fn handshake(
        &self,
        peer: SocketAddr,
        deadline: Instant,
        cancel: &CancellationToken,
        network: u64,
    ) -> Result<(Outer, WireGuardTunnel)> {
        let read_slice = Duration::from_millis(100);
        let socket = udp_bind_for(
            SocketAddr::from(([0; 4], 0)),
            remaining(deadline)?.min(read_slice),
            Some(peer.ip()),
        )?;
        socket.connect(peer)?;
        socket.set_write_timeout(Some(remaining(deadline)?.min(Duration::from_secs(1))))?;
        let mut tunnel = WireGuardTunnel::new(
            self.options.private_key,
            self.options.peer_public_key,
            self.options.preshared_key,
            peer,
        );
        let mut outer = Outer::new(
            socket,
            self.options.amnezia.clone(),
            tunnel.public_key,
            self.options.reserved,
        );
        let mut next = Instant::now();
        let mut flight = HandshakeFlight::default();
        let mut response = vec![0u8; 65536];
        loop {
            if cancel.is_cancelled() || network != generation() {
                return Err(Error::network("WireGuard handshake cancelled"));
            }
            let left = remaining(deadline)?;
            if left < read_slice {
                outer.socket.set_read_timeout(Some(left))?;
            }
            if Instant::now() >= next {
                let packet = flight
                    .begin(&mut tunnel, outer.initiation_type()?)
                    .map_err(protocol)?;
                outer.send_initiation(&packet, deadline)?;
                next = Instant::now() + REKEY;
            }
            match outer.recv(&mut response) {
                Ok(Some((Kind::Cookie, packet))) => {
                    if !cancel.is_cancelled()
                        && network == generation()
                        && Instant::now() < deadline
                        && let Some(retry) = flight
                            .retry(&mut tunnel, packet, outer.initiation_type()?)
                            .map_err(protocol)?
                    {
                        outer.send_initiation(&retry, deadline)?;
                    }
                }
                Ok(Some((Kind::Response, packet)))
                    if tunnel.process_handshake_response(packet).is_ok() =>
                {
                    if cancel.is_cancelled() || network != generation() {
                        return Err(Error::network("WireGuard handshake cancelled"));
                    }
                    outer.send(
                        Kind::Transport,
                        &tunnel.create_keepalive().map_err(protocol)?,
                    )?;
                    outer.socket.set_read_timeout(Some(POLL))?;
                    return Ok((outer, tunnel));
                }
                Ok(_) => (),
                Err(e) if transient(&e) => (),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let deadline = Instant::now() + SETUP;
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        let remote = self.destination(target, deadline, &link, &token)?;
        link.exchange(remote, data)
    }
}

impl Link {
    pub(super) fn new(inner: IpLink, tunnel: &WireGuardTunnel) -> Self {
        Self {
            inner: Arc::new(inner),
            session: Mutex::new(
                tunnel
                    .session
                    .as_ref()
                    .map(Arc::downgrade)
                    .unwrap_or_default(),
            ),
        }
    }

    // The driver may still be asleep when the first post-expiry flow arrives.
    pub(super) fn reusable(&self) -> bool {
        self.active()
            && self
                .session
                .lock()
                .upgrade()
                .is_some_and(|s| !s.is_expired())
    }

    pub(super) fn drive(
        &self,
        mut outer: Outer,
        mut tunnel: WireGuardTunnel,
        mtu: usize,
    ) -> Result<()> {
        // Receive complete outer datagrams. On Windows truncation is an I/O
        // error and must not tear down unrelated flows sharing this tunnel.
        let mut buf = vec![0u8; 65536];
        let mut next_handshake = Instant::now();
        let mut flight = HandshakeFlight::default();
        let batch = stack::receive_batch(mtu);
        let mut incoming = Vec::with_capacity(batch);
        let mut previous: Option<Arc<WireguardSession>> = None;
        while self.active() {
            if previous.as_ref().is_some_and(|old| old.is_expired()) {
                previous = None;
            }
            if tunnel.is_session_expired() {
                break;
            }
            let (mut packets, deliveries, delay) = {
                let mut stack = self.stack.lock();
                if stack.idle()
                    && incoming.is_empty()
                    && self.active()
                    && tunnel.handshake_state.is_none()
                {
                    self.changed.wait_for(&mut stack, Duration::from_secs(1));
                    if stack.idle() {
                        continue;
                    }
                }
                if !self.active() || tunnel.is_session_expired() {
                    break;
                }
                let (packets, replies, changed) = stack.poll(incoming.drain(..));
                if changed {
                    self.changed.notify_all();
                }
                let delay = if packets.len() >= stack::MAX_BURST {
                    Duration::ZERO
                } else {
                    self.wake.arm(stack.next_poll(), POLL)
                };
                (packets, replies, delay)
            };
            let polled = Instant::now();
            if tunnel.needs_rekey() && Instant::now() >= next_handshake && self.active() {
                let packet = flight
                    .begin(&mut tunnel, outer.initiation_type()?)
                    .map_err(protocol)?;
                outer.send_initiation(&packet, Instant::now() + REKEY)?;
                next_handshake = Instant::now() + REKEY;
            }
            for packet in &mut packets {
                if !self.active() {
                    return Ok(());
                }
                if packet.len() > mtu {
                    return Err(Error::protocol("WireGuard IP packet exceeds MTU"));
                }
                tunnel.encrypt_packet_in_place(packet).map_err(protocol)?;
                outer.send(Kind::Transport, packet)?;
            }
            for reply in deliveries {
                if !self.active() {
                    return Ok(());
                }
                reply.deliver();
            }
            // Only the first receive may wait. Feed already queued datagrams
            // to smoltcp under one lock, then give senders and timers a turn.
            // A full transmit burst may leave queued packets in the IP stack.
            if !self.active()
                || !self
                    .wake
                    .readable(&outer.socket, delay.saturating_sub(polled.elapsed()))?
            {
                continue;
            }
            for index in 0..batch {
                if !self.active() || (index != 0 && !queued(&outer.socket)?) {
                    break;
                }
                match outer.recv(&mut buf) {
                    Ok(Some((Kind::Transport, record))) if record.len() <= mtu + 32 => {
                        let decoded = match tunnel.decrypt_packet(record) {
                            Err(crate::protocol::wireguard::WireGuardError::InvalidPacket) => {
                                let Some(old) = &previous else {
                                    continue;
                                };
                                old.decrypt_packet(record)
                            }
                            result => result,
                        };
                        if let Ok(packet) = decoded
                            && !packet.is_empty()
                            && packet.len() <= mtu
                        {
                            incoming.push(packet);
                        }
                    }
                    Ok(Some((Kind::Cookie, packet))) => {
                        if let Some(retry) = flight
                            .retry(&mut tunnel, packet, outer.initiation_type()?)
                            .map_err(protocol)?
                            && self.active()
                        {
                            outer.send_initiation(&retry, Instant::now() + REKEY)?;
                        }
                    }
                    Ok(Some((Kind::Response, packet))) if tunnel.handshake_state.is_some() => {
                        let old = tunnel.session.clone();
                        if tunnel.process_handshake_response(packet).is_ok()
                            && self.active()
                            && let Some(current) = tunnel.session.as_ref()
                        {
                            previous = old;
                            *self.session.lock() = Arc::downgrade(current);
                            outer.send(
                                Kind::Transport,
                                &tunnel.create_keepalive().map_err(protocol)?,
                            )?;
                        }
                    }
                    Ok(_) => (),
                    Err(e) if transient(&e) => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }
}

impl Drop for WireguardOutbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl crate::engine::outbound::RelayEntry for WireguardOutbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }

    fn accepts_next_hop(&self, next: &TargetAddr) -> bool {
        self.options.accepts_hop(next)
    }

    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.open_hop(target, end, Some(cancel))
    }
}

impl OutboundProxy for WireguardOutbound {
    fn connect(&self) -> Result<()> {
        self.connected(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Wireguard(self))
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.options.server.clone(), self.options.port))
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn try_udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        let Some(link) = self.link.try_lock().and_then(|slot| slot.clone()) else {
            return Ok(false);
        };
        if !link.active()
            || link
                .session
                .try_lock()
                .and_then(|s| s.upgrade())
                .is_none_or(|s| s.is_expired())
        {
            return Ok(false);
        }
        link.try_submit_existing(target, data, sink)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        link.submit(target, data, sink, || {
            self.destination(target, deadline, &link, &token)
        })
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let deadline = Instant::now() + probe.remaining()?;
        let target = TargetAddr::from(&probe);
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        let remote = self.destination(&target, deadline, &link, &token)?;
        let stream = link.tcp(remote, deadline, &token, Some(deadline))?;
        probe.finish_stream(Box::new(stream))
    }
    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }
    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let token = cancellation_for(connection.as_ref());
        let link = self.connected(deadline, &token)?;
        let peer = self.destination(&target, deadline, &link, &token)?;
        let stream = link.tcp(peer, deadline, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(peer.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}
