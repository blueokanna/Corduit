//! WireGuard transport shared by all flows of one outbound generation.
//! The driver is the sole reader of the outer UDP socket. The inner IP
//! interface owns TCP state, checksums, peer selection and UDP demultiplexing.

use super::ip_stack::{self as stack, IpLink};

use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::{queued, transient};
use crate::common::socket::{resolve_host, udp_bind_for};
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::wireguard::{
    HandshakeFlight, MSG_TYPE_HANDSHAKE_RESP, MSG_TYPE_TRANSPORT, REKEY_TIMEOUT, WireGuardTunnel,
    WireguardSession,
};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use smoltcp::wire::IpAddress;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(10);
const REKEY: Duration = Duration::from_secs(REKEY_TIMEOUT);
pub(super) const POLL: Duration = Duration::from_millis(5);

pub struct WireguardOutbound {
    tag: String,
    server: String,
    port: u16,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    local_address: IpAddr,
    mtu: usize,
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

pub(super) fn decode_base64_key(s: &str) -> Result<[u8; 32]> {
    crate::crypto::codec::base64_decode(s)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::config("WireGuard keys must encode exactly 32 bytes"))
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
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let server = config
            .server
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .ok_or_else(|| Error::config("Invalid WireGuard server"))?;
        let port = config
            .port
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::config("Invalid WireGuard port"))?;
        let option = |names: &[&str]| {
            names
                .iter()
                .find_map(|k| config.options.get(*k))
                .and_then(nextjson::Value::as_str)
        };
        let key = |names: &[&str]| {
            let key = decode_base64_key(
                option(names)
                    .ok_or_else(|| Error::config(format!("WireGuard requires {}", names[0])))?,
            )?;
            if key == [0; 32] {
                return Err(Error::config("WireGuard requires nonzero keys"));
            }
            Ok(key)
        };
        let private_key = key(&["private-key", "privateKey"])?;
        let peer_public_key = key(&["public-key", "publicKey", "peer-public-key"])?;
        let preshared_key = option(&["preshared-key", "presharedKey", "pre-shared-key"])
            .map(decode_base64_key)
            .transpose()?;
        let local_address = Self::inner_address(&config.options)?;
        let mtu = config
            .options
            .get("mtu")
            .and_then(nextjson::Value::as_u64)
            .unwrap_or(1420) as usize;
        if !IpAddress::from(local_address).is_unicast()
            || local_address.is_loopback()
            || (local_address.is_ipv6() && mtu < 1280)
        {
            return Err(Error::config(
                "WireGuard requires a unicast local address and IPv6 MTU of at least 1280",
            ));
        }
        Ok(Self {
            tag: config.tag,
            server,
            port,
            private_key,
            peer_public_key,
            preshared_key,
            local_address,
            mtu,
            link: Mutex::new(None),
        })
    }

    fn inner_address(
        options: &std::collections::HashMap<String, nextjson::Value>,
    ) -> Result<IpAddr> {
        match ["local-address", "localAddress", "ip", "ipv6"]
            .iter()
            .find_map(|k| options.get(*k))
            .and_then(nextjson::Value::as_str)
        {
            Some(s) => s
                .split('/')
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| Error::config("Invalid WireGuard local address")),
            None => Ok(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }
    }

    fn accepts(local: IpAddr, remote: IpAddr) -> bool {
        remote.is_ipv4() == local.is_ipv4()
            && IpAddress::from(remote).is_unicast()
            && remote != local
            && !remote.is_loopback()
    }

    pub(super) fn accepts_hop(config: &OutboundConfig, host: &str) -> bool {
        Self::inner_address(&config.options).is_ok_and(|local| {
            host.parse()
                .is_ok_and(|remote| Self::accepts(local, remote))
        })
    }

    pub(super) fn open_hop(
        &self,
        next: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        // WireGuard carries IP packets. Never resolve a later proxy on the host.
        let TargetAddr::Ip(_) = next else {
            return Err(Error::config(
                "WireGuard requires a numeric next-hop address",
            ));
        };
        let remote = self.destination(next, end)?;
        let token = cancel.cloned().unwrap_or_default();
        let stream = self
            .connected(end, &token)?
            .tcp(remote, end, &token, None)?;
        if let Some(cancel) = cancel {
            stream.cancel_on(cancel);
        }
        Ok(Box::new(stream))
    }

    pub(super) fn destination(&self, target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
        let valid =
            |addr: &SocketAddr| addr.port() != 0 && Self::accepts(self.local_address, addr.ip());
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(valid),
            TargetAddr::Domain(host, port) => resolve_host(host, *port, remaining(deadline)?)?
                .into_iter()
                .find(valid),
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
        let network = generation();
        let endpoints = resolve_host(&self.server, self.port, remaining(deadline)?)?;
        let mut failure = Error::network("WireGuard endpoint unavailable");
        for (i, endpoint) in endpoints.iter().enumerate() {
            if cancel.is_cancelled() || network != generation() {
                return Err(Error::network("WireGuard connection cancelled"));
            }
            let share = remaining(deadline)? / (endpoints.len() - i) as u32;
            match self.handshake(*endpoint, Instant::now() + share, cancel, network) {
                Ok((socket, tunnel)) => {
                    let link = Arc::new(Link::new(self.local_address, self.mtu, network, &tunnel));
                    let worker = link.clone();
                    let mtu = self.mtu;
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
                            if let Err(err) = guard.0.drive(socket, tunnel, mtu) {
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
    ) -> Result<(UdpSocket, WireGuardTunnel)> {
        let read_slice = Duration::from_millis(100);
        let socket = udp_bind_for(
            SocketAddr::from(([0; 4], 0)),
            remaining(deadline)?.min(read_slice),
            Some(peer.ip()),
        )?;
        socket.connect(peer)?;
        socket.set_write_timeout(Some(remaining(deadline)?.min(Duration::from_secs(1))))?;
        let mut tunnel = WireGuardTunnel::new(
            self.private_key,
            self.peer_public_key,
            self.preshared_key,
            peer,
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
                socket.set_read_timeout(Some(left))?;
            }
            if Instant::now() >= next {
                socket.send(&flight.begin(&mut tunnel).map_err(protocol)?)?;
                next = Instant::now() + REKEY;
            }
            match socket.recv(&mut response) {
                Ok(64) => {
                    if !cancel.is_cancelled()
                        && network == generation()
                        && Instant::now() < deadline
                        && let Some(retry) = flight
                            .retry(&mut tunnel, &response[..64])
                            .map_err(protocol)?
                    {
                        socket.send(&retry)?;
                    }
                }
                Ok(92)
                    if response[..4] == [MSG_TYPE_HANDSHAKE_RESP, 0, 0, 0]
                        && tunnel.process_handshake_response(&response[..92]).is_ok() =>
                {
                    if cancel.is_cancelled() || network != generation() {
                        return Err(Error::network("WireGuard handshake cancelled"));
                    }
                    socket.send(&tunnel.create_keepalive().map_err(protocol)?)?;
                    socket.set_read_timeout(Some(POLL))?;
                    return Ok((socket, tunnel));
                }
                Ok(_) => (),
                Err(e) if transient(&e) => (),
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let deadline = Instant::now() + SETUP;
        let remote = self.destination(target, deadline)?;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.exchange(remote, data)
    }
}

impl Link {
    pub(super) fn new(local: IpAddr, mtu: usize, network: u64, tunnel: &WireGuardTunnel) -> Self {
        Self {
            inner: Arc::new(IpLink::new(local, mtu, network)),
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
        socket: UdpSocket,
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
                socket.send(&flight.begin(&mut tunnel).map_err(protocol)?)?;
                next_handshake = Instant::now() + REKEY;
            }
            for packet in &mut packets {
                if !self.active() {
                    return Ok(());
                }
                if packet.len() > mtu {
                    return Err(Error::protocol("WireGuard IP packet exceeds MTU"));
                }
                packet.resize(packet.len().next_multiple_of(16).min(mtu), 0);
                socket.send(&tunnel.encrypt_packet(packet).map_err(protocol)?)?;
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
                    .readable(&socket, delay.saturating_sub(polled.elapsed()))?
            {
                continue;
            }
            for index in 0..batch {
                if !self.active() || (index != 0 && !queued(&socket)?) {
                    break;
                }
                match socket.recv(&mut buf) {
                    Ok(n)
                        if (32..=mtu + 32).contains(&n)
                            && buf[..4] == [MSG_TYPE_TRANSPORT, 0, 0, 0] =>
                    {
                        let decoded = match tunnel.decrypt_packet(&buf[..n]) {
                            Err(crate::protocol::wireguard::WireGuardError::InvalidPacket) => {
                                let Some(old) = &previous else {
                                    continue;
                                };
                                old.decrypt_packet(&buf[..n])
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
                    Ok(64) => {
                        if let Some(retry) =
                            flight.retry(&mut tunnel, &buf[..64]).map_err(protocol)?
                            && self.active()
                        {
                            socket.send(&retry)?;
                        }
                    }
                    Ok(92)
                        if buf[..4] == [MSG_TYPE_HANDSHAKE_RESP, 0, 0, 0]
                            && tunnel.handshake_state.is_some() =>
                    {
                        let old = tunnel.session.clone();
                        if tunnel.process_handshake_response(&buf[..92]).is_ok()
                            && self.active()
                            && let Some(current) = tunnel.session.as_ref()
                        {
                            previous = old;
                            *self.session.lock() = Arc::downgrade(current);
                            socket.send(&tunnel.create_keepalive().map_err(protocol)?)?;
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
        Some((self.server.clone(), self.port))
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        link.submit(target, data, sink, || self.destination(target, deadline))
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let deadline = Instant::now() + probe.remaining()?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let remote = self.destination(&target, deadline)?;
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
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
        let peer = self.destination(&target, deadline)?;
        let link = self.connected(deadline, &token)?;
        let stream = link.tcp(peer, deadline, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(peer.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}
