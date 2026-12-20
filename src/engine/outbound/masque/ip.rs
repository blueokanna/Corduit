//! RFC 9484 remote access. Each address family has a single driver and
//! isolated in-process sockets. Peer advertisements never touch OS routes.
mod control;
#[cfg(test)]
mod tests;

use super::super::{
    OutboundProxy, TargetAddr, UdpReplySink,
    ip_stack::{IpLink, MAX_BURST, receive_batch},
};
use super::{IDLE, MasqueOutbound, SETUP, capsule, next_capsule, remaining};
use crate::common::{CancellationToken, socket::resolve_host, stream::BoxStream};
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use bytes::BytesMut;
use control::{Control, Routes};
use courierust::courierust_net::outbound::generation;
use parking_lot::{Mutex, RwLock};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MTU: usize = 1280;
const PATH: &str = "/.well-known/masque/ip/*/*/";
const READ_SLICE: Duration = Duration::from_millis(10);
const TCP: u8 = 6;
const UDP: u8 = 17;

pub(in crate::engine::outbound) struct ConnectIpOutbound {
    endpoint: MasqueOutbound,
    slots: [Mutex<Option<Arc<Session>>>; 2],
}

struct Session {
    local: IpAddr,
    routes: RwLock<Routes>,
    link: Arc<IpLink>,
}

struct Driver {
    stream: BoxStream,
    input: BytesMut,
    control: Control,
}

fn unicast(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && smoltcp::wire::IpAddress::from(ip).is_unicast()
        && match ip {
            IpAddr::V4(v4) => !v4.is_link_local() && v4.octets()[0] != 0,
            IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
        }
}

impl ConnectIpOutbound {
    pub(in crate::engine::outbound) fn new(config: OutboundConfig) -> Result<Self> {
        if config.outbound_type != OutboundType::ConnectIp {
            return Err(Error::config("Expected a CONNECT-IP outbound"));
        }
        Ok(Self {
            endpoint: MasqueOutbound::endpoint(config)?,
            slots: Default::default(),
        })
    }

    fn session(&self, v6: bool, end: Instant, token: &CancellationToken) -> Result<Arc<Session>> {
        let network = generation();
        let check = || {
            if token.is_cancelled() || network != generation() {
                Err(Error::network("CONNECT-IP setup cancelled"))
            } else {
                remaining(end)
            }
        };
        let mut slot = loop {
            if let Some(slot) = self.slots[usize::from(v6)].try_lock_for(check()?.min(POLL_SETUP)) {
                break slot;
            }
        };
        check()?;
        if let Some(current) = slot.as_ref().filter(|s| s.link.active()) {
            return Ok(current.clone());
        }
        if let Some(old) = slot.take() {
            old.link.stop();
        }
        let (stream, prefix) = self.endpoint.open_stream("connect-ip", PATH, end)?;
        let mut driver = Driver {
            stream,
            input: BytesMut::from(prefix.as_slice()),
            control: Control::new(v6),
        };
        driver.write(&driver.control.request(), check()?)?;
        let (local, routes) = loop {
            let left = check()?;
            if let Some((kind, body)) = next_capsule(&mut driver.input)? {
                if kind == 0 {
                    // No local flow exists before address and route negotiation.
                    control::datagram(&body)?;
                    continue;
                }
                driver.configure(kind, &body, left)?;
                if let (Some(local), Some(routes)) =
                    (driver.control.local, driver.control.routes.as_ref())
                    && routes.has_family(v6)
                {
                    break (local, driver.control.routes.take().unwrap());
                }
            } else {
                driver.read(left.min(POLL_SETUP))?;
            }
        };
        check()?;
        let session = Arc::new(Session {
            local,
            routes: RwLock::new(routes),
            link: Arc::new(IpLink::new(local, MTU, network)),
        });
        let worker = session.clone();
        std::thread::Builder::new()
            .name("corduit-connect-ip".into())
            .spawn(move || {
                struct Guard(Arc<Session>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.link.stop();
                    }
                }
                let guard = Guard(worker);
                if let Err(error) = driver.drive(&guard.0) {
                    tracing::debug!(%error, "CONNECT-IP driver stopped");
                }
            })?;
        *slot = Some(session.clone());
        Ok(session)
    }

    fn destination(
        &self,
        target: &TargetAddr,
        protocol: u8,
        end: Instant,
        token: &CancellationToken,
    ) -> Result<(Arc<IpLink>, SocketAddr)> {
        let candidates = match target {
            TargetAddr::Ip(remote) => vec![*remote],
            TargetAddr::Domain(host, port) => resolve_host(host, *port, remaining(end)?)?,
        };
        let mut families = Vec::with_capacity(2);
        for remote in &candidates {
            if remote.port() != 0 && unicast(remote.ip()) && !families.contains(&remote.is_ipv6()) {
                families.push(remote.is_ipv6());
            }
        }
        let mut failure = Error::network("CONNECT-IP has no compatible unicast destination");
        for (index, &v6) in families.iter().enumerate() {
            let share = remaining(end)? / (families.len() - index) as u32;
            let session = match self.session(v6, Instant::now() + share, token) {
                Ok(s) => s,
                Err(error) => {
                    failure = error;
                    continue;
                }
            };
            let routes = session.routes.read();
            if let Some(remote) = candidates.iter().find(|addr| {
                addr.is_ipv6() == v6
                    && addr.port() != 0
                    && unicast(addr.ip())
                    && addr.ip() != session.local
                    && routes.allows(addr.ip(), protocol)
            }) {
                return Ok((session.link.clone(), *remote));
            }
            failure = Error::network("CONNECT-IP destination outside advertised routes");
        }
        Err(failure)
    }
}

const POLL_SETUP: Duration = Duration::from_millis(100);

impl Driver {
    fn write(&mut self, bytes: &[u8], timeout: Duration) -> Result<()> {
        let mut io = super::super::chain::Handshake {
            io: &mut *self.stream,
            end: Instant::now() + timeout,
        };
        io.write_all(bytes)?;
        io.flush()?;
        Ok(())
    }

    // A successful read can leave plaintext inside TLS or HTTP/2 even if
    // the TCP socket is empty. Only wait on the socket after draining it.
    fn read(&mut self, timeout: Duration) -> Result<bool> {
        self.stream.set_read_timeout(Some(timeout))?;
        let mut buffer = [0; 8192];
        match self.stream.read(&mut buffer) {
            Ok(0) => Err(Error::network("CONNECT-IP peer closed the tunnel")),
            Ok(n) => {
                self.input.extend_from_slice(&buffer[..n]);
                Ok(true)
            }
            Err(e) if crate::common::driver_wake::transient(&e) => Ok(e.kind()
                == std::io::ErrorKind::Interrupted
                || e.get_ref()
                    .is_some_and(|source| source.is::<crate::common::stream::ReadBudget>())),
            Err(e) => Err(e.into()),
        }
    }

    fn configure(&mut self, kind: u64, body: &[u8], timeout: Duration) -> Result<()> {
        if let Some(reply) = self.control.update(kind, body)? {
            self.write(&reply, timeout)?;
        }
        Ok(())
    }

    fn drive(mut self, session: &Session) -> Result<()> {
        let link = &session.link;
        let mut last_flow = Instant::now();
        let batch = receive_batch(MTU);
        let mut incoming = Vec::with_capacity(batch);
        #[cfg(any(unix, windows))]
        let source = self.stream.poll_source();
        let mut drain = true;
        while link.active() && last_flow.elapsed() < IDLE {
            let mut buffered = false;
            for i in 0..MAX_BURST {
                let Some((kind, body)) = next_capsule(&mut self.input)? else {
                    break;
                };
                if kind == 0 {
                    if let Some(packet) = control::datagram(&body)?
                        && session.permits(packet, false)
                    {
                        incoming.push(packet.to_vec());
                    }
                } else {
                    self.configure(kind, &body, SETUP)?;
                    if self.control.local != Some(session.local) {
                        return Err(Error::network("CONNECT-IP address withdrawn"));
                    }
                    if let Some(routes) = self.control.routes.take() {
                        *session.routes.write() = routes;
                        incoming.retain(|packet| session.permits(packet, false));
                    }
                }
                if incoming.len() == batch || i + 1 == MAX_BURST {
                    buffered = true;
                    break;
                }
            }
            let (packets, replies, delay) = {
                let mut stack = link.stack.lock();
                if !link.active() {
                    break;
                }
                if !stack.idle() {
                    last_flow = Instant::now();
                }
                let (packets, replies, changed) = stack.poll(incoming.drain(..));
                if changed {
                    link.changed.notify_all();
                }
                // A write blocked by HTTP/2 flow control can read DATA while
                // processing WINDOW_UPDATE. Check the codec after it returns.
                drain |= !packets.is_empty();
                let delay = if buffered || drain {
                    Duration::ZERO
                } else {
                    link.wake.arm(stack.next_poll(), READ_SLICE)
                };
                (packets, replies, delay)
            };
            let polled = Instant::now();
            let burst = packets.len() >= MAX_BURST;
            for packet in packets {
                if !link.active() {
                    return Ok(());
                }
                if session.permits(&packet, true) {
                    self.write(&capsule(&packet), SETUP)?;
                }
            }
            for reply in replies {
                if !link.active() {
                    return Ok(());
                }
                reply.deliver();
            }
            if !buffered && !burst && link.active() {
                #[cfg(any(unix, windows))]
                if !drain
                    && let Some(source) = &source
                    && !link
                        .wake
                        .stream_readable(source, delay.saturating_sub(polled.elapsed()))?
                {
                    continue;
                }
                let timeout = if drain {
                    Duration::from_millis(2)
                } else {
                    delay
                        .saturating_sub(polled.elapsed())
                        .clamp(Duration::from_millis(1), READ_SLICE)
                };
                drain = self.read(timeout)?;
            }
        }
        Ok(())
    }
}

impl Session {
    // Only direct TCP/UDP endpoints are exposed. smoltcp verifies the
    // transport checksum and tuple before delivering anything to a socket.
    fn permits(&self, packet: &[u8], outbound: bool) -> bool {
        use smoltcp::wire::{Ipv4Packet, Ipv6Packet};
        if packet.len() > MTU {
            return false;
        }
        let (src, dst, proto): (IpAddr, IpAddr, u8) = match packet.first().map(|b| b >> 4) {
            Some(4) => {
                let Ok(ip) = Ipv4Packet::new_checked(packet) else {
                    return false;
                };
                if ip.total_len() as usize != packet.len()
                    || ip.hop_limit() == 0
                    || ip.more_frags()
                    || ip.frag_offset() != 0
                {
                    return false;
                }
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    ip.next_header().into(),
                )
            }
            Some(6) => {
                let Ok(ip) = Ipv6Packet::new_checked(packet) else {
                    return false;
                };
                if ip.payload_len() as usize + 40 != packet.len() || ip.hop_limit() == 0 {
                    return false;
                }
                (
                    ip.src_addr().into(),
                    ip.dst_addr().into(),
                    ip.next_header().into(),
                )
            }
            _ => return false,
        };
        let (local, remote) = if outbound { (src, dst) } else { (dst, src) };
        matches!(proto, TCP | UDP)
            && local == self.local
            && remote != local
            && unicast(remote)
            && self.routes.read().allows(remote, proto)
    }
}

impl Drop for ConnectIpOutbound {
    fn drop(&mut self) {
        let _ = self.disconnect();
    }
}

impl OutboundProxy for ConnectIpOutbound {
    fn tag(&self) -> &str {
        self.endpoint.tag()
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        self.endpoint.server_addr()
    }
    fn connect(&self) -> Result<()> {
        let token = CancellationToken::new();
        let end = Instant::now() + SETUP;
        self.session(false, Instant::now() + SETUP / 2, &token)
            .or_else(|_| self.session(true, end, &token))
            .map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        for slot in &self.slots {
            if let Some(session) = slot.lock().take() {
                session.link.stop();
            }
        }
        Ok(())
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let (link, remote) = self.destination(
            target,
            UDP,
            Instant::now() + SETUP,
            &CancellationToken::new(),
        )?;
        link.exchange(remote, data)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let (link, remote) = self.destination(
            target,
            UDP,
            Instant::now() + SETUP,
            &CancellationToken::new(),
        )?;
        link.submit(target, data, sink, || Ok(remote))
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let token = CancellationToken::new();
        let (link, remote) = self.destination(&target, TCP, end, &token)?;
        let stream = link.tcp(remote, end, &token, Some(end))?;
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
        let end = Instant::now() + SETUP;
        let token = cancellation_for(connection.as_ref());
        let (link, remote) = self.destination(&target, TCP, end, &token)?;
        let stream = link.tcp(remote, end, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(remote.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}
