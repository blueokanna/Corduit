//! RFC 9484 remote access. Each address family has a single driver and
//! isolated in-process sockets. Peer advertisements never touch OS routes.
mod control;
mod packet;
#[cfg(test)]
mod tests;

use super::super::{
    OutboundProxy, TargetAddr, UdpReplySink,
    ip_stack::{IpLink, MAX_BURST, receive_batch},
};
use super::{IDLE, MasqueOutbound, SETUP, capsule, next_capsule, remaining};
use crate::common::stream::handshake::{Handshake, cancel_handshake};
use crate::common::{CancellationToken, stream::BoxStream};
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

pub struct ConnectIpOutbound {
    endpoint: MasqueOutbound,
    slots: [RwLock<Option<Arc<Session>>>; 2],
    udp_publication: Mutex<()>,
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

use crate::engine::config::chain_options::connect_ip_unicast as unicast;

impl ConnectIpOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        if config.outbound_type != OutboundType::ConnectIp {
            return Err(Error::config("Expected a CONNECT-IP outbound"));
        }
        Ok(Self {
            endpoint: MasqueOutbound::endpoint(config)?,
            slots: Default::default(),
            udp_publication: Mutex::new(()),
        })
    }

    pub(in crate::engine::outbound) fn open_hop(
        &self,
        next: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let TargetAddr::Ip(_) = next else {
            return Err(Error::config(
                "CONNECT-IP requires a numeric next-hop address",
            ));
        };
        let token = cancel.cloned().unwrap_or_default();
        let (session, remote) = self.destination(next, TCP, end, &token)?;
        let channel = session.link.tcp(remote, end, &token, None)?;
        if let Some(cancel) = cancel {
            channel.cancel_on(cancel);
        }
        Ok(Box::new(channel))
    }

    fn session(&self, v6: bool, end: Instant, token: &CancellationToken) -> Result<Arc<Session>> {
        let network = crate::common::socket::transport::begin_dial();
        let check = || {
            if token.is_cancelled() || network != generation() {
                Err(Error::network("CONNECT-IP setup cancelled"))
            } else {
                remaining(end)
            }
        };
        // Serialize setup for one family without blocking UDP lookups in the
        // other family. Only the final publication needs an exclusive lock.
        let slot = loop {
            if let Some(slot) =
                self.slots[usize::from(v6)].try_upgradable_read_for(check()?.min(POLL_SETUP))
            {
                break slot;
            }
        };
        check()?;
        if let Some(current) = slot.as_ref().filter(|s| s.link.active()) {
            return Ok(current.clone());
        }
        if let Some(old) = slot.as_ref() {
            old.link.stop();
        }
        let tcp = self.endpoint.dial(end)?;
        let handshake = cancel_handshake(&tcp, token)?;
        check()?;
        let (stream, prefix) = self.endpoint.open_stream(tcp, "connect-ip", PATH, end)?;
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
        // Disarm before sharing the transport. A concurrent callback that
        // already holds the descriptor makes this setup unusable.
        drop(
            Arc::try_unwrap(handshake.socket)
                .map_err(|_| Error::network("CONNECT-IP setup cancelled"))?,
        );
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
        *parking_lot::RwLockUpgradableReadGuard::upgrade(slot) = Some(session.clone());
        Ok(session)
    }

    fn destination(
        &self,
        target: &TargetAddr,
        protocol: u8,
        end: Instant,
        token: &CancellationToken,
    ) -> Result<(Arc<Session>, SocketAddr)> {
        let candidates = match target {
            TargetAddr::Ip(remote) => vec![*remote],
            TargetAddr::Domain(host, port) => {
                crate::common::socket::resolve_destination(host, *port, remaining(end)?)?
            }
        };
        let mut families = Vec::with_capacity(2);
        for remote in &candidates {
            if remote.port() != 0 && unicast(remote.ip()) && !families.contains(&remote.is_ipv6()) {
                families.push(remote.is_ipv6());
            }
        }
        let mut failure = Error::network("CONNECT-IP has no compatible unicast destination");
        for (index, &v6) in families.iter().enumerate() {
            let now = Instant::now();
            let share = end.saturating_duration_since(now) / (families.len() - index) as u32;
            let session = match self.session(v6, now + share, token) {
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
                drop(routes);
                return Ok((session, *remote));
            }
            failure = Error::network("CONNECT-IP destination outside advertised routes");
        }
        Err(failure)
    }

    fn reuse_udp(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        for (v6, slot) in [false, true].into_iter().zip(&self.slots) {
            if matches!(target, TargetAddr::Ip(addr) if addr.is_ipv6() != v6) {
                continue;
            }
            let slot = slot.read();
            let Some(session) = slot.as_ref().filter(|s| s.link.active()) else {
                continue;
            };
            let routes = session.routes.read();
            if session
                .link
                .submit_existing(target, data, sink, |remote| routes.require_udp(remote))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn publish_udp(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        session: &Session,
        remote: SocketAddr,
    ) -> Result<()> {
        // Only domain lookups can race across two address families. A literal
        // is already serialized by its own IP stack's association table.
        let _publish = if matches!(target, TargetAddr::Domain(..)) {
            let guard = self.udp_publication.lock();
            if self.reuse_udp(target, data, sink)? {
                return Ok(());
            }
            Some(guard)
        } else {
            None
        };
        let routes = session.routes.read();
        routes.require_udp(remote)?;
        session.link.submit(target, data, sink, || Ok(remote))
    }
}

impl Routes {
    fn require_udp(&self, remote: SocketAddr) -> Result<()> {
        if self.allows(remote.ip(), UDP) {
            Ok(())
        } else {
            Err(Error::network(
                "CONNECT-IP destination outside advertised routes",
            ))
        }
    }
}

const POLL_SETUP: Duration = Duration::from_millis(100);

impl Driver {
    fn write(&mut self, bytes: &[u8], timeout: Duration) -> Result<()> {
        let mut io = Handshake {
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
                        && let Some(packet) = session.incoming(packet)
                    {
                        incoming.push(packet);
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

impl Drop for ConnectIpOutbound {
    fn drop(&mut self) {
        let _ = self.disconnect();
    }
}

impl crate::engine::outbound::RelayEntry for ConnectIpOutbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }

    fn accepts_next_hop(&self, next: &TargetAddr) -> bool {
        matches!(next, TargetAddr::Ip(addr) if addr.port() != 0 && unicast(addr.ip()))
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

impl OutboundProxy for ConnectIpOutbound {
    fn tag(&self) -> &str {
        self.endpoint.tag()
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        self.endpoint.server_addr()
    }
    fn tcp_hop(&self) -> Option<super::super::TcpHop<'_>> {
        Some(super::super::TcpHop::ConnectIp(self))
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
            if let Some(session) = slot.write().take() {
                session.link.stop();
            }
        }
        Ok(())
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let (session, remote) = self.destination(
            target,
            UDP,
            Instant::now() + SETUP,
            &CancellationToken::new(),
        )?;
        session.link.exchange(remote, data)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        if self.reuse_udp(target, data, sink)? {
            return Ok(());
        }
        let (session, remote) = self.destination(
            target,
            UDP,
            Instant::now() + SETUP,
            &CancellationToken::new(),
        )?;
        self.publish_udp(target, data, sink, &session, remote)
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let target = TargetAddr::from(&probe);
        let token = CancellationToken::new();
        let (session, remote) = self.destination(&target, TCP, end, &token)?;
        let stream = session.link.tcp(remote, end, &token, Some(end))?;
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
        let (session, remote) = self.destination(&target, TCP, end, &token)?;
        let stream = session.link.tcp(remote, end, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(remote.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}
