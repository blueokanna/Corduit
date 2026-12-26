//! Authenticated TLS tunnels. The host completes interactive login, and a
//! single driver owns TLS, framing, liveness and the IP stack for each node.
mod driver;
mod globalprotect;
mod negotiation;
mod routes;
#[cfg(test)]
mod tests;

use super::ip_stack::{IpLink, dns};
use super::{OutboundProxy, RelayEntry, TargetAddr, TcpDialer, TcpHop, UdpReplySink, tcp};
use crate::common::http_probe::HttpProbe;
use crate::common::shared_socket::SharedTcpStream;
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{SocketGuard, interrupt_owned, left};
use crate::common::{CancellationToken, cancel::CancelRegistration, socket};
use crate::engine::config::OutboundConfig;
use crate::engine::config::chain_options::connect_ip_unicast;
use crate::engine::config::vpn_options::ssl_vpn::{Login, Options};
use crate::engine::error::{Error, Result};
use crate::protocol::tls::{ClientConfig, TlsConnector};
use courierust::courierust_fingerprint::TlsProfile;
use courierust::courierust_net::outbound::generation;
use negotiation::{Assignment, Framing};
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SETUP: Duration = Duration::from_secs(20);

pub struct SslVpnOutbound {
    tag: String,
    options: Options,
    connector: TlsConnector,
    opening: Mutex<()>,
    state: Mutex<State>,
}

#[derive(Default)]
enum State {
    #[default]
    Idle,
    Opening(CancellationToken),
    // The driver owns the link. On EOF its sockets and buffers can be freed
    // even if no further flow ever visits this node.
    Ready(std::sync::Weak<Session>),
}

impl State {
    fn close(self) {
        match self {
            Self::Idle => (),
            Self::Opening(token) => token.cancel(),
            Self::Ready(session) => {
                if let Some(session) = session.upgrade() {
                    session.stop();
                }
            }
        }
    }
}

struct Session {
    link: Arc<IpLink>,
    settings: Assignment,
    socket: SharedTcpStream,
    drain_only: Arc<AtomicBool>,
    _network: Option<CancelRegistration>,
    _shutdown: Option<CancelRegistration>,
}

struct Transport {
    guard: SocketGuard<SharedTcpStream>,
    stream: BoxStream,
    drain_only: Arc<AtomicBool>,
}

// Courierust can read several encrypted records in one recv. Once the
// driver has consumed a record, exhaust that buffer before parking. A
// WouldBlock from this reader preserves partial TLS headers and payloads.
struct Reader {
    socket: Arc<std::net::TcpStream>,
    drain_only: Arc<AtomicBool>,
}

impl courierust::courierust_io::Read for Reader {
    fn read(&mut self, dst: &mut [u8]) -> courierust::Result<usize> {
        if self.drain_only.load(Ordering::Relaxed) {
            return Err(courierust::Error::new(
                courierust::courierust_error::ErrorKind::WouldBlock,
            ));
        }
        self.socket.read(dst)
    }
}

impl Session {
    fn stop(&self) {
        self.socket.interrupt();
        self.link.stop();
    }

    fn destination(
        &self,
        target: &TargetAddr,
        end: Instant,
        cancel: &CancellationToken,
    ) -> Result<SocketAddr> {
        let invalid = || Error::protocol("Unreachable SSL VPN destination");
        if target.port() == 0 {
            return Err(invalid());
        }
        let addr = match target {
            TargetAddr::Ip(addr) => *addr,
            TargetAddr::Domain(host, port) => {
                let ip = dns::resolve(&self.settings.dns, &self.link, host, end, cancel, |ip| {
                    self.settings.accepts(ip)
                })?;
                SocketAddr::new(ip, *port)
            }
        };
        if !self.settings.accepts(addr.ip())
            || matches!(addr, SocketAddr::V6(v6) if v6.scope_id() != 0)
        {
            return Err(invalid());
        }
        Ok(addr)
    }
}

impl SslVpnOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        let options = Options::parse(&config)?;
        // Courierust 1.1.3 fails the TLS 1.2 ChaCha20-Poly1305 handshake
        // with Go. Offer ECDHE with AES-GCM for 1.2, and all three 1.3
        // suites. Never retry a failed handshake with reduced verification.
        let profile = TlsProfile {
            supported_versions: vec![0x0304, 0x0303],
            ciphers: vec![0x1303, 0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030],
            extensions: vec![0, 10, 13, 11, 0xff01, 23, 43, 51, 16],
            groups: vec![29, 23],
            point_formats: vec![0],
            signature_algorithms: vec![
                0x0809, 0x080a, 0x0804, 0x0805, 0x0403, 0x0503, 0x0807, 0x0401, 0x0501,
            ],
            ..TlsProfile::default()
        };
        let connector = TlsConnector::with_profile(
            ClientConfig {
                server_name: Some(options.sni.clone()),
                alpn: vec!["http/1.1".into()],
                skip_cert_verify: false,
                enable_sni: true,
            },
            profile,
        )
        .map_err(crate::engine::tls::handshake_error)?;
        Ok(Self {
            tag: config.tag,
            options,
            connector,
            opening: Mutex::new(()),
            state: Mutex::new(State::Idle),
        })
    }

    fn ready(&self) -> Option<Arc<Session>> {
        match &*self.state.lock() {
            State::Ready(session) => session.upgrade().filter(|s| s.link.active()),
            _ => None,
        }
    }

    fn session(&self, end: Instant, cancel: &CancellationToken) -> Result<Arc<Session>> {
        let network = socket::transport::begin_dial();
        let check = || -> Result<()> {
            left(end)?;
            tcp::check_cancelled(cancel)?;
            if generation() != network {
                return Err(Error::network("SSL VPN network changed"));
            }
            Ok(())
        };
        check()?;
        if let Some(session) = self.ready() {
            return Ok(session);
        }
        // Serialize setup, never hold the state lock across DNS or TLS. A
        // concurrent disconnect can still interrupt an unpublished connection.
        let _opening = loop {
            check()?;
            if let Some(guard) = self
                .opening
                .try_lock_for(left(end)?.min(Duration::from_millis(50)))
            {
                break guard;
            }
        };
        check()?;
        if let Some(session) = self.ready() {
            return Ok(session);
        }
        let token = CancellationToken::new();
        let old = std::mem::replace(&mut *self.state.lock(), State::Opening(token.clone()));
        old.close();
        let network_hook = socket::transport::NETWORK_CHANGES.watch(token.clone());
        let result: Result<Arc<Session>> = (|| {
            check()?;
            let setup = token.clone();
            let parent = cancel.on_cancel_scoped(move || setup.cancel());
            let (session, stream, prefix) = self.open(end, &token, network, network_hook)?;
            drop(parent);
            check()?;
            tcp::check_cancelled(&token)?;
            let worker = session.clone();
            std::thread::Builder::new()
                .name(
                    match session.settings.framing {
                        Framing::Cstp => "corduit-cstp",
                        Framing::Gpst => "corduit-gpst",
                    }
                    .into(),
                )
                .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                .spawn(move || driver::run(worker, stream, prefix))?;
            Ok(session)
        })();
        let mut state = self.state.lock();
        if matches!(*state, State::Opening(_)) {
            *state = State::Idle;
            let session = result?;
            if session.link.active() && !token.is_cancelled() {
                *state = State::Ready(Arc::downgrade(&session));
                return Ok(session);
            }
            drop(state);
            session.stop();
        } else if let Ok(session) = result {
            drop(state);
            session.stop();
        }
        Err(Error::network("SSL VPN session closed during setup"))
    }

    fn open_tls(
        &self,
        end: Instant,
        cancel: &CancellationToken,
        pinned: Option<SocketAddr>,
    ) -> Result<Transport> {
        tcp::check_cancelled(cancel)?;
        let socket = match pinned {
            Some(peer) => socket::connect(&peer, left(end)?)?,
            None => socket::connect_host(&self.options.server, self.options.port, left(end)?)?,
        };
        let guard = interrupt_owned(socket, end, cancel)?;
        tcp::check_cancelled(cancel)?;
        let raw = guard.socket.as_ref().clone();
        raw.set_read_timeout(Some(left(end)?))?;
        raw.set_write_timeout(Some(left(end)?))?;
        let drain_only = Arc::new(AtomicBool::new(false));
        let reader = Reader {
            socket: raw.socket(),
            drain_only: drain_only.clone(),
        };
        let (stream, _) = self
            .connector
            .connect_with_reader(
                reader,
                raw.socket(),
                &self.options.sni,
                &self.options.roots,
                &[],
            )
            .map_err(crate::engine::tls::handshake_error)?;
        tcp::check_cancelled(cancel)?;
        Ok(Transport {
            guard,
            stream,
            drain_only,
        })
    }

    fn open(
        &self,
        end: Instant,
        cancel: &CancellationToken,
        network: u64,
        network_hook: Option<CancelRegistration>,
    ) -> Result<(Arc<Session>, BoxStream, Vec<u8>)> {
        let mut tls = self.open_tls(end, cancel, None)?;
        let (settings, prefix) = match &self.options.login {
            Login::AnyConnect(cookie) => {
                negotiation::connect(&mut *tls.stream, &self.options, cookie, end)?
            }
            Login::GlobalProtect(login) => {
                // Keep the assignment and the tunnel on the same authenticated
                // gateway, including when the hostname has multiple addresses.
                let peer = tls
                    .stream
                    .peer_addr()
                    .ok_or_else(|| Error::network("Missing GlobalProtect gateway address"))?;
                let mut config =
                    globalprotect::get_config(&mut *tls.stream, &self.options, login, end)?;
                drop(tls);
                let since = Instant::now();
                let deadline = config
                    .settings
                    .lifetime
                    .and_then(|d| since.checked_add(d))
                    .map_or(end, |t| t.min(end));
                tls = self.open_tls(deadline, cancel, Some(peer))?;
                globalprotect::start(&mut *tls.stream, &config.path, login, deadline)?;
                if let Some(ttl) = &mut config.settings.lifetime {
                    *ttl = ttl
                        .checked_sub(since.elapsed())
                        .ok_or_else(|| Error::auth("GlobalProtect session expired"))?;
                }
                (config.settings, Vec::new())
            }
        };
        let Transport {
            guard,
            stream,
            drain_only,
        } = tls;
        let raw = guard.socket.as_ref().clone();
        let mtu = settings.mtu;
        let link = Arc::new(match (settings.ipv4, settings.ipv6) {
            (Some(v4), Some(v6)) => IpLink::dual_stack(v4, v6, mtu, network)?,
            (Some(v4), None) => IpLink::new(v4.into(), mtu, network),
            (None, Some(v6)) => IpLink::new(v6.into(), mtu, network),
            _ => return Err(Error::protocol("Missing SSL VPN assignment")),
        });
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let weak = Arc::downgrade(&link);
        let socket = raw.clone();
        let shutdown = cancel.on_cancel_scoped(move || {
            socket.interrupt();
            if let Some(link) = weak.upgrade() {
                link.stop();
            }
        });
        Ok((
            Arc::new(Session {
                settings,
                link,
                socket: raw,
                drain_only,
                _network: network_hook,
                _shutdown: shutdown,
            }),
            stream,
            prefix,
        ))
    }
}

impl Drop for SslVpnOutbound {
    fn drop(&mut self) {
        std::mem::take(self.state.get_mut()).close();
    }
}

impl RelayEntry for SslVpnOutbound {
    fn returns_ip_channel(&self) -> bool {
        true
    }

    fn accepts_next_hop(&self, target: &TargetAddr) -> bool {
        matches!(target, TargetAddr::Ip(addr) if addr.port() != 0 && connect_ip_unicast(addr.ip()))
    }

    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let end = end.min(Instant::now() + SETUP);
        let session = self.session(end, cancel)?;
        let addr = session.destination(target, end, cancel)?;
        let stream = session.link.tcp(addr, end, cancel, None)?;
        stream.cancel_on(cancel);
        Ok(Box::new(stream))
    }
}

impl OutboundProxy for SslVpnOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn tcp_hop(&self) -> Option<TcpHop<'_>> {
        Some(TcpHop::Entry(self))
    }
    fn tcp_dialer(&self) -> Option<&dyn TcpDialer> {
        Some(self)
    }
    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.options.server.clone(), self.options.port))
    }
    fn supports_udp(&self) -> bool {
        true
    }
    fn accepts_udp_domain(&self, _: bool) -> bool {
        true
    }
    fn connect(&self) -> Result<()> {
        self.session(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }
    fn disconnect(&self) -> Result<()> {
        let old = std::mem::take(&mut *self.state.lock());
        old.close();
        Ok(())
    }
    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + SETUP;
        let cancel = CancellationToken::new();
        let session = self.session(end, &cancel)?;
        let remote = session.destination(target, end, &cancel)?;
        session.link.exchange_until(remote, data, end, None)
    }
    fn try_udp_submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
    ) -> Result<bool> {
        let session = self.state.try_lock().and_then(|state| match &*state {
            State::Ready(weak) => weak.upgrade(),
            _ => None,
        });
        let Some(session) = session.filter(|s| s.link.active()) else {
            return Ok(false);
        };
        session.link.try_submit_existing(target, data, sink)
    }
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let end = Instant::now() + SETUP;
        let session = match self.ready() {
            Some(session) => session,
            None => self.session(end, &CancellationToken::new())?,
        };
        session.link.submit(target, data, sink, || {
            session.destination(target, end, &CancellationToken::new())
        })
    }
    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = HttpProbe::new(url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let token = CancellationToken::new();
        let session = self.session(end, &token)?;
        let remote = session.destination(&TargetAddr::from(&probe), end, &token)?;
        let stream = session.link.tcp(remote, end, &token, Some(end))?;
        probe.finish_stream(Box::new(stream))
    }
}
