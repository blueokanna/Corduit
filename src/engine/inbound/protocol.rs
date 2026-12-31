//! Authenticated stream listeners and their connection lifetimes.
mod psk;
mod shadowsocks;
mod snell;
#[cfg(test)]
mod tests;
mod tls;
mod udp;
pub(super) use wire::UotHeader;
mod wire;

use super::{InboundListener, bind_tcp_listener, parse_listen_addr, session::Session};
use crate::common::CancellationToken;
use crate::common::listener::{Accepted, ConnectionListener};
use crate::engine::config::InboundConfig;
use crate::engine::config::listener_options::{
    ListenerOptions, TlsAuth, TlsOptions, TlsProtocol as Kind,
};
use crate::engine::connection_tracker::ConnectionHandle;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::OutboundManager;
use crate::engine::routing::{Network, Router};
use courierust::courierust_tls::{Identity, ServerConfig, TlsAcceptor, TlsVersion};
use parking_lot::{Mutex, RwLock};
pub(super) use psk::SaltHistories;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Weak};
use std::time::Duration;

const MAX_CLIENTS: usize = 512;
const HANDSHAKE: Duration = Duration::from_secs(10);

pub(super) struct ProtocolInbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
    ready: Arc<RwLock<bool>>,
    running: Mutex<Option<Running>>,
    salts: Option<psk::Replay>,
}

impl ProtocolInbound {
    pub fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbounds: Arc<OutboundManager>,
        ready: Arc<RwLock<bool>>,
        histories: &SaltHistories,
    ) -> Self {
        Self {
            salts: histories.for_listener(&config),
            config,
            router,
            outbounds,
            ready,
            running: Mutex::new(None),
        }
    }
}

// Each start has its own registry, so workers queued before a reload cannot
// begin a handshake under the old credentials after a restart.
#[derive(Default)]
struct Clients {
    stopped: bool,
    active: Vec<Weak<CancellationToken>>,
}

struct Running {
    listener: ConnectionListener,
    _udp: Option<shadowsocks::Datagrams>,
    clients: Arc<Mutex<Clients>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let tokens = {
            let mut clients = self.clients.lock();
            clients.stopped = true;
            std::mem::take(&mut clients.active)
        };
        for token in tokens.into_iter().filter_map(|t| t.upgrade()) {
            token.cancel();
        }
        self.listener.stop();
    }
}

fn pem(path: &str) -> Result<String> {
    const LIMIT: u64 = 1024 * 1024;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)?;
    if text.len() > LIMIT as usize {
        return Err(Error::config("Inbound TLS file exceeds 1 MiB"));
    }
    Ok(text)
}

fn bind_pair(listen: &str, port: u16, name: &str) -> Result<(TcpListener, SocketAddr, UdpSocket)> {
    let addr = parse_listen_addr(listen, port)?;
    bind_pair_with(addr, UdpSocket::bind, |port| {
        bind_tcp_listener(listen, port, name)
    })
}

/// On Windows, consecutive UDP ports can all fall in a reserved TCP range.
/// For port zero, let the other transport choose after a conflicting bind.
fn bind_pair_with(
    listen: SocketAddr,
    mut bind_udp: impl FnMut(SocketAddr) -> std::io::Result<UdpSocket>,
    mut bind_tcp: impl FnMut(u16) -> Result<(TcpListener, SocketAddr)>,
) -> Result<(TcpListener, SocketAddr, UdpSocket)> {
    use std::io::ErrorKind;

    let mut udp_first = listen.port() == 0;
    let mut attempts_left = if udp_first { 16 } else { 1 };
    loop {
        let pair = if udp_first {
            let udp = bind_udp(listen)?;
            bind_tcp(udp.local_addr()?.port()).map(|(tcp, addr)| (tcp, addr, udp))
        } else {
            let (tcp, addr) = bind_tcp(listen.port())?;
            bind_udp(addr)
                .map(|udp| (tcp, addr, udp))
                .map_err(Error::from)
        };
        match pair {
            Err(e)
                if attempts_left > 1
                    && e.io_cause().is_some_and(|cause| {
                        cause.kind() == ErrorKind::AddrInUse
                            || cfg!(windows) && cause.kind() == ErrorKind::PermissionDenied
                    }) =>
            {
                attempts_left -= 1;
                udp_first = !udp_first;
            }
            result => return result,
        }
    }
}

impl InboundListener for ProtocolInbound {
    fn start(&self) -> Result<()> {
        let mut running = self.running.lock();
        if running.is_some() {
            return Ok(());
        }
        let access = match (ListenerOptions::parse(&self.config)?, &self.salts) {
            (ListenerOptions::Snell(options), Some(psk::Replay::Legacy(salts))) => {
                Access::Snell(snell::Service::new(options, salts.clone()))
            }
            (ListenerOptions::Shadowsocks(options), Some(salts)) => {
                Access::Shadowsocks(Arc::new(shadowsocks::Service::new(options, salts)?))
            }
            (ListenerOptions::Tls(TlsOptions { cert, key, auth }), None) => {
                let identity = Identity::from_pem(&pem(cert)?, &pem(key)?).map_err(|_| {
                    Error::config("Invalid inbound certificate chain or private key")
                })?;
                let acceptor = TlsAcceptor::new(ServerConfig {
                    identity,
                    alpn: Vec::new(),
                    min_version: if auth.vision {
                        TlsVersion::Tls13
                    } else {
                        TlsVersion::Tls12
                    },
                    max_version: TlsVersion::Tls13,
                    session_ticket_key: None,
                    client_auth: None,
                });
                Access::Tls {
                    acceptor: Box::new(acceptor),
                    auth,
                }
            }
            _ => return Err(Error::config("Unexpected replay state for listener")),
        };
        let label = access.label();
        let (socket, addr, udp) = match &access {
            Access::Shadowsocks(service) if service.udp => {
                let (tcp, addr, udp) = bind_pair(&self.config.listen, self.config.port, label)?;
                (tcp, addr, Some(service.listen(udp, self)?))
            }
            _ => {
                let (tcp, addr) = bind_tcp_listener(&self.config.listen, self.config.port, label)?;
                (tcp, addr, None)
            }
        };
        let clients = Arc::new(Mutex::new(Clients::default()));
        let server = Server {
            access,
            clients: clients.clone(),
            tag: self.config.tag.clone(),
            port: addr.port(),
            router: self.router.clone(),
            outbounds: self.outbounds.clone(),
        };
        let ready = self.ready.clone();
        let mut listener = ConnectionListener::new(socket, addr, MAX_CLIENTS);
        listener.start_owned("corduit-protocol-inbound", move |client| {
            if !*ready.read() {
                return;
            }
            if server.serve(client).is_err() {
                // Client data, including malformed authentication bytes, stays private.
                tracing::debug!(protocol = label, "Inbound connection ended");
            }
        })?;
        *running = Some(Running {
            listener,
            clients,
            _udp: udp,
        });
        tracing::info!(protocol = label, %addr, "Protocol inbound listening");
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        self.running.lock().take();
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }
}

enum Access {
    Tls {
        acceptor: Box<TlsAcceptor>,
        auth: TlsAuth,
    },
    Shadowsocks(Arc<shadowsocks::Service>),
    Snell(snell::Service),
}

impl Access {
    fn label(&self) -> &'static str {
        match self {
            Self::Tls { auth, .. } => auth.kind.label(),
            Self::Shadowsocks(_) => "SHADOWSOCKS",
            Self::Snell(_) => "SNELL",
        }
    }
}

struct Server {
    access: Access,
    clients: Arc<Mutex<Clients>>,
    tag: String,
    port: u16,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
}

fn close_on_cancel(token: &CancellationToken, raw: &Arc<TcpStream>) {
    let socket = Arc::downgrade(raw);
    token.on_cancel(move || {
        if let Some(socket) = socket.upgrade() {
            let _ = crate::common::stream::StreamHandle::shutdown_shared(&*socket, Shutdown::Both);
        }
    });
}

pub(super) fn relay_socks_uot(
    Accepted { stream, slot, .. }: Accepted,
    session: Session,
    header: UotHeader,
) -> Result<()> {
    let (target, framing) = header.read(&mut slot.handshake(&stream, HANDSHAKE)?)?;
    let route = matches!(framing, wire::Framing::LengthPrefixed)
        .then(|| session.route(&target, Network::Udp));
    let tracker = session.outbounds.connection_tracker();
    let tracked = tracker.track(session.record(&target, true, route.as_ref()));
    let _handle = ConnectionHandle::new(tracker, Arc::clone(&tracked));
    let raw = Arc::new(stream);
    let cancel = tracked.cancellation_token();
    let _listener = slot.cancel_session(cancel.clone());
    close_on_cancel(&cancel, &raw);
    udp::relay(
        Box::new(crate::common::shared_socket::SharedTcpStream::from_arc(
            raw.clone(),
        )),
        raw,
        slot,
        session,
        tracked,
        udp::Binding {
            framing,
            target,
            outbound: route.map(|decision| decision.outbound),
        },
    )
}

impl Server {
    fn serve(&self, Accepted { stream, peer, slot }: Accepted) -> Result<()> {
        let raw = Arc::new(stream);
        let stop = Arc::new(CancellationToken::new());
        close_on_cancel(&stop, &raw);
        {
            let mut clients = self.clients.lock();
            if clients.stopped {
                return Ok(());
            }
            clients.active.retain(|entry| entry.strong_count() != 0);
            clients.active.push(Arc::downgrade(&stop));
        }
        raw.set_read_timeout(Some(HANDSHAKE))?;
        raw.set_write_timeout(Some(HANDSHAKE))?;
        // One budget covers transport setup and authentication.
        let timeout = stop.clone();
        let deadline = crate::common::timer::after(HANDSHAKE, move || timeout.cancel());
        let (mut stream, request): (crate::common::stream::BoxStream, _) = match &self.access {
            Access::Tls { acceptor, auth } => {
                let mut stream = tls::Stream::accept(acceptor, raw.clone(), auth.vision)?;
                let request = auth.read_request(&mut stream, tls::Stream::start_vision)?;
                if auth.kind == Kind::Vless {
                    stream.defer_response(&[0, 0]);
                } else if auth.kind == Kind::GostRelay && request.udp.is_none() {
                    stream.defer_response(&[1, 0, 0, 0]);
                }
                (Box::new(stream), request)
            }
            Access::Shadowsocks(service) => service.accept(&raw)?,
            Access::Snell(service) => match service.accept(&raw)? {
                Some(request) => request,
                None => return Ok(()),
            },
        };
        drop(deadline);
        if stop.is_cancelled() {
            return Ok(());
        }
        let session = Session {
            label: self.access.label(),
            tag: self.tag.clone(),
            port: self.port,
            user: request.user,
            peer,
            router: self.router.clone(),
            outbounds: self.outbounds.clone(),
        };
        let route = match request.udp {
            None => Some(session.route(&request.target, Network::Tcp)),
            Some(wire::Framing::LengthPrefixed) => {
                Some(session.route(&request.target, Network::Udp))
            }
            Some(
                wire::Framing::Trojan
                | wire::Framing::Snell
                | wire::Framing::SnellV6
                | wire::Framing::Uot
                | wire::Framing::PacketAddr
                | wire::Framing::Xudp { .. },
            ) => None,
        };
        let tracker = self.outbounds.connection_tracker();
        let tracked =
            tracker.track(session.record(&request.target, request.udp.is_some(), route.as_ref()));
        let _handle = ConnectionHandle::new(tracker, tracked.clone());
        let cancel = tracked.cancellation_token();
        close_on_cancel(&cancel, &raw);
        stop.on_cancel(move || cancel.cancel());
        if stop.is_cancelled() {
            return Ok(());
        }
        if request.udp.is_none() && route.as_ref().is_some_and(|r| r.reject_drop) {
            super::forward::silent_drop(&raw, &slot);
            return Ok(());
        }
        if let Access::Tls { auth, .. } = &self.access {
            match auth.kind {
                Kind::Vless => stream.on_relay_ready()?,
                Kind::GostRelay if request.udp.is_some() => {
                    if !self
                        .outbounds
                        .get_proxy(&tracked.outbound_tag)
                        .is_some_and(|p| p.supports_udp())
                    {
                        stream.write_all(&[1, 3, 0, 0])?;
                        stream.flush()?;
                        return Err(Error::protocol("GOST Relay UDP route unavailable"));
                    }
                    stream.write_all(&[1, 0, 0, 0])?;
                    stream.flush()?;
                }
                Kind::GostRelay | Kind::Trojan => (),
            }
        }
        if let Some(framing) = request.udp {
            let binding = udp::Binding {
                framing,
                target: request.target,
                outbound: route.map(|decision| decision.outbound),
            };
            udp::relay(stream, raw, slot, session, tracked, binding)
        } else {
            let outbound = self
                .outbounds
                .get_proxy(&tracked.outbound_tag)
                .ok_or_else(|| Error::config("Missing TCP outbound"))?;
            outbound.relay_tcp_with_connection(stream, request.target, Some(tracked))
        }
    }
}
