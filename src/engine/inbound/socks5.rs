//! SOCKS5 inbound (RFC 1928, RFC 1929 authentication), synchronous.
//!
//! This module owns the workspace's **only** SOCKS5 implementation:
//! [`serve_connection`] is the whole protocol path for one accepted socket —
//! greeting and authentication, the request, then either a `CONNECT` relay
//! through the matched outbound or a `UDP ASSOCIATE` relay — and two callers
//! share it:
//!
//! * [`Socks5Inbound`] (the `socks5` inbound) wraps it in a listener;
//! * [`MixedInbound`](super::mixed::MixedInbound) sniffs the first byte of
//!   every connection and forwards SOCKS5 traffic here.
//!
//! A DIRECT TCP tunnel can move to a shared worker after the handshake.
//! Its listener permit remains held until the tunnel closes.
//!
//! `UDP ASSOCIATE` submits incoming datagrams to that pool and frames every
//! reply back to the client, whether it arrives from the synchronous one-shot
//! relay or later, from a session's reader thread. Only the client that owns
//! the TCP control connection may use its relay socket (source-IP check), so
//! the bound UDP port is never an open relay.

use crate::common::listener::{Accepted, ConnectionListener};
use crate::engine::config::InboundConfig;
use crate::engine::connection_tracker::{
    TrackedConnection, fill_destination_ip_in_background, global_tracker,
};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::auth::{InboundAuth, SOCKS5_AUTH_USERPASS, socks5_userpass};
use crate::engine::inbound::tun_tcp_hint::TunTcpHint;
use crate::engine::inbound::{InboundListener, bind_tcp_listener, sniff};
use crate::engine::outbound::{OutboundManager, TargetAddr, UdpReplySink};
use crate::engine::routing::{InboundContext, Network, RouteRequest, Router};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// UDP ASSOCIATE lifetime: the relay socket gives up after this much
/// silence, so a client that vanishes without closing its control
/// connection cannot hold a UDP port forever.
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(300);
/// Handshake read/write timeout (a silent client is dropped after this).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Read/write timeout applied once a connection enters the relay phase.
const RELAY_TIMEOUT: Duration = Duration::from_secs(60);
/// Upper bound on concurrently served SOCKS5 connections.
const MAX_CONNECTIONS: usize = 2048;
/// Pause after a receive that failed instead of returning a datagram.
const UDP_RELAY_ERROR_PAUSE: Duration = Duration::from_millis(20);
/// Consecutive receive errors after which the relay gives up.
const UDP_RELAY_MAX_ERRORS: u32 = 50;
/// Relay workers an association may run at once.
///
/// A worker is only alive while it is useful: the pool starts with one and
/// adds another only when every existing worker is busy. The cap is what
/// keeps a burst of QUIC datagrams from turning into an unbounded thread
/// growth, since beyond it datagrams are shed the way UDP expects.
const UDP_RELAY_MAX_WORKERS: usize = 24;
/// Datagrams allowed to wait for a worker; beyond this the association sheds.
const UDP_RELAY_QUEUE: usize = 256;

/// SOCKS5 protocol version byte.
const SOCKS5_VERSION: u8 = 0x05;
/// SOCKS5 `CONNECT` command.
const SOCKS5_CMD_CONNECT: u8 = 0x01;
/// SOCKS5 `UDP ASSOCIATE` command.
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
/// SOCKS5 "no authentication required" method.
const SOCKS5_AUTH_NONE: u8 = 0x00;
/// SOCKS5 reply: succeeded.
const SOCKS5_REPLY_SUCCESS: u8 = 0x00;
/// SOCKS5 reply: general failure.
const SOCKS5_REPLY_FAILURE: u8 = 0x01;
/// SOCKS5 reply: command not supported.
const SOCKS5_REPLY_UNSUPPORTED: u8 = 0x07;
/// SOCKS5 reply: address type not supported.
const SOCKS5_REPLY_BAD_ADDRESS: u8 = 0x08;

/// Address forms of a SOCKS5 request.
#[derive(Debug)]
enum Socks5Addr {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

/// Serve one accepted SOCKS5 connection.
///
/// `kind` labels the connection in the traffic tracker (`socks5` / `mixed`)
/// and `listen_port` is the inbound's own port; both travel into the routing
/// request so `in-name` / `in-type` / `in-port` rules see where the
/// connection arrived.
pub(crate) fn serve_connection(
    mut client: Accepted,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
    kind: &'static str,
    listen_port: u16,
) -> Result<()> {
    let stream = &mut client.stream;
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));

    let user = match perform_handshake(stream, &auth)? {
        Greeting::Accepted { user } => user,
        Greeting::Rejected => {
            return Err(Error::protocol_with_info(
                "SOCKS5 handshake failed",
                "SOCKS5",
            ));
        }
    };
    let (target_addr, target_port, command) = read_request(stream)?;

    let inbound = InboundContext {
        name: Some(kind),
        inbound_type: Some("SOCKS5"),
        user: user.as_deref(),
        port: Some(listen_port),
    };

    match command {
        SOCKS5_CMD_CONNECT => handle_connect(
            client,
            target_addr,
            target_port,
            router,
            outbound_manager,
            inbound,
        ),
        SOCKS5_CMD_UDP_ASSOCIATE => handle_udp_associate(
            client.stream,
            client.peer,
            declared_udp_peer(&target_addr, target_port),
            router,
            outbound_manager,
            kind,
            listen_port,
            user,
        ),
        _ => {
            send_reply(stream, SOCKS5_REPLY_UNSUPPORTED)?;
            Err(Error::protocol_with_info(
                "Unsupported SOCKS5 command",
                "SOCKS5",
            ))
        }
    }
}

/// How the SOCKS5 greeting ended.
enum Greeting {
    /// The client may proceed; `user` is who it authenticated as, when the
    /// inbound required credentials.
    Accepted { user: Option<String> },
    /// Not (or no longer) a usable SOCKS5 session; the caller closes it.
    Rejected,
}

/// RFC 1928 §3: greeting, method selection, optional RFC 1929 credentials.
///
/// Returns [`Greeting::Rejected`] when the connection is not (or cannot be) a
/// SOCKS5 session; the caller closes it.
fn perform_handshake(stream: &mut TcpStream, auth: &InboundAuth) -> Result<Greeting> {
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 greeting: {e}")))?;
    if header[0] != SOCKS5_VERSION {
        return Ok(Greeting::Rejected);
    }

    let mut methods = vec![0u8; header[1] as usize];
    stream
        .read_exact(&mut methods)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 methods: {e}")))?;

    if auth.required() {
        if !methods.contains(&SOCKS5_AUTH_USERPASS) {
            let _ = stream.write_all(&[SOCKS5_VERSION, 0xFF]);
            return Ok(Greeting::Rejected);
        }
        stream
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_USERPASS])
            .map_err(|e| Error::network(format!("Failed to send method selection: {e}")))?;
        return Ok(match socks5_userpass(stream, auth)? {
            Some(user) => Greeting::Accepted { user: Some(user) },
            None => Greeting::Rejected,
        });
    }

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        let _ = stream.write_all(&[SOCKS5_VERSION, 0xFF]);
        return Ok(Greeting::Rejected);
    }
    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
        .map_err(|e| Error::network(format!("Failed to send method selection: {e}")))?;
    Ok(Greeting::Accepted { user: None })
}

/// RFC 1928 §4: `VER CMD RSV ATYP DST.ADDR DST.PORT`.
///
/// Every field is length-prefixed or fixed-width, so a request is read with a
/// bounded number of bytes and no allocation the client can steer.
fn read_request(stream: &mut TcpStream) -> Result<(Socks5Addr, u16, u8)> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 request: {e}")))?;
    if head[0] != SOCKS5_VERSION {
        return Err(Error::protocol("Invalid SOCKS5 version in request"));
    }
    if head[2] != 0x00 {
        return Err(Error::protocol("Non-zero reserved byte in SOCKS5 request"));
    }
    let command = head[1];
    let (addr, port) = match head[3] {
        0x01 => {
            let mut addr = [0u8; 4];
            stream
                .read_exact(&mut addr)
                .map_err(|e| Error::network(format!("Failed to read IPv4 address: {e}")))?;
            (Socks5Addr::Ipv4(Ipv4Addr::from(addr)), read_port(stream)?)
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| Error::network(format!("Failed to read domain length: {e}")))?;
            let mut domain = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut domain)
                .map_err(|e| Error::network(format!("Failed to read domain: {e}")))?;
            let domain = String::from_utf8(domain)
                .map_err(|_| Error::protocol("Invalid domain encoding"))?;
            // The name travels further than this file — outbounds splice it
            // into fabricated request lines and h2 authorities — so a byte
            // that could end a line (space, CR/LF, any control) is refused
            // here, where the client's request is still fully in hand.
            // A hostname cannot contain one.
            if crate::common::text::has_line_breaking_byte(&domain) {
                send_reply(stream, SOCKS5_REPLY_BAD_ADDRESS)?;
                return Err(Error::protocol(
                    "Illegal byte in the SOCKS5 destination name",
                ));
            }
            (Socks5Addr::Domain(domain), read_port(stream)?)
        }
        0x04 => {
            let mut addr = [0u8; 16];
            stream
                .read_exact(&mut addr)
                .map_err(|e| Error::network(format!("Failed to read IPv6 address: {e}")))?;
            (Socks5Addr::Ipv6(Ipv6Addr::from(addr)), read_port(stream)?)
        }
        _ => {
            send_reply(stream, SOCKS5_REPLY_BAD_ADDRESS)?;
            return Err(Error::protocol("Unsupported SOCKS5 address type"));
        }
    };
    Ok((addr, port, command))
}

/// The two-byte big-endian port of a SOCKS5 request.
fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .map_err(|e| Error::network(format!("Failed to read port: {e}")))?;
    Ok(u16::from_be_bytes(port))
}

/// Relay a `CONNECT` request through the matched outbound.
fn handle_connect(
    Accepted {
        mut stream,
        peer: peer_addr,
        slot,
    }: Accepted,
    target_addr: Socks5Addr,
    target_port: u16,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    inbound: InboundContext<'_>,
) -> Result<()> {
    // The traffic list labels a connection the way its inbound does, and that
    // name is the same one `in-name` rules read out of the request.
    let kind = inbound.name.unwrap_or("SOCKS5");
    let target = match target_addr {
        Socks5Addr::Domain(domain) => match domain.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::new_ip(SocketAddr::new(ip, target_port)),
            Err(_) => TargetAddr::new_domain(domain, target_port),
        },
        Socks5Addr::Ipv4(ip) => TargetAddr::new_ip((ip, target_port).into()),
        Socks5Addr::Ipv6(ip) => TargetAddr::new_ip((ip, target_port).into()),
    };
    let (domain, ip) = match &target {
        TargetAddr::Domain(domain, _) => (Some(domain.as_str()), None),
        TargetAddr::Ip(address) => (None, Some(address.ip())),
    };

    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let mut replied = false;
    let hint = match &target {
        TargetAddr::Ip(address) if router.should_sniff(address.ip()) => {
            let observed = TunTcpHint::take(&stream, *address);
            // The client can wait for this reply before sending its prologue.
            send_reply_with_addr(&mut stream, SOCKS5_REPLY_SUCCESS, unspecified)?;
            replied = true;
            sniff::peek_name(&stream).or(observed)
        }
        _ => None,
    };

    let decision = router.route_with_hint(
        &RouteRequest {
            domain,
            dst_ip: ip,
            dst_port: Some(target_port),
            src_ip: Some(peer_addr.ip()),
            src_port: Some(peer_addr.port()),
            network: Network::Tcp,
            inbound,
            ..RouteRequest::default()
        },
        hint.as_deref(),
    );
    let outbound_tag = decision.outbound;
    tracing::info!("SOCKS5 CONNECT {target} -> {outbound_tag} (from {peer_addr})");

    let Some(outbound) = outbound_manager.get_proxy(&outbound_tag) else {
        tracing::error!("Outbound '{}' not found", outbound_tag);
        if !replied {
            send_reply(&mut stream, SOCKS5_REPLY_FAILURE)?;
        }
        return Err(Error::config(format!(
            "Outbound '{outbound_tag}' not found"
        )));
    };

    if !replied {
        send_reply_with_addr(&mut stream, SOCKS5_REPLY_SUCCESS, unspecified)?;
    }

    // A literal destination is its own display address; a name is resolved
    // behind the relay, never in front of it — a lookup here used to sit
    // between the success reply and the relay's first byte, holding the
    // client's pipelined data (a TLS ClientHello, typically) for up to the
    // lookup's whole budget. See `fill_destination_ip_in_background`.
    let destination_ip = match &target {
        TargetAddr::Ip(addr) => Some(addr.ip().to_string()),
        TargetAddr::Domain(_, _) => None,
    };

    let tracker = global_tracker();
    let tracked = tracker.track(TrackedConnection::new_with_ip(
        kind.to_string(),
        outbound_tag.clone(),
        target.host(),
        destination_ip,
        target.port(),
        "SOCKS5".to_string(),
        "tcp".to_string(),
        decision
            .rule_type
            .map(|kind| format!("{kind:?}"))
            .unwrap_or_else(|| "Mode/default".into()),
        decision
            .rule_index
            .map(|index| format!("#{}", index + 1))
            .unwrap_or_default(),
    ));
    if let TargetAddr::Domain(domain, _) = &target {
        fill_destination_ip_in_background(Arc::clone(&tracked), domain.clone(), target.port());
    }

    let _ = stream.set_read_timeout(Some(RELAY_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RELAY_TIMEOUT));

    let result = crate::engine::outbound::relay_inbound(
        outbound.as_ref(),
        stream,
        slot,
        &target,
        tracker,
        tracked,
    );
    if let Err(e) = result {
        if e.to_string().contains("cancel") {
            tracing::debug!(
                "SOCKS5 relay cancelled via '{}' to {}",
                outbound.tag(),
                target
            );
        } else {
            tracing::warn!(
                "SOCKS5 relay via '{}' to {} failed: {}",
                outbound.tag(),
                target,
                e
            );
        }
    }
    Ok(())
}

/// `UDP ASSOCIATE`: bind a relay socket, tell the client where it is, and
/// keep the association alive for as long as the TCP control connection is.
#[allow(clippy::too_many_arguments)]
fn handle_udp_associate(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    declared_peer: Option<SocketAddr>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    kind: &'static str,
    listen_port: u16,
    user: Option<String>,
) -> Result<()> {
    tracing::info!("SOCKS5 UDP ASSOCIATE from {peer_addr}");

    // The identity the worker pool needs, in owned form: the relay outlives
    // this frame, and each job it submits carries a handle of its own.
    let inbound = UdpInboundIdentity {
        name: kind,
        port: listen_port,
        user: user.map(Arc::from),
    };

    let mut bind_addr = stream.local_addr().map_err(Error::from)?;
    bind_addr.set_port(0);
    let udp_socket = crate::common::socket::udp_bind(bind_addr, UDP_SESSION_TIMEOUT)
        .map_err(|e| Error::network(format!("Failed to bind UDP relay socket: {e}")))?;
    let local_addr = udp_socket
        .local_addr()
        .map_err(|e| Error::network(format!("Failed to read UDP relay address: {e}")))?;

    tracing::info!("UDP relay listening on {local_addr} for {peer_addr}");
    send_reply_with_addr(&mut stream, SOCKS5_REPLY_SUCCESS, local_addr)?;

    run_udp_relay(
        udp_socket,
        peer_addr,
        declared_peer,
        router,
        outbound_manager,
        stream,
        inbound,
    )
}

/// Identity of the inbound one UDP association belongs to.
///
/// Owned rather than borrowed because the association outlives the frame that
/// created it, and every datagram it relays carries a handle of its own: the
/// user string must not be allocated again per datagram.
#[derive(Clone)]
struct UdpInboundIdentity {
    name: &'static str,
    port: u16,
    user: Option<Arc<str>>,
}

/// The endpoint a `UDP ASSOCIATE` request declares it will send from.
///
/// RFC 1928 has the client put its UDP source here; most send `0.0.0.0:0`
/// ("unknown"), which leaves the relay to learn the endpoint from the first
/// datagram. An unspecified address or a zero port is therefore not a
/// constraint.
fn declared_udp_peer(addr: &Socks5Addr, port: u16) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    match addr {
        Socks5Addr::Ipv4(ip) if !ip.is_unspecified() => {
            Some(SocketAddr::new(IpAddr::V4(*ip), port))
        }
        Socks5Addr::Ipv6(ip) if !ip.is_unspecified() => {
            Some(SocketAddr::new(IpAddr::V6(*ip), port))
        }
        _ => None,
    }
}

/// Forward datagrams between the client and the matched outbound.
///
/// Only datagrams whose source matches the association's client are relayed:
/// without that check the bound UDP port would be an open relay for anyone
/// who can reach it. When the association declared the endpoint it will send
/// from, that endpoint is required; when it declared `0.0.0.0:0` (the common
/// case) the first datagram's source address is pinned, so a second local
/// process cannot inject into this association.
///
/// Datagrams are handed to a small worker pool instead of being relayed
/// inline. The inline design was why one QUIC handshake could stall an entire
/// association: a datagram whose peer had nothing to answer (an ACK-only
/// segment, a keep-alive) parked the single loop that also had to receive —
/// for the upstream's whole reply timeout — so the next datagram waited
/// behind it and QUIC never got far enough to work. Workers keep the receive
/// loop free, and an outbound that holds a per-target session answers later,
/// from its own reader thread, through the reply sink built here.
fn run_udp_relay(
    udp_socket: UdpSocket,
    client_addr: SocketAddr,
    declared_peer: Option<SocketAddr>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    mut control: TcpStream,
    inbound: UdpInboundIdentity,
) -> Result<()> {
    use std::io::ErrorKind;
    control.set_nonblocking(true)?;
    udp_socket.set_nonblocking(true)?;
    #[cfg(any(unix, windows))]
    let (mut poll, stream, data) = {
        use crate::common::readiness::{Events, PollSet};
        let mut poll = PollSet::default();
        let read = Events {
            read: true,
            write: false,
        };
        let stream = poll.watch(&control, read);
        let data = poll.watch(&udp_socket, read);
        (poll, stream, data)
    };
    let udp_socket = Arc::new(udp_socket);
    let mut pool = None;
    let mut consecutive_errors = 0u32;
    let mut pinned_peer = declared_peer;
    let mut last_activity = Instant::now();

    while last_activity.elapsed() < UDP_SESSION_TIMEOUT {
        #[cfg(any(unix, windows))]
        let (control_ready, data_ready) = {
            match poll.poll(UDP_SESSION_TIMEOUT.saturating_sub(last_activity.elapsed())) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => result?,
            }
            (poll.ready(stream).read, poll.ready(data).read)
        };
        #[cfg(not(any(unix, windows)))]
        let (control_ready, data_ready) = (true, true);
        if control_ready {
            match control.read(&mut [0; 256]) {
                Ok(0) => break,
                Ok(_) => (),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                Err(_) => break,
            }
        }
        if !data_ready {
            continue;
        }
        let (buf, src_addr) = match crate::common::datagram::recv_from_ready(&udp_socket) {
            Ok(result) => {
                consecutive_errors = 0;
                result
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                #[cfg(not(any(unix, windows)))]
                std::thread::sleep(UDP_RELAY_ERROR_PAUSE);
                continue;
            }
            Err(e) => {
                consecutive_errors += 1;
                if consecutive_errors >= UDP_RELAY_MAX_ERRORS {
                    tracing::debug!(
                        "UDP relay for {client_addr} giving up after \
                         {consecutive_errors} consecutive receive errors: {e}"
                    );
                    break;
                }
                tracing::debug!("UDP relay receive error: {e}");
                std::thread::sleep(UDP_RELAY_ERROR_PAUSE);
                continue;
            }
        };

        if src_addr.ip() != client_addr.ip() {
            tracing::debug!(
                "Dropping UDP datagram from {src_addr} (association client is {client_addr})"
            );
            continue;
        }
        if let Some(expected) = pinned_peer
            && expected != src_addr
        {
            tracing::debug!(
                "Dropping UDP datagram from {src_addr} (association peer is {expected})"
            );
            continue;
        }
        let len = buf.len();
        if len < 5 || buf[..2] != [0, 0] {
            continue;
        }
        if buf[2] != 0 {
            tracing::debug!("Dropping fragmented SOCKS5 UDP datagram");
            continue;
        }

        let (target, header_len) = match buf[3] {
            0x01 if len >= 10 => {
                let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
                let port = u16::from_be_bytes([buf[8], buf[9]]);
                (
                    TargetAddr::new_ip(SocketAddr::new(IpAddr::V4(ip), port)),
                    10,
                )
            }
            0x03 => {
                let domain_len = buf[4] as usize;
                if domain_len == 0 || len < 7 + domain_len {
                    continue;
                }
                let Ok(domain) = String::from_utf8(buf[5..5 + domain_len].to_vec()) else {
                    continue;
                };
                // Same rule as the request path: a name that could end a line
                // never leaves this handler.
                if crate::common::text::has_line_breaking_byte(&domain) {
                    continue;
                }
                let port = u16::from_be_bytes([buf[5 + domain_len], buf[6 + domain_len]]);
                (TargetAddr::new_domain(domain, port), 7 + domain_len)
            }
            0x04 if len >= 22 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[4..20]);
                let port = u16::from_be_bytes([buf[20], buf[21]]);
                (
                    TargetAddr::new_ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                    22,
                )
            }
            _ => continue,
        };

        let payload = &buf[header_len..len];
        last_activity = Instant::now();
        pinned_peer = Some(src_addr);
        let pool = pool.get_or_insert_with(|| {
            let reply_socket = Arc::clone(&udp_socket);
            let sink = UdpReplySink::new(move |target, payload| {
                let packet = build_udp_reply(target, payload);
                if let Err(e) = reply_socket.send_to(&packet, src_addr) {
                    tracing::debug!("Failed to send UDP reply to {src_addr}: {e}");
                }
            });
            UdpRelayPool::new(UdpAssociation {
                client: src_addr,
                router: Arc::clone(&router),
                outbound_manager: Arc::clone(&outbound_manager),
                sink,
                inbound: inbound.clone(),
            })
        });
        pool.submit(UdpRelayJob {
            target,
            payload: crate::common::datagram::Frame::copy_from(payload),
        });
    }
    Ok(())
}

struct UdpRelayJob {
    target: TargetAddr,
    payload: crate::common::datagram::Frame,
}

struct UdpAssociation {
    client: SocketAddr,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    sink: Arc<UdpReplySink>,
    inbound: UdpInboundIdentity,
}

/// Bounded worker pool owned by one UDP association.
///
/// The first valid datagram establishes the endpoint and allocates the queue.
struct UdpRelayPool {
    association: Arc<UdpAssociation>,
    sender: SyncSender<UdpRelayJob>,
    receiver: Arc<Mutex<Receiver<UdpRelayJob>>>,
    workers: Arc<AtomicUsize>,
}

impl UdpRelayPool {
    fn new(association: UdpAssociation) -> Self {
        let (sender, receiver) = mpsc::sync_channel(UDP_RELAY_QUEUE);
        Self {
            association: Arc::new(association),
            sender,
            receiver: Arc::new(Mutex::new(receiver)),
            workers: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Hand one datagram to a worker, or shed it when every worker is busy.
    ///
    /// Shedding is the UDP-correct answer to overload: a QUIC client
    /// retransmits what matters, and queueing past the bound would only add
    /// latency to datagrams that are already stale.
    fn submit(&self, job: UdpRelayJob) {
        if self.workers.load(Ordering::Acquire) == 0 {
            self.spawn_worker();
        }
        match self.sender.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(job)) => {
                if self.spawn_worker() {
                    let _ = self.sender.try_send(job);
                }
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Start one worker. False when the cap is reached or the thread could
    /// not be spawned; the caller then sheds the datagram.
    fn spawn_worker(&self) -> bool {
        let previous = self.workers.fetch_add(1, Ordering::AcqRel);
        if previous >= UDP_RELAY_MAX_WORKERS {
            self.workers.fetch_sub(1, Ordering::AcqRel);
            return false;
        }

        let association = Arc::clone(&self.association);
        let receiver = Arc::clone(&self.receiver);
        let workers = Arc::clone(&self.workers);
        let spawned = std::thread::Builder::new()
            .name("corduit-udp-relay".into())
            .spawn(move || {
                let rx = receiver;
                loop {
                    let job = {
                        let guard = rx.lock();
                        guard.recv()
                    };
                    match job {
                        Ok(job) => relay_udp_datagram(&association, job),
                        Err(_) => break,
                    }
                }
                workers.fetch_sub(1, Ordering::AcqRel);
            });
        match spawned {
            Ok(_) => true,
            Err(e) => {
                self.workers.fetch_sub(1, Ordering::AcqRel);
                tracing::warn!("Failed to spawn a UDP relay worker: {e}");
                false
            }
        }
    }
}

/// Route one datagram and hand it to the outbound the rules selected.
fn relay_udp_datagram(association: &UdpAssociation, job: UdpRelayJob) {
    let (domain, ip) = match &job.target {
        TargetAddr::Domain(domain, _) => (Some(domain.as_str()), None),
        TargetAddr::Ip(addr) => (None, Some(addr.ip())),
    };
    let decision = association.router.route(&RouteRequest {
        domain,
        dst_ip: ip,
        dst_port: Some(job.target.port()),
        src_ip: Some(association.client.ip()),
        src_port: Some(association.client.port()),
        network: Network::Udp,
        // `in-type` on UDP is always `SOCKS5`: a UDP association is only
        // reachable through it, whatever `kind` labels the connection list.
        inbound: InboundContext {
            name: Some(association.inbound.name),
            inbound_type: Some("SOCKS5"),
            user: association.inbound.user.as_deref(),
            port: Some(association.inbound.port),
        },
        ..RouteRequest::default()
    });

    let Some(outbound) = association.outbound_manager.get_proxy(&decision.outbound) else {
        tracing::warn!("Outbound '{}' not found for UDP", decision.outbound);
        return;
    };
    if !outbound.supports_udp() {
        tracing::debug!("Outbound '{}' does not support UDP", decision.outbound);
        return;
    }

    if let Err(e) = outbound.udp_submit(&job.target, &job.payload, &association.sink) {
        tracing::debug!("UDP relay error via '{}': {}", outbound.tag(), e);
    }
}

/// Wrap an outbound reply in the SOCKS5 UDP response envelope.
fn build_udp_reply(target: &TargetAddr, payload: &[u8]) -> crate::common::datagram::Frame {
    let header_len = match target {
        TargetAddr::Ip(addr) if addr.is_ipv4() => 10,
        TargetAddr::Ip(_) => 22,
        TargetAddr::Domain(name, _) => 7 + name.len().min(u8::MAX as usize),
    };
    let mut packet = crate::common::datagram::Frame::with_capacity(payload.len() + header_len);
    packet.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, FRAG
    match target {
        TargetAddr::Ip(addr) => {
            match addr.ip() {
                IpAddr::V4(ip) => {
                    packet.push(0x01);
                    packet.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    packet.push(0x04);
                    packet.extend_from_slice(&ip.octets());
                }
            }
            packet.extend_from_slice(&addr.port().to_be_bytes());
        }
        TargetAddr::Domain(domain, port) => {
            let len = domain.len().min(u8::MAX as usize);
            packet.push(0x03);
            packet.push(len as u8);
            packet.extend_from_slice(&domain.as_bytes()[..len]);
            packet.extend_from_slice(&port.to_be_bytes());
        }
    }
    packet.extend_from_slice(payload);
    packet
}

/// Send a reply with the unspecified IPv4 address.
fn send_reply(stream: &mut TcpStream, reply: u8) -> Result<()> {
    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    send_reply_with_addr(stream, reply, unspecified)
}

/// Send a reply carrying `addr` as `BND.ADDR` / `BND.PORT`.
fn send_reply_with_addr(stream: &mut TcpStream, reply: u8, addr: SocketAddr) -> Result<()> {
    let mut packet = Vec::with_capacity(22);
    packet.extend_from_slice(&[SOCKS5_VERSION, reply, 0x00]);
    match addr.ip() {
        IpAddr::V4(ip) => {
            packet.push(0x01);
            packet.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            packet.push(0x04);
            packet.extend_from_slice(&ip.octets());
        }
    }
    packet.extend_from_slice(&addr.port().to_be_bytes());
    stream
        .write_all(&packet)
        .map_err(|e| Error::network(format!("Failed to write SOCKS5 reply: {e}")))
}

/// SOCKS5 proxy inbound listener.
pub struct Socks5Inbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
    ready: Arc<parking_lot::RwLock<bool>>,
    server: Mutex<Option<ConnectionListener>>,
}

impl InboundListener for Socks5Inbound {
    fn start(&self) -> Result<()> {
        self.start_listener()
    }

    fn stop(&self) -> Result<()> {
        self.stop_listener()
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }
}

impl Socks5Inbound {
    /// Build the inbound. No socket is bound until [`start`](Self::start).
    pub fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        auth: Arc<InboundAuth>,
        ready: Arc<parking_lot::RwLock<bool>>,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            auth,
            ready,
            server: Mutex::new(None),
        }
    }

    fn start_listener(&self) -> Result<()> {
        let mut slot = self.server.lock();
        if slot.is_some() {
            return Ok(());
        }
        let ready = Arc::clone(&self.ready);

        let (listener, addr) = bind_tcp_listener(&self.config.listen, self.config.port, "SOCKS5")?;
        let router = Arc::clone(&self.router);
        let outbound_manager = Arc::clone(&self.outbound_manager);
        let auth = Arc::clone(&self.auth);
        let listen_port = addr.port();

        let mut server = ConnectionListener::new(listener, addr, MAX_CONNECTIONS);
        server
            .start_owned("corduit-socks5-conn", move |client| {
                if !*ready.read() {
                    return;
                }
                let peer = client.peer;
                if let Err(e) = serve_connection(
                    client,
                    Arc::clone(&router),
                    Arc::clone(&outbound_manager),
                    Arc::clone(&auth),
                    "socks5",
                    listen_port,
                ) {
                    tracing::debug!("SOCKS5 connection error from {peer}: {e}");
                }
            })
            .map_err(|e| {
                Error::network(format!("Failed to serve SOCKS5 inbound on {addr}: {e}"))
            })?;

        *slot = Some(server);
        tracing::info!("SOCKS5 inbound listening on {addr}");
        Ok(())
    }

    fn stop_listener(&self) -> Result<()> {
        tracing::info!(
            "Stopping SOCKS5 inbound on {}:{}",
            self.config.listen,
            self.config.port
        );

        let mut server = self.server.lock().take();
        if let Some(server) = server.as_mut() {
            server.stop();
        }
        tracing::info!("SOCKS5 inbound stopped");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::config::AuthenticationConfig;
    use std::net::TcpListener;

    /// Run `f` against a connected socket pair: the returned handle is the
    /// server side, the caller drives the client side.
    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        (server, client)
    }

    fn auth_with(user: &str, pass: &str) -> InboundAuth {
        InboundAuth::new(Some(&[AuthenticationConfig {
            username: user.to_string(),
            password: pass.to_string(),
        }]))
    }

    #[test]
    fn no_auth_handshake_is_accepted_when_open() {
        let (mut server, mut client) = socket_pair();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        assert!(matches!(
            perform_handshake(&mut server, &InboundAuth::default()).unwrap(),
            Greeting::Accepted { user: None }
        ));
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0x05, 0x00]);
    }

    #[test]
    fn no_auth_only_client_is_refused_when_credentials_are_configured() {
        let (mut server, mut client) = socket_pair();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        assert!(matches!(
            perform_handshake(&mut server, &auth_with("user", "pass")).unwrap(),
            Greeting::Rejected
        ));
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [0x05, 0xFF], "no acceptable methods");
    }

    #[test]
    fn userpass_handshake_validates_the_credentials() {
        let (mut server, mut client) = socket_pair();
        client
            .write_all(&[0x05, 0x01, SOCKS5_AUTH_USERPASS])
            .unwrap();
        let mut selection = [0u8; 2];
        let auth = auth_with("user", "pass");
        let handle = std::thread::spawn(move || perform_handshake(&mut server, &auth));
        client.read_exact(&mut selection).unwrap();
        assert_eq!(selection, [0x05, SOCKS5_AUTH_USERPASS]);
        client
            .write_all(&[0x01, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'])
            .unwrap();
        let mut status = [0u8; 2];
        client.read_exact(&mut status).unwrap();
        assert_eq!(status, [0x01, 0x00]);
        // The username the client authenticated with is what `in-user`
        // rules later match, so it has to survive the handshake.
        assert!(matches!(
            handle.join().unwrap().unwrap(),
            Greeting::Accepted { user: Some(user) } if user == "user"
        ));
    }

    #[test]
    fn sniffed_or_dns_observed_name_selects_socks_route_and_preserves_ip_and_payload() {
        use crate::engine::config::{Config, OutboundConfig, OutboundType, RuleConfig, RuleType};
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        use std::net::Shutdown;

        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let config = Arc::new(parking_lot::RwLock::new(Config {
            outbounds: vec![
                OutboundConfig {
                    outbound_type: OutboundType::Reject,
                    tag: "reject".into(),
                    server: None,
                    port: None,
                    options: Default::default(),
                },
                OutboundConfig {
                    outbound_type: OutboundType::Socks5,
                    tag: "via-hint".into(),
                    server: Some("127.0.0.1".into()),
                    port: Some(upstream.local_addr().unwrap().port()),
                    options: Default::default(),
                },
            ],
            rules: vec![RuleConfig {
                rule_type: RuleType::Domain,
                payload: "service.example".into(),
                outbound: "via-hint".into(),
                ..RuleConfig::default()
            }],
            ..Config::default()
        }));
        let router = Arc::new(Router::new_with_providers(Arc::clone(&config), Vec::new()).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, Vec::new()).unwrap());
        let target = "203.0.113.8:8080".parse().unwrap();
        let request = [5, 1, 0, 1, 203, 0, 113, 8, 0x1f, 0x90];
        for (payload, dns_hint) in [
            (
                b"POST / HTTP/1.1\r\nHost: service.example\r\nContent-Length: 3\r\n\r\nabc"
                    .as_slice(),
                None,
            ),
            (b"\x01binary packet".as_slice(), Some("service.example")),
        ] {
            let (server, mut client) = socket_pair();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let hint = dns_hint.and_then(|name| TunTcpHint::register(&client, target, name.into()));
            let in_router = Arc::clone(&router);
            let in_outbounds = Arc::clone(&outbounds);
            let inbound = std::thread::spawn(move || {
                serve_connection(
                    Accepted::for_test(server),
                    in_router,
                    in_outbounds,
                    Arc::new(InboundAuth::default()),
                    "socks5",
                    7890,
                )
                .unwrap();
            });
            let upstream = upstream.try_clone().unwrap();
            let origin = std::thread::spawn(move || {
                let (mut stream, _) = upstream.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut actual = [0; 10];
                stream.read_exact(&mut actual).unwrap();
                assert_eq!(actual, request);
                stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                let mut actual = vec![0; payload.len()];
                stream.read_exact(&mut actual).unwrap();
                assert_eq!(actual, payload);
                stream.write_all(b"ok").unwrap();
            });

            client.write_all(&[5, 1, 0]).unwrap();
            let mut greeting = [0; 2];
            client.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 0]);
            client.write_all(&request).unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..2], &[5, 0]);
            drop(hint);
            client.write_all(payload).unwrap();
            let mut reply = [0; 2];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"ok");
            client.shutdown(Shutdown::Write).unwrap();
            origin.join().unwrap();
            inbound.join().unwrap();
        }
    }

    #[test]
    fn a_non_zero_reserved_byte_is_refused() {
        let (mut server, mut client) = socket_pair();
        client
            .write_all(&[0x05, SOCKS5_CMD_CONNECT, 0x01, 0x01])
            .unwrap();
        assert!(read_request(&mut server).is_err());
    }

    /// A destination name is spliced into fabricated request lines by the
    /// text-protocol outbounds, so a name holding CR/LF (or any space/control
    /// byte) is refused with a failure reply before it can reach one.
    #[test]
    fn a_destination_name_with_a_line_breaking_byte_is_refused() {
        let (mut server, mut client) = socket_pair();
        let name = b"ok.example\r\nX-Injected: 1";
        client
            .write_all(&[0x05, SOCKS5_CMD_CONNECT, 0x00, 0x03, name.len() as u8])
            .unwrap();
        client.write_all(name).unwrap();
        client.write_all(&[0x01, 0xBB]).unwrap();
        assert!(read_request(&mut server).is_err());

        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).expect("a failure reply");
        assert_eq!(reply[1], SOCKS5_REPLY_BAD_ADDRESS);
    }

    #[test]
    fn a_plain_destination_name_still_parses() {
        let (mut server, mut client) = socket_pair();
        let name = b"ok.example";
        client
            .write_all(&[0x05, SOCKS5_CMD_CONNECT, 0x00, 0x03, name.len() as u8])
            .unwrap();
        client.write_all(name).unwrap();
        client.write_all(&[0x01, 0xBB]).unwrap();
        let (target, port, command) = read_request(&mut server).expect("a valid request");
        assert_eq!(command, SOCKS5_CMD_CONNECT);
        assert_eq!(port, 443);
        match target {
            Socks5Addr::Domain(name) => assert_eq!(name, "ok.example"),
            other => panic!("expected a domain target, got {other:?}"),
        }
    }

    #[test]
    fn replies_carry_the_announced_address() {
        let (mut server, mut client) = socket_pair();
        let relay: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        send_reply_with_addr(&mut server, SOCKS5_REPLY_SUCCESS, relay).unwrap();
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply[..4], &[0x05, 0x00, 0x00, 0x01]);
        assert_eq!(&reply[4..8], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), 1080);
    }

    #[test]
    fn udp_reply_uses_the_pinned_datagram_port_and_rejects_another_sender() {
        use crate::engine::config::Config;
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let config: Config = nextjson::from_str(
            r#"{
            "outbounds":[{"type":"direct","tag":"DIRECT"}],
            "rules":[{"type":"match","outbound":"DIRECT"}]
        }"#,
        )
        .unwrap();
        let config = Arc::new(parking_lot::RwLock::new(config));
        let router = Arc::new(Router::new_with_providers(config.clone(), Vec::new()).unwrap());
        let manager = Arc::new(OutboundManager::new_with_providers(config, Vec::new()).unwrap());
        let socket = || {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
        };
        let control = socket();
        let client = socket();
        let relay = socket();
        let destination = socket();
        let endpoint = relay.local_addr().unwrap();
        let control_addr = control.local_addr().unwrap();
        let (stream, client_control) = socket_pair();
        let (done, closed) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let result = run_udp_relay(
                relay,
                control_addr,
                None,
                router,
                manager,
                stream,
                UdpInboundIdentity {
                    name: "test",
                    port: endpoint.port(),
                    user: None,
                },
            );
            done.send(()).unwrap();
            result
        });
        let target = TargetAddr::Ip(destination.local_addr().unwrap());
        let mut malformed = build_udp_reply(&target, b"bad");
        malformed[0] = 1;
        control.send_to(&malformed, endpoint).unwrap();
        control
            .send_to(&[0, 0, 0, 3, 0, 0, 53, 1, 2, 3], endpoint)
            .unwrap();
        let round_trip = || {
            let request = build_udp_reply(&target, b"ping");
            client.send_to(&request, endpoint).unwrap();
            let mut bytes = [0u8; 128];
            let (len, source) = destination.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..len], b"ping");
            destination.send_to(b"pong", source).unwrap();
            let (len, peer) = client.recv_from(&mut bytes).unwrap();
            assert_eq!(peer, endpoint);
            assert_eq!(&bytes[..len], &build_udp_reply(&target, b"pong")[..]);
        };
        round_trip();
        control
            .send_to(&build_udp_reply(&target, b"other"), endpoint)
            .unwrap();
        round_trip();
        client
            .send_to(&build_udp_reply(&target, &[]), endpoint)
            .unwrap();
        let mut bytes = [0; 32];
        assert_eq!(destination.recv_from(&mut bytes).unwrap().0, 0);
        drop(client_control);
        closed.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn udp_reply_envelope_round_trips_ipv4() {
        let target = TargetAddr::new_ip("127.0.0.1:53".parse().unwrap());
        let packet = build_udp_reply(&target, b"dns");
        assert_eq!(&packet[..4], &[0x00, 0x00, 0x00, 0x01]);
        assert_eq!(&packet[4..8], &[127, 0, 0, 1]);
        assert_eq!(u16::from_be_bytes([packet[8], packet[9]]), 53);
        assert_eq!(&packet[10..], b"dns");
    }

    #[test]
    fn udp_reply_envelope_round_trips_a_domain() {
        let target = TargetAddr::new_domain("example.com".to_string(), 443);
        let packet = build_udp_reply(&target, b"x");
        assert_eq!(packet[3], 0x03);
        assert_eq!(packet[4], 11);
        assert_eq!(&packet[5..16], b"example.com");
        assert_eq!(u16::from_be_bytes([packet[16], packet[17]]), 443);
        assert_eq!(&packet[18..], b"x");
    }
}
