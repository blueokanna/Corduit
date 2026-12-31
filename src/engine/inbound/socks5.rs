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
//! Each `UDP ASSOCIATE` pins its client and owns a bounded work queue.
//! In direct mode an idle queue can submit to an existing nonblocking IP
//! mapping on the receive thread. Workers handle setup and policy routing.
//! Each reply returns to the pinned endpoint while the control session lives.

use crate::common::datagram::QueuedPayload;
use crate::common::listener::{Accepted, ConnectionListener};
use crate::engine::config::InboundConfig;
use crate::engine::connection_tracker::{ConnectionHandle, TrackedConnection};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::ProxyAccess;
use crate::engine::inbound::auth::{InboundAuth, SOCKS5_AUTH_USERPASS, socks5_userpass};
use crate::engine::inbound::{InboundListener, bind_tcp_listener, sniff};
use crate::engine::outbound::{OutboundManager, TargetAddr, UdpReplySink};
use crate::engine::routing::{
    DatagramObservation, DatagramProtocols, InboundContext, Network, RouteRequest, Router,
};
use crate::engine::socks5_udp::{Packet, decode};
use crate::flow::tun_bridge::{Flow, Registration, UdpBridge};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
#[cfg(test)]
use std::sync::mpsc;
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
static UNREACHABLE_LOG: crate::common::LogThrottle =
    crate::common::LogThrottle::new(Duration::from_secs(5));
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
// Bound retained payload storage even when every client datagram is near 64 KiB.
const UDP_RELAY_QUEUE_BYTES: usize = 512 * 1024;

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
/// RFC 1928, connection disallowed by ruleset.
const SOCKS5_REPLY_DENIED: u8 = 0x02;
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
/// The configured listener tag and bound port remain available to routing
/// rules for both SOCKS datagram transports and ordinary CONNECT requests.
pub(crate) fn serve_connection(
    client: Accepted,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    access: Arc<ProxyAccess>,
    tag: &str,
    listen_port: u16,
) -> Result<()> {
    let mut handshake = client.slot.handshake(&client.stream, HANDSHAKE_TIMEOUT)?;

    let user = match perform_handshake(&mut handshake, &access.auth)? {
        Greeting::Accepted { user } => user,
        Greeting::Rejected => {
            return Err(Error::protocol_with_info(
                "SOCKS5 handshake failed",
                "SOCKS5",
            ));
        }
    };
    let (target_addr, target_port, command) = read_request(&mut handshake)?;

    if command == SOCKS5_CMD_CONNECT
        && let Some(header) = uot_header(&target_addr, target_port)
    {
        send_reply(&mut handshake, SOCKS5_REPLY_SUCCESS)?;
        drop(handshake);
        let session = super::session::Session {
            label: "SOCKS5",
            tag: tag.to_owned(),
            port: listen_port,
            user,
            peer: client.peer,
            router,
            outbounds: outbound_manager,
        };
        return super::protocol::relay_socks_uot(client, session, header);
    }

    let inbound = InboundContext {
        name: Some(tag),
        inbound_type: Some("SOCKS5"),
        user: user.as_deref(),
        port: Some(listen_port),
    };

    match command {
        SOCKS5_CMD_CONNECT => {
            drop(handshake);
            handle_connect(
                client,
                target_addr,
                target_port,
                router,
                outbound_manager,
                inbound,
                #[cfg(feature = "tls-mitm")]
                &access,
            )
        }
        SOCKS5_CMD_UDP_ASSOCIATE => {
            let declared = declared_udp_peer(&target_addr, target_port, client.peer.ip());
            drop(handshake);
            handle_udp_associate(
                client,
                declared,
                router,
                outbound_manager,
                tag,
                listen_port,
                user,
            )
        }
        _ => {
            send_reply(&mut handshake, SOCKS5_REPLY_UNSUPPORTED)?;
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

/// Fill the fixed part of a field and accept any following bytes that already
/// fit. Callers cap the slice at the shortest valid message for this stage.
fn read_prefix(stream: &mut impl Read, bytes: &mut [u8], minimum: usize) -> std::io::Result<usize> {
    use std::io::ErrorKind;

    let mut filled = 0;
    while filled < minimum {
        let suffix = &mut bytes[filled..];
        match crate::common::stream::checked_io_count(stream.read(suffix), suffix.len()) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// RFC 1928 §3: greeting, method selection, optional RFC 1929 credentials.
///
/// Returns [`Greeting::Rejected`] when the connection is not (or cannot be) a
/// SOCKS5 session; the caller closes it.
fn perform_handshake(stream: &mut (impl Read + Write), auth: &InboundAuth) -> Result<Greeting> {
    let mut greeting = [0; 2 + u8::MAX as usize];
    // The usual greeting offers one method. Never read the first byte of
    // authentication or of a pipelined request on a valid handshake.
    let filled = read_prefix(stream, &mut greeting[..3], 2)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 greeting: {e}")))?;
    if greeting[0] != SOCKS5_VERSION {
        return Ok(Greeting::Rejected);
    }
    if greeting[1] == 0 {
        let _ = stream.write_all(&[SOCKS5_VERSION, 0xFF]);
        return Ok(Greeting::Rejected);
    }
    let end = 2 + usize::from(greeting[1]);
    stream
        .read_exact(&mut greeting[filled..end])
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 methods: {e}")))?;
    let methods = &greeting[2..end];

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
fn read_request(stream: &mut (impl Read + Write)) -> Result<(Socks5Addr, u16, u8)> {
    // Include the first address byte when available. For a domain it gives
    // the exact size of the remaining endpoint, including the two-byte port.
    let mut request = [0; 5 + u8::MAX as usize + 2];
    let mut filled = read_prefix(stream, &mut request[..5], 4)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 request: {e}")))?;
    if request[0] != SOCKS5_VERSION {
        return Err(Error::protocol("Invalid SOCKS5 version in request"));
    }
    if request[2] != 0x00 {
        return Err(Error::protocol("Non-zero reserved byte in SOCKS5 request"));
    }
    let command = request[1];
    let port_at = match request[3] {
        0x01 => 4 + 4,
        0x04 => 4 + 16,
        0x03 => {
            stream
                .read_exact(&mut request[filled..5])
                .map_err(|e| Error::network(format!("Failed to read domain length: {e}")))?;
            filled = 5;
            5 + usize::from(request[4])
        }
        _ => {
            send_reply(stream, SOCKS5_REPLY_BAD_ADDRESS)?;
            return Err(Error::protocol("Unsupported SOCKS5 address type"));
        }
    };
    filled += read_prefix(stream, &mut request[filled..port_at + 2], port_at - filled)
        .map_err(|e| Error::network(format!("Failed to read SOCKS5 endpoint: {e}")))?;
    let addr = match request[3] {
        0x01 => Socks5Addr::Ipv4(Ipv4Addr::from(*request[4..].first_chunk::<4>().unwrap())),
        0x04 => Socks5Addr::Ipv6(Ipv6Addr::from(*request[4..].first_chunk::<16>().unwrap())),
        _ => {
            let domain = std::str::from_utf8(&request[5..port_at])
                .map_err(|_| Error::protocol("Invalid domain encoding"))?;
            // Outbounds can embed the destination in HTTP request lines and authorities.
            if domain.is_empty() || crate::common::text::has_line_breaking_byte(domain) {
                send_reply(stream, SOCKS5_REPLY_BAD_ADDRESS)?;
                return Err(Error::protocol(
                    "Illegal byte in the SOCKS5 destination name",
                ));
            }
            Socks5Addr::Domain(domain.to_owned())
        }
    };
    stream
        .read_exact(&mut request[filled..port_at + 2])
        .map_err(|e| Error::network(format!("Failed to read port: {e}")))?;
    let port = u16::from_be_bytes([request[port_at], request[port_at + 1]]);
    if command == SOCKS5_CMD_CONNECT && port == 0 && uot_header(&addr, port).is_none() {
        send_reply(stream, SOCKS5_REPLY_BAD_ADDRESS)?;
        return Err(Error::protocol(
            "SOCKS5 CONNECT requires a nonzero destination port",
        ));
    }
    Ok((addr, port, command))
}

fn uot_header(addr: &Socks5Addr, port: u16) -> Option<super::protocol::UotHeader> {
    let Socks5Addr::Domain(host) = addr else {
        return None;
    };
    super::protocol::UotHeader::for_host(host, port)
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
    #[cfg(feature = "tls-mitm")] access: &ProxyAccess,
) -> Result<()> {
    // The traffic list uses the same inbound name that routing rules see.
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
    let mut bridge = Registration::take_tcp(&stream, domain, ip, target_port);
    let flow = bridge.as_ref().map(|hint| hint.flow);
    let source = flow.map_or(peer_addr, |flow| flow.src);
    let mapped = bridge
        .as_ref()
        .is_some_and(|b| domain.is_some() || b.observed.is_some());
    let mapped_name = domain.or_else(|| bridge.as_ref().and_then(|b| b.observed.as_deref()));
    let original_dst = flow.map(|flow| flow.dst.ip());
    let selection = router.tcp_sniffer(
        source.ip(),
        original_dst,
        ip,
        mapped_name,
        mapped,
        target_port,
    );
    let inspect = selection.tcp();
    #[cfg(feature = "tls-mitm")]
    let tun_inspection = access
        .tun_inspection
        .as_ref()
        .zip(access.cleartext.as_ref())
        .filter(|(link, _)| flow.is_some() && link.enabled(target_port));
    #[cfg(feature = "tls-mitm")]
    let cleartext = access
        .cleartext
        .as_ref()
        .filter(|scope| scope.enabled(target_port));
    #[cfg(feature = "tls-mitm")]
    let inspect = inspect
        || tun_inspection.is_some()
        || cleartext.is_some_and(|scope| {
            (flow.is_some() && ip.is_some()) || scope.origin(&target.host(), target_port).is_some()
        });
    let mut observation = if inspect {
        // The client can wait for this reply before sending its prologue.
        send_reply_with_addr(&mut stream, SOCKS5_REPLY_SUCCESS, unspecified)?;
        replied = true;
        sniff::peek(&stream).unwrap_or_default()
    } else {
        Default::default()
    };

    let owner = router.tcp_identity(flow, peer_addr, &stream);
    let request = RouteRequest {
        domain,
        dst_ip: ip,
        dst_port: Some(target_port),
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        dscp: flow.map(|flow| flow.dscp),
        network: Network::Tcp,
        inbound: if flow.is_some() {
            InboundContext {
                inbound_type: Some("TUN"),
                ..inbound
            }
        } else {
            inbound
        },
        ..RouteRequest::default()
    }
    .with_owner(&owner);
    #[cfg(feature = "tls-mitm")]
    if let Some(scope) = cleartext
        && observation.http_head.is_some()
    {
        // Only the in-process bridge can supply a literal destination with
        // an independent HTTP Host. A SOCKS peer must name the bound origin.
        let origin = if flow.is_some() && ip.is_some() {
            observation
                .url
                .as_deref()
                .and_then(|url| scope.tun_origin(url, target_port))
        } else {
            scope.origin(&target.host(), target_port)
        };
        if let Some(host) = origin {
            return scope.tunnel(
                Accepted {
                    stream,
                    peer: peer_addr,
                    slot,
                },
                host,
                request,
                &router,
                &outbound_manager,
                bridge,
            );
        }
    }
    // A registered in-process flow and its own complete ClientHello are
    // required. Never promote a cached route hint to an inspection identity.
    #[cfg(feature = "tls-mitm")]
    if let Some((link, scope)) = tun_inspection
        && let Some(origin) = link.origin(scope, domain, target_port, &observation)
        && let Some(hint) = bridge.take()
    {
        return origin.serve(
            Accepted {
                stream,
                peer: peer_addr,
                slot,
            },
            request,
            hint,
        );
    }
    // A reload can revoke observation while the socket is waiting for bytes.
    let current = if selection.tcp() {
        router.tcp_sniffer(
            source.ip(),
            original_dst,
            ip,
            domain.or_else(|| bridge.as_ref().and_then(|b| b.observed.as_deref())),
            mapped,
            target_port,
        )
    } else {
        selection
    };
    let replacement = router.apply_sniffer(selection.intersect(current), &mut observation);
    if ip.is_some_and(|addr| router.should_sniff(addr)) && observation.name.is_none() {
        observation.name = bridge
            .as_mut()
            .and_then(|hint| hint.observed.take())
            .filter(|s| !router.skip_sniffed(s));
    }
    let decision = router.route_sniffed(
        &request,
        &observation,
        None,
        replacement.as_deref(),
        &outbound_manager,
    );
    let target = replacement.map_or(target, |host| TargetAddr::new_domain(host, target_port));
    let outbound_tag = decision.outbound;
    if bridge.is_some() {
        tracing::debug!("TUN CONNECT {target} -> {outbound_tag} (from {peer_addr})");
    } else {
        tracing::info!("SOCKS5 CONNECT {target} -> {outbound_tag} (from {peer_addr})");
    }

    let Some(outbound) = outbound_manager.get_proxy(&outbound_tag) else {
        tracing::error!("Outbound '{}' not found", outbound_tag);
        if replied && let Some(reset) = bridge.and_then(|hint| hint.reject) {
            reset(crate::flow::tun_bridge::TcpRejection::Reset);
        }
        if !replied {
            send_reply(&mut stream, SOCKS5_REPLY_FAILURE)?;
        }
        return Err(Error::config(format!(
            "Outbound '{outbound_tag}' not found"
        )));
    };

    if outbound.is_reject() {
        if !decision.reject_tinygif
            && let Some(reject) = bridge.and_then(|hint| hint.reject)
        {
            use crate::flow::tun_bridge::TcpRejection;
            reject(if decision.reject_drop {
                TcpRejection::Silent
            } else {
                TcpRejection::Reset
            });
            return Ok(());
        }
        if decision.reject_drop {
            super::forward::silent_drop(&stream, &slot);
            return Ok(());
        }
        if replied && decision.reject_tinygif {
            super::forward::tunnel_tiny_gif(&mut stream, &observation)?;
        }
        // Sniffing has already acknowledged the tunnel. In that case close
        // it without injecting a second SOCKS reply into the payload.
        if !replied {
            send_reply(&mut stream, SOCKS5_REPLY_DENIED)?;
        }
        return Ok(());
    }

    // The final dialer owns name resolution, which can happen remotely.
    let destination_ip = match &target {
        TargetAddr::Ip(addr) => Some(addr.ip().to_string()),
        TargetAddr::Domain(_, _) => None,
    };

    let tracker = outbound_manager.connection_tracker();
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

    let _ = stream.set_read_timeout(Some(RELAY_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RELAY_TIMEOUT));

    let result = crate::engine::outbound::relay_inbound(
        outbound.as_ref(),
        Accepted {
            stream,
            peer: peer_addr,
            slot,
        },
        &target,
        tracker,
        tracked,
        if replied { None } else { Some(connect_reply) },
    );
    if let Err(e) = result {
        // Once a success reply has released the client's prologue, EOF alone
        // looks like a clean half-close. Report a failed dial to the exact TUN
        // flow so it cannot linger in FIN_WAIT while the client retries.
        if replied && let Some(reset) = bridge.and_then(|hint| hint.reject) {
            reset(crate::flow::tun_bridge::TcpRejection::Reset);
        }
        if e.to_string().contains("cancel") {
            tracing::debug!(
                "SOCKS5 relay cancelled via '{}' to {}",
                outbound.tag(),
                target
            );
        } else {
            let message = e.to_string();
            let unreachable = connect_failure(&e) == 3
                || message.contains("Network is unreachable")
                || message.contains("Network unreachable");
            let suppressed = if unreachable {
                UNREACHABLE_LOG.admit()
            } else {
                Some(0)
            };
            if let Some(suppressed) = suppressed {
                tracing::warn!(
                    suppressed,
                    unreachable,
                    tun = flow.is_some(),
                    "SOCKS5 relay via '{}' to {} failed: {}",
                    outbound.tag(),
                    target,
                    e
                );
            } else {
                tracing::debug!(%target,%e,"SOCKS5 network unavailable");
            }
        }
    }
    Ok(())
}

/// `UDP ASSOCIATE`: bind a relay socket, tell the client where it is, and
/// keep the association alive for as long as the TCP control connection is.
fn handle_udp_associate(
    mut client: Accepted,
    declared_peer: Option<SocketAddr>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    tag: &str,
    listen_port: u16,
    user: Option<String>,
) -> Result<()> {
    let peer_addr = client.peer;
    tracing::info!("SOCKS5 UDP ASSOCIATE from {peer_addr}");
    let bridge = Registration::take_udp(&client.stream);
    let declared_peer = bridge.as_ref().map(|hint| hint.peer).or(declared_peer);
    let flow = bridge.as_ref().map(|hint| hint.flow);

    // The identity the worker pool needs, in owned form: the relay outlives
    // this frame, and each job it submits carries a handle of its own.
    let inbound = UdpInboundIdentity {
        name: Arc::from(tag),
        flow,
        bridge: bridge.and_then(|hint| hint.bridge),
        port: listen_port,
        user: user.map(Arc::from),
    };

    let mut bind_addr = client.stream.local_addr().map_err(Error::from)?;
    bind_addr.set_port(0);
    let udp_socket = crate::common::socket::udp_bind(bind_addr, UDP_SESSION_TIMEOUT)
        .map_err(|e| Error::network(format!("Failed to bind UDP relay socket: {e}")))?;
    let local_addr = udp_socket
        .local_addr()
        .map_err(|e| Error::network(format!("Failed to read UDP relay address: {e}")))?;

    tracing::info!("UDP relay listening on {local_addr} for {peer_addr}");
    client.stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT))?;
    send_reply_with_addr(&mut client.stream, SOCKS5_REPLY_SUCCESS, local_addr)?;

    run_udp_relay(
        udp_socket,
        declared_peer,
        router,
        outbound_manager,
        client,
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
    name: Arc<str>,
    flow: Option<Flow>,
    bridge: Option<Arc<UdpBridge>>,
    port: u16,
    user: Option<Arc<str>>,
}

/// The endpoint a `UDP ASSOCIATE` request declares it will send from.
///
/// RFC 1928 has the client put its UDP source here; most send `0.0.0.0:0`
/// ("unknown"), which leaves the relay to learn the endpoint from the first
/// datagram. A nonzero declared port still constrains that first datagram
/// when the client left the address unspecified.
fn declared_udp_peer(addr: &Socks5Addr, port: u16, control_peer: IpAddr) -> Option<SocketAddr> {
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
        _ => Some(SocketAddr::new(control_peer, port)),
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
    declared_peer: Option<SocketAddr>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    accepted: Accepted,
    inbound: UdpInboundIdentity,
) -> Result<()> {
    use std::io::ErrorKind;
    let Accepted {
        stream: control,
        peer: client_addr,
        slot,
    } = accepted;
    let control = Arc::new(control);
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
        let stream = poll.watch(&*control, read);
        let data = if inbound.bridge.is_some() {
            None
        } else {
            poll.watch(&udp_socket, read)
        };
        (poll, stream, data)
    };
    let udp_socket = Arc::new(udp_socket);
    let bound = udp_socket.local_addr()?;
    let tracker = outbound_manager.connection_tracker();
    // The association has one relay endpoint but may use a different exit per datagram.
    let tracked = tracker.track(TrackedConnection::new(
        inbound.name.to_string(),
        String::new(),
        bound.ip().to_string(),
        bound.port(),
        "SOCKS5 UDP ASSOCIATE".into(),
        "udp".into(),
        String::new(),
        String::new(),
    ));
    let _handle = ConnectionHandle::new(tracker.clone(), tracked.clone());
    let cancel = tracked.cancellation_token();
    let _stop = slot.cancel_session(cancel.clone());
    // Wake the socket poll immediately, even when the control stream is idle.
    let _wake_control = if inbound.bridge.is_some() {
        let wake = Arc::downgrade(&control);
        cancel.on_cancel_scoped(move || {
            if let Some(socket) = wake.upgrade() {
                let _ = crate::common::stream::StreamHandle::shutdown_shared(
                    &*socket,
                    std::net::Shutdown::Both,
                );
            }
        })
    } else {
        let wake = Arc::downgrade(&udp_socket);
        cancel.on_cancel_scoped(move || {
            if let Some(socket) = wake.upgrade() {
                let _ = socket.send_to(&[], bound);
            }
        })
    };
    let mut pool = None;
    let mut protocols = DatagramProtocols::with_idle_timeout(tracker.udp_idle_timeout());
    let mut batch = std::collections::VecDeque::new();
    let mut consecutive_errors = 0u32;
    let mut pinned_peer = declared_peer;
    let mut last_activity = Instant::now();

    while !cancel.is_cancelled() && last_activity.elapsed() < UDP_SESSION_TIMEOUT {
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
        if cancel.is_cancelled() {
            break;
        }
        if control_ready {
            match (&*control).read(&mut [0; 256]) {
                Ok(0) => break,
                Ok(_) => {
                    if let Some(bridge) = &inbound.bridge {
                        bridge.drain(&mut batch);
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => (),
                Err(_) => break,
            }
        }
        let (src_addr, ordinary) = if inbound.bridge.is_some() {
            if batch.is_empty() {
                #[cfg(not(any(unix, windows)))]
                std::thread::sleep(UDP_RELAY_ERROR_PAUSE);
                continue;
            }
            (
                declared_peer.ok_or_else(|| Error::protocol("Missing TUN bridge peer"))?,
                None,
            )
        } else {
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
            let Some((target, header_len)) = decode(&buf) else {
                continue;
            };
            (src_addr, Some((buf, target, header_len)))
        };
        last_activity = Instant::now();
        pinned_peer = Some(src_addr);
        let pool = pool.get_or_insert_with(|| {
            let reply_socket = Arc::clone(&udp_socket);
            let delivery = tracked.clone();
            let cancelled = cancel.clone();
            let sink = UdpReplySink::nonblocking(
                tracker.clone(),
                Some(cancel.clone()),
                move |target, payload| {
                    if cancelled.is_cancelled() {
                        return;
                    }
                    match Packet::new(target, payload)
                        .and_then(|p| p.send(&reply_socket, Some(src_addr)))
                    {
                        Ok(()) => delivery.add_download(payload.len() as u64),
                        Err(e) => tracing::debug!("Failed to send UDP reply to {src_addr}: {e}"),
                    }
                },
            );
            UdpRelayPool::new(UdpAssociation {
                tracked: tracked.clone(),
                client: src_addr,
                // Resolve only the pinned sender of a valid datagram. The TCP
                // control connection may belong to a different application.
                bound,
                owner: Default::default(),
                queue: Mutex::default(),
                ready: parking_lot::Condvar::new(),
                router: Arc::clone(&router),
                outbound_manager: Arc::clone(&outbound_manager),
                sink,
                inbound: inbound.clone(),
            })
        });
        // Classify in arrival order before the pool can process jobs concurrently.
        if let Some((buf, target, header_len)) = ordinary {
            let protocol = protocols.inspect_from(
                &router,
                &target,
                &target,
                &buf[header_len..],
                src_addr.ip(),
                inbound.flow,
            );
            pool.submit(target, QueuedPayload::Received(buf, header_len), protocol);
        } else {
            for (frame, end) in batch.drain(..) {
                let Some((target, start)) = decode(&frame[..end]) else {
                    continue;
                };
                let protocol = protocols.inspect_from(
                    &router,
                    &target,
                    &target,
                    &frame[start..end],
                    src_addr.ip(),
                    inbound.flow,
                );
                pool.submit(target, QueuedPayload::Bridged(frame, start..end), protocol);
            }
        }
    }
    Ok(())
}

struct UdpRelayJob {
    target: TargetAddr,
    protocol: DatagramObservation,
    payload: QueuedPayload,
}

struct UdpAssociation {
    tracked: Arc<TrackedConnection>,
    client: SocketAddr,
    bound: SocketAddr,
    owner: crate::engine::process::ConnectionOwner,
    queue: Mutex<RelayQueue>,
    ready: parking_lot::Condvar,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    sink: Arc<UdpReplySink>,
    inbound: UdpInboundIdentity,
}

#[derive(Default)]
struct RelayQueue {
    pending: std::collections::VecDeque<UdpRelayJob>,
    // Keep each QUIC flight ahead of later packets for its own destination.
    // A slow dial must leave workers available to unrelated targets.
    ordered: std::collections::HashSet<TargetAddr>,
    bytes: usize,
    workers: usize,
    busy: usize,
    closed: bool,
}

impl RelayQueue {
    // Reserve the worker before releasing the lock so a burst cannot start duplicates.
    fn enqueue(&mut self, job: UdpRelayJob) -> bool {
        if self.closed {
            return false;
        }
        let bytes = job.payload.capacity() + job.protocol.buffered_bytes();
        if self.pending.len() < UDP_RELAY_QUEUE && bytes <= UDP_RELAY_QUEUE_BYTES - self.bytes {
            self.bytes += bytes;
            self.pending.push_back(job);
        }
        self.reserve_worker()
    }

    fn reserve_worker(&mut self) -> bool {
        if self.busy == self.workers
            && self.workers < UDP_RELAY_MAX_WORKERS
            && self.ready_index().is_some()
        {
            self.workers += 1;
            return true;
        }
        false
    }

    fn ready_index(&self) -> Option<usize> {
        self.pending
            .iter()
            .position(|job| !job.protocol.ordered() || !self.ordered.contains(&job.target))
    }

    fn take(&mut self) -> Option<(UdpRelayJob, bool)> {
        let job = self.pending.remove(self.ready_index()?)?;
        if job.protocol.ordered() {
            self.ordered.insert(job.target.clone());
        }
        self.bytes -= job.payload.capacity() + job.protocol.buffered_bytes();
        self.busy += 1;
        // A whole burst may have arrived before the first worker started.
        Some((job, self.reserve_worker()))
    }

    fn finish(&mut self, job: &UdpRelayJob) {
        if job.protocol.ordered() {
            self.ordered.remove(&job.target);
        }
        self.busy -= 1;
    }

    fn clear(&mut self) {
        self.pending.clear();
        self.bytes = 0;
    }
}

struct UdpRelayPool(Arc<UdpAssociation>);

impl Drop for UdpRelayPool {
    fn drop(&mut self) {
        self.0.tracked.cancellation_token().cancel();
        let mut queue = self.0.queue.lock();
        queue.closed = true;
        queue.clear();
        self.0.ready.notify_all();
    }
}

impl UdpRelayPool {
    fn new(association: UdpAssociation) -> Self {
        Self(Arc::new(association))
    }

    fn submit(&self, target: TargetAddr, packet: QueuedPayload, protocol: DatagramObservation) {
        let payload = &*packet;
        if protocol.deferred() || self.0.tracked.cancellation_token().is_cancelled() {
            return;
        }
        // The association has one producer. Never overtake work already queued or in flight.
        if protocol.can_submit_directly()
            && matches!(target, TargetAddr::Ip(_))
            && let Some(proxy) = self
                .0
                .router
                .direct_mode_target(|tag| self.0.outbound_manager.get_proxy(tag))
            && self
                .0
                .queue
                .try_lock()
                .is_some_and(|q| q.busy == 0 && q.pending.is_empty())
        {
            if self.0.tracked.cancellation_token().is_cancelled() {
                return;
            }
            match proxy.try_udp_submit(&target, payload, &self.0.sink) {
                Ok(true) => {
                    self.0.tracked.add_upload(payload.len() as u64);
                    return;
                }
                Err(e) => {
                    tracing::debug!("UDP relay error via '{}': {e}", proxy.tag());
                    return;
                }
                Ok(false) => (),
            }
        }
        let job = UdpRelayJob {
            target,
            protocol,
            payload: match packet {
                QueuedPayload::Received(buf, offset) => QueuedPayload::new(buf, offset),
                other => other,
            },
        };
        if !self.0.queue.lock().enqueue(job) {
            self.0.ready.notify_one();
            return;
        }
        self.0.spawn_reserved();
    }
}

impl UdpAssociation {
    fn spawn_reserved(self: &Arc<Self>) {
        let association = Arc::clone(self);
        if let Err(e) = std::thread::Builder::new()
            .name("corduit-udp-relay".into())
            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
            .spawn(move || association.run_worker())
        {
            let mut queue = self.queue.lock();
            queue.workers -= 1;
            if queue.workers == 0 {
                queue.clear();
            }
            tracing::warn!("Failed to spawn a UDP relay worker: {e}");
        }
    }

    fn run_worker(self: &Arc<Self>) {
        let cancel = self.tracked.cancellation_token();
        let mut queue = self.queue.lock();
        while !queue.closed && !cancel.is_cancelled() {
            if let Some((job, grow)) = queue.take() {
                drop(queue);
                if grow {
                    self.spawn_reserved();
                }
                relay_udp_datagram(self, &job);
                queue = self.queue.lock();
                queue.finish(&job);
            } else if self
                .ready
                .wait_for(&mut queue, Duration::from_secs(10))
                .timed_out()
                && queue.workers > 1
                && queue.pending.is_empty()
            {
                break;
            }
        }
        queue.workers -= 1;
    }
}

/// Route one datagram and hand it to the outbound the rules selected.
fn relay_udp_datagram(association: &UdpAssociation, job: &UdpRelayJob) {
    let (domain, ip) = match &job.target {
        TargetAddr::Domain(domain, _) => (Some(domain.as_str()), None),
        TargetAddr::Ip(addr) => (None, Some(addr.ip())),
    };
    let flow = association.inbound.flow;
    let source = flow.map_or(association.client, |flow| flow.src);
    let headers = job.payload.original_headers();
    let dscp = flow.map(|flow| match headers {
        Some([a, b, ..]) if flow.src.is_ipv6() => ((a & 15) << 2) | (b >> 6),
        Some([_, b, ..]) => b >> 2,
        _ => flow.dscp,
    });
    let mut request = RouteRequest {
        domain,
        dst_ip: ip,
        dst_port: Some(job.target.port()),
        src_ip: Some(source.ip()),
        src_port: Some(source.port()),
        dscp,
        network: Network::Udp,
        inbound: InboundContext {
            name: Some(&association.inbound.name),
            inbound_type: Some(if flow.is_some() { "TUN" } else { "SOCKS5" }),
            user: association.inbound.user.as_deref(),
            port: Some(association.inbound.port),
        },
        ..RouteRequest::default()
    };
    if let Some(owner) = association.router.cached_identity(
        flow,
        Network::Udp,
        association.client,
        || Some(association.bound),
        &association.owner,
    ) {
        request = request.with_owner(owner);
    }
    let decision = association.router.route_observed(
        &request,
        &association.outbound_manager,
        false,
        &job.protocol,
    );

    let Some(outbound) = association.outbound_manager.get_proxy(&decision.outbound) else {
        tracing::warn!("Outbound '{}' not found for UDP", decision.outbound);
        return;
    };
    if outbound.is_reject() {
        if !decision.reject_drop
            && let Some(bridge) = &association.inbound.bridge
            && let Some(headers) = headers
            && let Some(flow) = flow
            && flow.dst.port() == job.target.port()
            && ip.is_none_or(|addr| addr == flow.dst.ip())
            && !association.tracked.cancellation_token().is_cancelled()
        {
            (bridge.reject)(headers, &job.payload);
        }
        return;
    }
    if !outbound.supports_udp() {
        tracing::debug!("Outbound '{}' does not support UDP", decision.outbound);
        return;
    }

    if association.tracked.cancellation_token().is_cancelled() {
        return;
    }
    if let Err(e) = job.protocol.submit(
        outbound.as_ref(),
        &job.target,
        &job.payload,
        &association.sink,
        |len| association.tracked.add_upload(len as u64),
    ) {
        tracing::debug!("UDP relay error via '{}': {}", outbound.tag(), e);
    }
}

#[cfg(test)]
fn build_udp_reply(target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    Packet::new(target, payload).unwrap().wire()
}

fn connect_reply(
    mut client: &TcpStream,
    result: std::result::Result<Option<SocketAddr>, &Error>,
) -> Result<()> {
    let (code, address) = match result {
        Ok(addr) => (SOCKS5_REPLY_SUCCESS, addr),
        Err(error) => (connect_failure(error), None),
    };
    send_reply_with_addr(
        &mut client,
        code,
        address.unwrap_or_else(|| ([0; 4], 0).into()),
    )
}

fn connect_failure(error: &Error) -> u8 {
    use std::io::ErrorKind;
    if let Some(reply) = crate::engine::outbound::Socks5Failure::from_error(error) {
        return reply.status();
    }
    match error {
        Error::Dns { .. } => 4,
        Error::Timeout { .. } => 6,
        Error::Network { .. } | Error::Io(_) => match error.io_cause().map(std::io::Error::kind) {
            Some(ErrorKind::PermissionDenied) => SOCKS5_REPLY_DENIED,
            Some(ErrorKind::NetworkUnreachable) => 3,
            Some(
                ErrorKind::HostUnreachable | ErrorKind::NotFound | ErrorKind::AddrNotAvailable,
            ) => 4,
            Some(ErrorKind::ConnectionRefused) => 5,
            Some(ErrorKind::TimedOut) => 6,
            _ => SOCKS5_REPLY_FAILURE,
        },
        _ => SOCKS5_REPLY_FAILURE,
    }
}

/// Send a reply with the unspecified IPv4 address.
fn send_reply(stream: &mut impl Write, reply: u8) -> Result<()> {
    let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    send_reply_with_addr(stream, reply, unspecified)
}

/// Send a reply carrying `addr` as `BND.ADDR` / `BND.PORT`.
fn send_reply_with_addr(stream: &mut impl Write, reply: u8, addr: SocketAddr) -> Result<()> {
    let mut packet = [0; 22];
    packet[..3].copy_from_slice(&[SOCKS5_VERSION, reply, 0x00]);
    let port_at = match addr.ip() {
        IpAddr::V4(ip) => {
            packet[3] = 0x01;
            packet[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            packet[3] = 0x04;
            packet[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    packet[port_at..port_at + 2].copy_from_slice(&addr.port().to_be_bytes());
    stream
        .write_all(&packet[..port_at + 2])
        .map_err(|e| Error::network(format!("Failed to write SOCKS5 reply: {e}")))
}

/// SOCKS5 proxy inbound listener.
pub struct Socks5Inbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    access: Arc<ProxyAccess>,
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
        access: Arc<ProxyAccess>,
        ready: Arc<parking_lot::RwLock<bool>>,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            access,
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
        let access = Arc::clone(&self.access);
        let tag = self.config.tag.clone();
        let listen_port = addr.port();

        let mut server = ConnectionListener::new(listener, addr, MAX_CONNECTIONS);
        server
            .start_with_handshake("corduit-socks5-conn", move |client| {
                if !*ready.read() {
                    return;
                }
                let peer = client.peer;
                if let Err(e) = serve_connection(
                    client,
                    Arc::clone(&router),
                    Arc::clone(&outbound_manager),
                    Arc::clone(&access),
                    &tag,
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

    #[cfg(feature = "tls-mitm")]
    #[test]
    fn cleartext_tun_keeps_the_destination_flow_identity_and_rejection_channel() {
        use crate::engine::config::Config;
        use crate::engine::http_module::HttpModule;
        use crate::engine::inbound::{MitmScripts, mitm::Cleartext};
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        use crate::flow::tun_bridge::TcpRejection;

        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        origin.set_nonblocking(true).unwrap();
        let dst = origin.local_addr().unwrap();
        let port = dst.port();
        let yaml = "rules:\n  - 'DSCP,45,REJECT-DROP'\n  - 'AND,((IN-TYPE,TUN),(SRC-PORT,42001),(DSCP,46),(IP-CIDR,127.0.0.1/32)),DIRECT'\n  - 'MATCH,REJECT-NO-DROP'";
        let config = Arc::new(parking_lot::RwLock::new(
            Config::import_yaml(yaml).unwrap().config,
        ));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let manager = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let scripts = Arc::new(MitmScripts::default());
        let module = format!(
            "[General]\nforce-http-engine-hosts = %APPEND% app.invalid:{port}\n[URL Rewrite]\n^http://app[.]invalid:{port}/old$ /new header\n[Body Rewrite]\nhttp-response /new$ origin verified"
        );
        scripts
            .install_cleartext_module(
                "bridge",
                &["app.invalid".into()],
                port,
                HttpModule::parse(&module).unwrap(),
                &Default::default(),
                false,
            )
            .unwrap();
        let access = Arc::new(ProxyAccess {
            auth: Default::default(),
            cleartext: Some(Cleartext::new("bridge".into(), None, scripts)),
            tun_inspection: None,
        });
        let timeout = Some(Duration::from_secs(4));
        for dscp in [46, 45, 0] {
            let (server, mut client) = socket_pair();
            let flow = Flow {
                src: "192.0.2.2:42001".parse().unwrap(),
                dst,
                dscp,
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let _registration = Registration::tcp(
                &client,
                flow,
                None,
                None,
                Some(Box::new(move |e| {
                    tx.send(matches!(e, TcpRejection::Silent)).unwrap();
                })),
            )
            .unwrap();
            let inbound = {
                let (router, manager, access) = (router.clone(), manager.clone(), access.clone());
                std::thread::spawn(move || {
                    serve_connection(
                        Accepted::for_test(server),
                        router,
                        manager,
                        access,
                        "bridge",
                        7890,
                    )
                })
            };
            client.set_read_timeout(timeout).unwrap();
            client
                .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1])
                .unwrap();
            client.write_all(&port.to_be_bytes()).unwrap();
            let mut response = [0; 12];
            client.read_exact(&mut response).unwrap();
            assert_eq!(&response[..6], &[5, 0, 5, 0, 0, 1]);
            write!(
                client,
                "GET /old HTTP/1.1\r\nHost: app.invalid:{port}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            if dscp == 46 {
                let end = Instant::now() + Duration::from_secs(4);
                let mut socket = loop {
                    match origin.accept() {
                        Ok((s, _)) => break s,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < end =>
                        {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        Err(e) => panic!("TUN request did not reach original IP: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(timeout).unwrap();
                let mut request = String::new();
                socket.read_to_string(&mut request).unwrap();
                assert!(request.starts_with("GET /new HTTP/1.1\r\n"), "{request}");
                assert!(request.contains(&format!("Host: app.invalid:{port}\r\n")));
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\norigin")
                    .unwrap();
                drop(socket);
                let mut result = String::new();
                client.read_to_string(&mut result).unwrap();
                assert!(result.ends_with("\r\n\r\nverified"), "{result}");
            } else {
                assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), dscp == 45);
                assert_eq!(
                    origin.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
            drop(client);
            inbound.join().unwrap().unwrap();
        }
    }

    #[test]
    #[cfg(any(windows, target_os = "linux"))]
    fn tun_bridge_routes_live_owners_and_datagrams_before_the_first_send() {
        use crate::engine::config::Config;
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_dst = listener.local_addr().unwrap();
        let origin = TcpStream::connect(tcp_dst).unwrap();
        let (_accepted, src) = listener.accept().unwrap();
        assert_eq!(src, origin.local_addr().unwrap());
        let udp_origin = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_dst = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_dst.local_addr().unwrap();
        let udp_src = udp_origin.local_addr().unwrap();
        let exe = std::env::current_exe().unwrap();
        let name = exe.file_name().unwrap().to_str().unwrap();
        #[cfg(target_os = "linux")]
        let uid = {
            use std::os::unix::fs::MetadataExt;
            format!(",(UID,{})", std::fs::metadata("/proc/self").unwrap().uid())
        };
        #[cfg(windows)]
        let uid = "";
        let yaml = format!(
            r#"proxies: [{{name: tcp-only, type: socks5, server: 127.0.0.1, port: 1080, udp: false}}]
rules:
  - 'NETWORK,udp,tcp-only'
  - 'AND,((IN-TYPE,TUN),(SRC-IP-CIDR,127.0.0.1/32),(SRC-PORT,{}/{}),(DSCP,46),(PROCESS-PID,{}),(PROCESS-NAME,{name}),(PROCESS-PATH-WILDCARD,*{name}){uid}),DIRECT'
  - 'MATCH,REJECT'"#,
            src.port(),
            udp_src.port(),
            std::process::id()
        );
        let config = Arc::new(parking_lot::RwLock::new(
            Config::import_yaml(&yaml).unwrap().config,
        ));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let timeout = Some(Duration::from_secs(5));
        for udp in [false, true] {
            let (server, mut client) = socket_pair();
            let data = UdpSocket::bind("127.0.0.1:0").unwrap();
            let dst = if udp { udp_addr } else { tcp_dst };
            let flow = Flow {
                src: if udp { udp_src } else { src },
                dst,
                dscp: 46,
            };
            let guard = if udp {
                Registration::udp(&client, flow, data.local_addr().unwrap(), None)
            } else {
                Registration::tcp(&client, flow, None, None, None)
            }
            .unwrap();
            let inbound = {
                let router = router.clone();
                let outbounds = outbounds.clone();
                std::thread::spawn(move || {
                    serve_connection(
                        Accepted::for_test(server),
                        router,
                        outbounds,
                        Arc::new(ProxyAccess::default()),
                        "socks5",
                        7890,
                    )
                })
            };
            client.set_read_timeout(timeout).unwrap();
            client.write_all(&[5, 1, 0]).unwrap();
            let mut greeting = [0; 2];
            client.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 0]);
            let mut request = [5, 1, 0, 1, 127, 0, 0, 1, 0, 0];
            request[8..].copy_from_slice(&dst.port().to_be_bytes());
            if udp {
                request = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
            }
            client.write_all(&request).unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            drop(guard);
            if udp {
                let relay =
                    SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])));
                let packet = build_udp_reply(&TargetAddr::Ip(dst), b"ping");
                data.set_read_timeout(timeout).unwrap();
                udp_dst.set_read_timeout(timeout).unwrap();
                data.send_to(&packet, relay).unwrap();
                let mut buf = [0; 64];
                let (n, remote) = udp_dst.recv_from(&mut buf).unwrap();
                assert_eq!(&buf[..n], b"ping");
                udp_dst.send_to(b"pong", remote).unwrap();
                let (n, from) = data.recv_from(&mut buf).unwrap();
                assert_eq!(from, relay);
                assert_eq!(
                    &buf[..n],
                    &build_udp_reply(&TargetAddr::Ip(dst), b"pong")[..]
                );
            } else {
                let (mut upstream, _) = listener.accept().unwrap();
                upstream.set_read_timeout(timeout).unwrap();
                client.write_all(b"ping").unwrap();
                let mut buf = [0; 4];
                upstream.read_exact(&mut buf).unwrap();
                assert_eq!(&buf, b"ping");
            }
            drop(client);
            inbound.join().unwrap().unwrap();
        }
        assert_eq!(router.rule_hits(), [0, 2, 0]);
    }

    #[cfg(windows)]
    #[test]
    fn process_pid_separates_two_instances_of_one_executable_over_socks5() {
        use crate::engine::config::Config;
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        use std::process::Command;

        const PROXY: &str = "CORDUIT_PID_TEST_PROXY";
        const ORIGIN: &str = "CORDUIT_PID_TEST_ORIGIN";
        if let Ok(proxy) = std::env::var(PROXY) {
            let mut socket = TcpStream::connect(proxy).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            socket.write_all(&[5, 1, 0]).unwrap();
            let mut greeting = [0; 2];
            socket.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 0]);
            let port: u16 = std::env::var(ORIGIN).unwrap().parse().unwrap();
            let mut request = [5, 1, 0, 1, 127, 0, 0, 1, 0, 0];
            request[8..].copy_from_slice(&port.to_be_bytes());
            socket.write_all(&request).unwrap();
            let mut response = [0; 10];
            socket.read_exact(&mut response).unwrap();
            if std::env::var_os("CORDUIT_PID_TEST_CONTROL").is_some() {
                assert_eq!(response[1], SOCKS5_REPLY_DENIED);
            } else {
                assert_eq!(response[1], SOCKS5_REPLY_SUCCESS);
                socket.write_all(b"ping").unwrap();
                let mut reply = [0; 4];
                socket.read_exact(&mut reply).unwrap();
                assert_eq!(&reply, b"pong");
            }
            return;
        }

        let accept = |listener: &TcpListener| {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        return stream;
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => panic!("PID fixture accept failed: {e}"),
                }
            }
        };
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = proxy.local_addr().unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "engine::inbound::socks5::tests::process_pid_separates_two_instances_of_one_executable_over_socks5"])
            .env(PROXY, addr.to_string())
            .env(ORIGIN, origin.local_addr().unwrap().port().to_string());
        let mut selected = command.spawn().unwrap();
        let mut control = command
            .env("CORDUIT_PID_TEST_CONTROL", "1")
            .spawn()
            .unwrap();
        let yaml = format!(
            "rules: ['PROCESS-PID,{},DIRECT', 'MATCH,REJECT']",
            selected.id()
        );
        let config = Arc::new(parking_lot::RwLock::new(
            Config::import_yaml(&yaml).unwrap().config,
        ));
        let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
        let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
        let origin = std::thread::spawn(move || {
            let mut stream = accept(&origin);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").unwrap();
        });
        for _ in 0..2 {
            let stream = accept(&proxy);
            serve_connection(
                Accepted::for_test(stream),
                router.clone(),
                outbounds.clone(),
                Arc::new(ProxyAccess::default()),
                "socks5",
                addr.port(),
            )
            .unwrap();
        }
        assert!(selected.wait().unwrap().success());
        assert!(control.wait().unwrap().success());
        origin.join().unwrap();
        assert_eq!(router.rule_hits(), [1, 1]);
    }

    fn auth_with(user: &str, pass: &str) -> InboundAuth {
        InboundAuth::new(Some(&[AuthenticationConfig {
            username: user.to_string(),
            password: pass.to_string(),
        }]))
    }

    #[test]
    fn nested_network_errors_preserve_system_status_without_matching_messages() {
        use std::io::ErrorKind;
        for (kind, code) in [
            (ErrorKind::PermissionDenied, 2),
            (ErrorKind::NetworkUnreachable, 3),
            (ErrorKind::HostUnreachable, 4),
            (ErrorKind::ConnectionRefused, 5),
            (ErrorKind::TimedOut, 6),
            (ErrorKind::Other, 1),
        ] {
            let inner = Error::network_io("dial", std::io::Error::from(kind));
            let error = Error::network_with_source("proxy", inner);
            assert_eq!(error.io_cause().unwrap().kind(), kind);
            assert_eq!(connect_failure(&error), code);
        }
        assert_eq!(connect_failure(&Error::network("connection refused")), 1);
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
    fn handshake_reads_only_the_advertised_fields_even_with_pipelined_payload() {
        struct Input<'a> {
            data: &'a [u8],
            max_read: usize,
            reads: usize,
            reply: Vec<u8>,
        }

        impl Read for Input<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                let size = self.max_read.min(bytes.len());
                self.data.read(&mut bytes[..size])
            }
        }

        impl Write for Input<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.reply.write(bytes)
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut ipv6 = vec![4];
        ipv6.extend(Ipv6Addr::LOCALHOST.octets());
        let mut long = vec![3, 255];
        long.extend([b'a'; 255]);
        for address in [vec![1, 127, 0, 0, 1], ipv6, vec![3, 1, b'x'], long] {
            let mut message = vec![5, 1, 0, 5, SOCKS5_CMD_CONNECT, 0];
            message.extend(&address);
            message.extend(443u16.to_be_bytes());
            message.extend(b"early");
            for max_read in [1, 2, 3, 4, 5, 17, usize::MAX] {
                let mut input = Input {
                    data: &message,
                    max_read,
                    reads: 0,
                    reply: Vec::new(),
                };
                assert!(matches!(
                    perform_handshake(&mut input, &InboundAuth::default()).unwrap(),
                    Greeting::Accepted { user: None }
                ));
                let (host, port, command) = read_request(&mut input).unwrap();
                assert_eq!(input.data, b"early");
                assert_eq!(input.reply, [5, 0]);
                assert_eq!((port, command), (443, SOCKS5_CMD_CONNECT));
                match host {
                    Socks5Addr::Ipv4(ip) => assert_eq!(address[1..], ip.octets()),
                    Socks5Addr::Ipv6(ip) => assert_eq!(address[1..], ip.octets()),
                    Socks5Addr::Domain(name) => assert_eq!(&address[2..], name.as_bytes()),
                }
                if max_read == usize::MAX {
                    assert_eq!(input.reads, 3);
                }
            }
        }
    }

    #[test]
    fn pipelined_connect_cannot_skip_username_password_authentication() {
        let auth = auth_with("alice", "pass");
        let request = b"\x05\x01\0\x03\x01x\x01\xbbearly";
        for (password, allowed) in [(b"fail", false), (b"pass", true)] {
            let (mut server, mut client) = socket_pair();
            for socket in [&server, &client] {
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
            }
            // Offer both methods and send the credentials, request and payload
            // without waiting for any of the intermediate responses.
            client
                .write_all(
                    &[
                        b"\x05\x02\0\x02\x01\x05alice\x04".as_slice(),
                        password,
                        request,
                    ]
                    .concat(),
                )
                .unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let greeting = perform_handshake(&mut server, &auth).unwrap();
            let mut reply = [0; 4];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply, [5, SOCKS5_AUTH_USERPASS, 1, u8::from(!allowed)]);
            if allowed {
                assert!(
                    matches!(greeting, Greeting::Accepted { user: Some(name) } if name == "alice")
                );
                assert!(
                    matches!(read_request(&mut server).unwrap(), (Socks5Addr::Domain(name), 443, SOCKS5_CMD_CONNECT) if name == "x")
                );
            } else {
                assert!(matches!(greeting, Greeting::Rejected));
            }
            let mut untouched = vec![];
            server.read_to_end(&mut untouched).unwrap();
            assert_eq!(
                untouched,
                if allowed {
                    b"early".as_slice()
                } else {
                    request
                }
            );
        }
    }

    #[test]
    fn empty_method_offer_is_rejected_and_late_methods_are_considered() {
        let (mut server, mut client) = socket_pair();
        client.write_all(&[5, 0]).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(matches!(
            perform_handshake(&mut server, &InboundAuth::default()).unwrap(),
            Greeting::Rejected
        ));
        let mut response = [0; 2];
        client.read_exact(&mut response).unwrap();
        assert_eq!(response, [5, 0xff]);

        let (mut server, mut client) = socket_pair();
        let mut methods = [0x80; 257];
        methods[..2].copy_from_slice(&[5, 255]);
        methods[256] = SOCKS5_AUTH_NONE;
        client.write_all(&methods).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(matches!(
            perform_handshake(&mut server, &InboundAuth::default()).unwrap(),
            Greeting::Accepted { user: None }
        ));
        client.read_exact(&mut response).unwrap();
        assert_eq!(response, [5, 0]);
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
    fn ordinary_connect_returns_one_reply_after_dial_or_rejection() {
        use crate::engine::config::Config;
        use crate::engine::routing::{proxy_mode, tests::ModeGuard};
        let _mode = ModeGuard::pin(proxy_mode::RULE);
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        for (outbound, code) in std::iter::once(("REJECT", 2))
            .chain((0..=8).map(|code| ("selection", code)))
            .chain([("selection", 255)])
        {
            let yaml = format!(
                "proxies: [{{name: proxy, type: socks5, server: 127.0.0.1, port: {port}}}]\nproxy-groups: [{{name: selection, type: select, proxies: [proxy]}}]\nrules: ['MATCH,{outbound}']"
            );
            let config = Arc::new(parking_lot::RwLock::new(
                Config::import_yaml(&yaml).unwrap().config,
            ));
            let router = Arc::new(Router::new_with_providers(config.clone(), vec![]).unwrap());
            let outbounds = Arc::new(OutboundManager::new_with_providers(config, vec![]).unwrap());
            let (server, mut client) = socket_pair();
            let inbound = std::thread::spawn(move || {
                serve_connection(
                    Accepted::for_test(server),
                    router,
                    outbounds,
                    Arc::new(ProxyAccess::default()),
                    "socks5",
                    7890,
                )
            });
            client
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let request = *b"\x05\x01\x00\x03\x0bsvc.example\x00\x50";
            client.write_all(&[5, 1, 0]).unwrap();
            let mut method = [0; 2];
            client.read_exact(&mut method).unwrap();
            assert_eq!(method, [5, 0]);
            client.write_all(&request).unwrap();
            let mut proxy = None;
            if outbound == "selection" {
                upstream.set_nonblocking(true).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(4);
                let mut remote = loop {
                    match upstream.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("no upstream SOCKS5 dial: {e}"),
                    }
                };
                remote.set_nonblocking(false).unwrap();
                remote
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let mut greeting = [0; 3];
                remote.read_exact(&mut greeting).unwrap();
                remote.write_all(&[5, 0]).unwrap();
                let mut pending = [0; 18];
                remote.read_exact(&mut pending).unwrap();
                assert_eq!(pending, request);
                client.set_nonblocking(true).unwrap();
                assert_eq!(
                    client.peek(&mut [0]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                client.set_nonblocking(false).unwrap();
                remote
                    .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                    .unwrap();
                proxy = Some(remote);
            }
            let mut reply = [0; 10];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(
                reply[1],
                if code <= 8 {
                    code
                } else {
                    SOCKS5_REPLY_FAILURE
                }
            );
            if code == 0 {
                proxy.as_mut().unwrap().write_all(b"origin").unwrap();
                let mut payload = [0; 6];
                client.read_exact(&mut payload).unwrap();
                assert_eq!(&payload, b"origin");
            }
            drop(proxy);
            drop(client);
            inbound.join().unwrap().unwrap();
        }
    }

    #[test]
    fn sniffer_socks_routes_observations_and_changes_only_authorized_destinations() {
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
        let outbounds =
            Arc::new(OutboundManager::new_with_providers(config.clone(), Vec::new()).unwrap());
        let target = "203.0.113.8:8080".parse().unwrap();
        let request = [5, 1, 0, 1, 203, 0, 113, 8, 0x1f, 0x90];
        let http =
            b"POST / HTTP/1.1\r\nHost: service.example\r\nContent-Length: 3\r\n\r\nabc".as_slice();
        for (payload, dns_hint, settings, replace) in [
            (http, None, None, false),
            (
                b"\x01binary packet".as_slice(),
                Some("service.example"),
                None,
                false,
            ),
            (
                http,
                None,
                Some("{enable: true, override-destination: true}"),
                true,
            ),
            (
                http,
                None,
                Some("{enable: true, override-destination: true, skip-domain: [service.example]}"),
                false,
            ),
            (
                http,
                None,
                Some(
                    "{enable: true, override-destination: true, skip-dst-address: ['203.0.113.0/24']}",
                ),
                false,
            ),
            (
                http,
                Some("dns.example"),
                Some(
                    "{enable: true, force-dns-mapping: true, override-destination: true, skip-src-address: ['10.0.0.2']}",
                ),
                false,
            ),
            (
                http,
                None,
                Some("{enable: true, sniff: {TLS: {ports: [8080], override-destination: true}}}"),
                false,
            ),
            (
                http,
                None,
                Some("{enable: false, override-destination: true}"),
                false,
            ),
            (
                http,
                Some("dns.example"),
                Some("{enable: true, force-dns-mapping: true, override-destination: true}"),
                true,
            ),
        ] {
            if let Some(settings) = settings {
                let profile =
                    Config::import_yaml(&format!("sniffer: {settings}\nrules: ['MATCH,DIRECT']"))
                        .unwrap();
                let mut cfg = config.write();
                cfg.general.sniffer = profile.config.general.sniffer;
                cfg.rules = profile.config.rules;
                cfg.rules[0].outbound = "via-hint".into();
                drop(cfg);
                router.reload().unwrap();
            }
            let (server, mut client) = socket_pair();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let flow = Flow {
                src: "10.0.0.2:49123".parse().unwrap(),
                dst: target,
                dscp: 46,
            };
            let hint = dns_hint
                .and_then(|name| Registration::tcp(&client, flow, None, Some(name.into()), None));
            let in_router = Arc::clone(&router);
            let in_outbounds = Arc::clone(&outbounds);
            let inbound = std::thread::spawn(move || {
                serve_connection(
                    Accepted::for_test(server),
                    in_router,
                    in_outbounds,
                    Arc::new(ProxyAccess::default()),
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
                let expected = if replace {
                    b"\x05\x01\0\x03\x0fservice.example\x1f\x90".as_slice()
                } else {
                    &request
                };
                let mut actual = vec![0; expected.len()];
                stream.read_exact(&mut actual).unwrap();
                assert_eq!(actual, expected);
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
        use crate::engine::connection_tracker::assert_udp_counters;
        use crate::engine::network::InstanceNetwork;
        use crate::engine::proxy::ProxyManager;
        let config: Config = nextjson::from_str(
            r#"{
            "general":{"mode":"direct"},
            "outbounds":[{"type":"direct","tag":"DIRECT"},{"type":"reject","tag":"deny"}],
            "rules":[{"type":"protocol","payload":"QUIC","outbound":"deny"},
                     {"type":"protocol","payload":"STUN","outbound":"deny"},
                     {"type":"match","outbound":"DIRECT"}]
        }"#,
        )
        .unwrap();
        let network = InstanceNetwork::isolated(&config);
        let proxy = ProxyManager::new_isolated(config, vec![], vec![], network).unwrap();
        let tracker = proxy.connection_tracker();
        let router = proxy.router();
        let manager = proxy.outbound_manager_arc();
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
            let mut accepted = Accepted::for_test(stream);
            accepted.peer = control_addr;
            let result = run_udp_relay(
                relay,
                None,
                router,
                manager,
                accepted,
                UdpInboundIdentity {
                    name: "test".into(),
                    flow: None,
                    bridge: None,
                    port: endpoint.port(),
                    user: None,
                },
            );
            done.send(()).unwrap();
            result
        });
        let target = TargetAddr::Ip(destination.local_addr().unwrap());
        control
            .send_to(&[0, 0, 0, 1, 127, 0, 0, 1, 0, 0, 1], endpoint)
            .unwrap();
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
        let connections = tracker.get_all();
        assert_eq!(connections.len(), 1);
        let counters = || {
            (
                tracker.route_totals(),
                connections[0].get_upload(),
                connections[0].get_download(),
            )
        };
        assert_udp_counters(((8, 8, 0, 0), 8, 8), counters);

        // The existing DIRECT mapping must not survive a mode change as a routing shortcut.
        let router = proxy.router();
        router.set_runtime_proxy_mode(crate::engine::routing::proxy_mode::RULE);
        let mut initial = vec![
            0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e,
        ];
        initial.resize(1200, 0);
        let mut stun = [0u8; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        for packet in [initial.as_slice(), &[0x40; 30], &stun] {
            client
                .send_to(&build_udp_reply(&target, packet), endpoint)
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while router.rule_hits()[..2] != [2, 1] {
            assert!(Instant::now() < deadline, "UDP rule was never evaluated");
            std::thread::sleep(Duration::from_millis(5));
        }
        round_trip();
        router.set_runtime_proxy_mode(crate::engine::routing::proxy_mode::DIRECT);
        round_trip();
        assert_udp_counters(((16, 16, 0, 0), 16, 16), counters);
        proxy.stop().unwrap();
        closed.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(tracker.active_count(), 0);
        drop(client_control);
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn sniffer_quic_queue_preserves_order_without_blocking_other_destinations() {
        use crate::engine::config::Config;
        let cfg = Config::import_yaml("sniffer: {enable: true}\nrules: ['MATCH,DIRECT']")
            .unwrap()
            .config;
        let router =
            Router::new_with_providers(Arc::new(parking_lot::RwLock::new(cfg)), vec![]).unwrap();
        let mut flows = DatagramProtocols::new();
        let mut job = |ip: &str| {
            let target = TargetAddr::Ip(ip.parse().unwrap());
            let packet = include_bytes!("../../../tests/rfc9001-client-initial.bin");
            let protocol = flows.inspect_from(
                &router,
                &target,
                &target,
                packet,
                Ipv4Addr::LOCALHOST.into(),
                None,
            );
            assert!(protocol.ordered());
            UdpRelayJob {
                target,
                protocol,
                payload: QueuedPayload::Compact(crate::common::datagram::Frame::with_capacity(
                    1200,
                )),
            }
        };
        let mut queue = RelayQueue::default();
        assert!(queue.enqueue(job("203.0.113.7:443")));
        let (first, _) = queue.take().unwrap();
        assert!(!queue.enqueue(job("203.0.113.7:443")));
        assert!(queue.take().is_none());
        assert!(queue.enqueue(job("203.0.113.8:443")));
        let (other, _) = queue.take().unwrap();
        assert_ne!(first.target, other.target);
        queue.finish(&first);
        let (second, _) = queue.take().unwrap();
        assert_eq!(first.target, second.target);
        queue.finish(&other);
        queue.finish(&second);
        assert_eq!(queue.busy, 0);
        assert_eq!(queue.bytes, 0);
        assert!(queue.ordered.is_empty());
    }

    #[test]
    fn udp_queue_expands_when_a_worker_is_blocked_and_reclaims_buffer_capacity() {
        let job = |size| UdpRelayJob {
            target: TargetAddr::Ip("127.0.0.1:53".parse().unwrap()),
            protocol: Default::default(),
            payload: QueuedPayload::Compact(crate::common::datagram::Frame::with_capacity(size)),
        };
        let mut queue = RelayQueue::default();
        assert!(queue.enqueue(job(64)));
        let first = queue.take().unwrap();
        assert_eq!(queue.bytes, 0);
        assert!(queue.enqueue(job(60_000)));
        for _ in 0..UDP_RELAY_QUEUE {
            assert!(!queue.enqueue(job(60_000)));
        }
        assert_eq!(queue.pending.len(), UDP_RELAY_QUEUE_BYTES / 60_000);
        assert_eq!(queue.bytes, queue.pending.len() * 60_000);
        let (_, grow) = queue.take().unwrap();
        assert!(grow, "pending burst needs a worker before the next packet");
        assert!(!queue.enqueue(job(60_000)), "a worker is already reserved");
        assert_eq!(queue.pending.len(), UDP_RELAY_QUEUE_BYTES / 60_000);
        drop(first);
        queue.clear();
        assert!(queue.pending.is_empty());
        assert_eq!(queue.bytes, 0);
        queue.closed = true;
        assert!(!queue.enqueue(job(1)));
        assert!(queue.take().is_none());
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
