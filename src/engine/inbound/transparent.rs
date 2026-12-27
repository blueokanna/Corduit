//! Linux/Android transparent listeners for REDIRECT and TPROXY rules.
//!
//! REDIRECT changes the destination and preserves the original address in
//! `SO_ORIGINAL_DST`. TPROXY preserves the destination and requires an
//! `IP_TRANSPARENT` listener, for which `getsockname` returns the target.
//! Accepted sockets use the same router and outbound relay as SOCKS5 CONNECT.
//! TPROXY can also receive UDP datagrams with their original destination.
mod udp;

use crate::common::listener::{Accepted, ConnectionListener};
use crate::engine::config::InboundConfig;
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::error::{Error, Result};
use crate::engine::inbound::{InboundListener, bind_tcp_listener_with_transparent};
use crate::engine::outbound::{OutboundManager, TargetAddr};
use crate::engine::routing::{InboundContext, Network, RouteRequest, Router};
use parking_lot::Mutex;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

const MAX_CONNECTIONS: usize = 2048;
const RELAY_TIMEOUT: Duration = Duration::from_secs(60);

/// How the kernel delivered a transparent TCP connection to this listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransparentMode {
    /// Netfilter REDIRECT changed the destination and retained the original
    /// address in `SO_ORIGINAL_DST`.
    Redirect,
    /// Netfilter TPROXY preserved the destination and delivered it through an
    /// `IP_TRANSPARENT` listener. `getsockname` returns the target address.
    Tproxy,
}

impl TransparentMode {
    fn inbound_type(self) -> &'static str {
        match self {
            Self::Redirect => "REDIR",
            Self::Tproxy => "TPROXY",
        }
    }
}

struct Running {
    tcp: ConnectionListener,
    _udp: Option<super::datagrams::Datagrams<udp::Transparent>>,
}

/// A TCP listener with optional same-port TPROXY datagrams.
pub(crate) struct TransparentInbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    ready: Arc<parking_lot::RwLock<bool>>,
    mode: TransparentMode,
    server: Mutex<Option<Running>>,
}

impl TransparentInbound {
    pub(crate) fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        ready: Arc<parking_lot::RwLock<bool>>,
        mode: TransparentMode,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            ready,
            mode,
            server: Mutex::new(None),
        }
    }

    pub(crate) fn mode(&self) -> TransparentMode {
        self.mode
    }

    pub(crate) fn bound_port(&self) -> Option<u16> {
        self.server
            .lock()
            .as_ref()
            .map(|running| running.tcp.addr().port())
    }

    fn start_listener(&self) -> Result<()> {
        let mut slot = self.server.lock();
        if slot.is_some() {
            return Ok(());
        }

        let enable_udp = self
            .config
            .transparent_udp()
            .map_err(|e| Error::config(e.to_string()))?;
        let (listener, addr) = bind_tcp_listener_with_transparent(
            &self.config.listen,
            self.config.port,
            self.mode.inbound_type(),
            matches!(self.mode, TransparentMode::Tproxy),
        )?;
        let udp = enable_udp.then(|| udp::listen(addr, self)).transpose()?;
        let ready = Arc::clone(&self.ready);
        let router = Arc::clone(&self.router);
        let outbound_manager = Arc::clone(&self.outbound_manager);
        let tag = self.config.tag.clone();
        let listen_port = addr.port();
        let mode = self.mode;
        let mut server = ConnectionListener::new(listener, addr, MAX_CONNECTIONS);
        server
            .start_owned("corduit-transparent-conn", move |client| {
                if !*ready.read() {
                    return;
                }
                if let Err(error) =
                    serve_connection(client, &router, &outbound_manager, &tag, listen_port, mode)
                {
                    tracing::debug!("Transparent connection ended: {error}");
                }
            })
            .map_err(|error| {
                Error::network(format!(
                    "Failed to serve Transparent inbound on {addr}: {error}"
                ))
            })?;

        tracing::info!(
            udp = udp.is_some(),
            "Transparent inbound listening on {addr}"
        );
        *slot = Some(Running {
            tcp: server,
            _udp: udp,
        });
        Ok(())
    }

    fn stop_listener(&self) -> Result<()> {
        if let Some(mut server) = self.server.lock().take() {
            server.tcp.stop();
        }
        Ok(())
    }
}

impl InboundListener for TransparentInbound {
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

fn serve_connection(
    Accepted { stream, peer, slot }: Accepted,
    router: &Arc<Router>,
    outbound_manager: &Arc<OutboundManager>,
    inbound_tag: &str,
    listen_port: u16,
    mode: TransparentMode,
) -> Result<()> {
    let original = original_destination(&stream, mode)?;
    let target = TargetAddr::new_ip(original);
    let decision = router.route(&RouteRequest {
        dst_ip: Some(original.ip()),
        dst_port: Some(original.port()),
        src_ip: Some(peer.ip()),
        src_port: Some(peer.port()),
        network: Network::Tcp,
        inbound: InboundContext {
            name: Some(inbound_tag),
            inbound_type: Some(mode.inbound_type()),
            user: None,
            port: Some(listen_port),
        },
        ..RouteRequest::default()
    });
    let outbound_tag = decision.outbound;
    let outbound = outbound_manager
        .get_proxy(&outbound_tag)
        .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;

    tracing::info!("Transparent TCP {peer} -> {original} via {outbound_tag}");
    if decision.reject_drop && outbound.is_reject() {
        super::forward::silent_drop(&stream, &slot);
        return Ok(());
    }
    let tracker = outbound_manager.connection_tracker();
    let tracked = tracker.track(TrackedConnection::new_with_ip(
        inbound_tag.to_string(),
        outbound_tag,
        original.ip().to_string(),
        Some(original.ip().to_string()),
        original.port(),
        mode.inbound_type().to_string(),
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
    crate::engine::outbound::relay_inbound(
        outbound.as_ref(),
        Accepted { stream, peer, slot },
        &target,
        tracker,
        tracked,
        None,
    )
}

fn original_destination(stream: &TcpStream, mode: TransparentMode) -> Result<SocketAddr> {
    match mode {
        TransparentMode::Tproxy => {
            let destination = stream.local_addr().map_err(|error| {
                Error::network(format!("TPROXY local address unavailable: {error}"))
            })?;
            validate_destination(destination, "TPROXY")
        }
        TransparentMode::Redirect => {
            let destination = original_redirect_destination(stream)?;
            validate_destination(destination, "REDIRECT")
        }
    }
}

fn validate_destination(destination: SocketAddr, mode: &str) -> Result<SocketAddr> {
    if destination.port() == 0 || destination.ip().is_unspecified() {
        return Err(Error::network(format!(
            "{mode} socket did not preserve a concrete destination: {destination}"
        )));
    }
    Ok(destination)
}

fn original_redirect_destination(stream: &TcpStream) -> Result<SocketAddr> {
    let fd = stream.as_raw_fd();
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut last_error = None;

    for (level, option) in [
        (libc::SOL_IP, libc::SO_ORIGINAL_DST),
        (libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST),
    ] {
        let mut length = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                fd,
                level,
                option,
                &mut storage as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if result == 0 {
            return decode_destination(&storage);
        }
        last_error = Some(std::io::Error::last_os_error());
    }

    Err(Error::network(format!(
        "REDIRECT socket has no original destination: {}",
        last_error.unwrap_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))
    )))
}

fn decode_destination(storage: &libc::sockaddr_storage) -> Result<SocketAddr> {
    let family = storage.ss_family as libc::c_int;
    match family {
        libc::AF_INET => {
            let address = unsafe { *(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_be());
            Ok(SocketAddr::new(
                IpAddr::V4(ip),
                u16::from_be(address.sin_port),
            ))
        }
        libc::AF_INET6 => {
            let address = unsafe { *(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(address.sin6_addr.s6_addr);
            Ok(std::net::SocketAddrV6::new(
                ip,
                u16::from_be(address.sin6_port),
                0,
                address.sin6_scope_id,
            )
            .into())
        }
        _ => Err(Error::network(format!(
            "Transparent socket returned unsupported address family {family}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::{TransparentMode, decode_destination, validate_destination};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn labels_transparent_modes_for_routing_context() {
        assert_eq!(TransparentMode::Redirect.inbound_type(), "REDIR");
        assert_eq!(TransparentMode::Tproxy.inbound_type(), "TPROXY");
    }

    #[test]
    fn rejects_non_concrete_transparent_destinations() {
        assert!(
            validate_destination(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443),
                "TPROXY"
            )
            .is_err()
        );
        assert!(
            validate_destination(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                "TPROXY"
            )
            .is_err()
        );
        assert!(
            validate_destination(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
                "TPROXY"
            )
            .is_ok()
        );
    }

    #[test]
    fn decodes_ipv4_original_destination() {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let address = libc::sockaddr_in {
            sin_family: libc::AF_INET as _,
            sin_port: 443u16.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes([192, 0, 2, 7]),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, address);
        }
        assert_eq!(
            decode_destination(&storage).unwrap(),
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), 443)
        );
    }

    #[test]
    fn decodes_ipv6_original_destination() {
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let address = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as _,
            sin6_port: 8443u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: Ipv6Addr::LOCALHOST.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, address);
        }
        assert_eq!(
            decode_destination(&storage).unwrap(),
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 8443)
        );
    }
}
