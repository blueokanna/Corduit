use crate::engine::config::{Config, InboundType};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::OutboundManager;
use crate::engine::routing::Router;
use parking_lot::RwLock;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::Arc;

#[cfg(any(target_os = "android", target_os = "linux"))]
use std::os::fd::AsRawFd;

mod auth;
mod forward;
mod http;
#[cfg(feature = "tls-mitm")]
mod mitm;
mod mixed;
pub(crate) mod sniff;
mod socks5;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) mod transparent;
pub(crate) mod tun_tcp_hint;

pub use auth::InboundAuth;

use http::HttpInbound;
use mixed::MixedInbound;
use socks5::Socks5Inbound;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) use transparent::TransparentInbound;

fn parse_listen_addr(listen: &str, port: u16) -> Result<SocketAddr> {
    let listen = listen.trim();
    let host = listen
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(listen);
    let ip = host.parse::<IpAddr>().map_err(|error| {
        Error::config_with_source(format!("Invalid inbound listen address '{listen}'"), error)
    })?;
    Ok(SocketAddr::new(ip, port))
}

pub(crate) fn bind_tcp_listener(
    listen: &str,
    port: u16,
    name: &str,
) -> Result<(TcpListener, SocketAddr)> {
    bind_tcp_listener_with_transparent(listen, port, name, false)
}

/// Bind a TCP listener for Linux transparent proxying.
///
/// `IP_TRANSPARENT` is deliberately applied before `bind`. Linux rejects a
/// transparent bind when the option is installed after the socket has been
/// bound. The option is available on Android kernels that expose the
/// netfilter TPROXY path as well.
pub(crate) fn bind_tcp_listener_with_transparent(
    listen: &str,
    port: u16,
    name: &str,
    transparent: bool,
) -> Result<(TcpListener, SocketAddr)> {
    let addr = parse_listen_addr(listen, port)?;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .map_err(|error| Error::network(format!("Failed to create {name} socket: {error}")))?;
    socket
        .set_reuse_address(true)
        .map_err(|error| Error::network(format!("Failed to set SO_REUSEADDR: {error}")))?;
    if addr.ip().is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false).map_err(|error| {
            Error::network(format!(
                "Failed to enable dual-stack {name} listener: {error}"
            ))
        })?;
    }
    if transparent {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        set_transparent_socket_options(&socket, addr, name)?;
        #[cfg(not(any(target_os = "android", target_os = "linux")))]
        return Err(Error::config(
            "Transparent TCP listeners require a Linux or Android kernel",
        ));
    }
    socket.bind(&addr.into()).map_err(|error| {
        Error::network(format!("Failed to bind {name} listener to {addr}: {error}"))
    })?;
    socket
        .listen(1024)
        .map_err(|error| Error::network(format!("Failed to listen on {addr}: {error}")))?;
    let listener: TcpListener = socket.into();
    let bound = listener
        .local_addr()
        .map_err(|error| Error::network(format!("Failed to read bound {name} address: {error}")))?;
    Ok((listener, bound))
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn set_transparent_socket_options(
    socket: &socket2::Socket,
    addr: SocketAddr,
    name: &str,
) -> Result<()> {
    let value: libc::c_int = 1;
    let set_option = |level: libc::c_int, option: libc::c_int| -> Result<()> {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(Error::network(format!(
                "Failed to enable transparent {name} socket option {option}: {}",
                std::io::Error::last_os_error()
            )))
        }
    };

    match addr.ip() {
        IpAddr::V4(_) => set_option(libc::SOL_IP, libc::IP_TRANSPARENT),
        IpAddr::V6(ip) if ip.is_unspecified() => {
            set_option(libc::SOL_IPV6, libc::IPV6_TRANSPARENT)?;
            // The listener is dual-stack, so mapped IPv4 connections need the
            // IPv4 option as well.
            set_option(libc::SOL_IP, libc::IP_TRANSPARENT)
        }
        IpAddr::V6(_) => set_option(libc::SOL_IPV6, libc::IPV6_TRANSPARENT),
    }
}

/// Inbound connection manager
pub struct InboundManager {
    config: Arc<RwLock<Config>>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    listeners: parking_lot::Mutex<ListenerSet>,
}

pub(super) struct ListenerSet {
    entries: Vec<Box<dyn InboundListener>>,
    ready: Arc<RwLock<bool>>,
}

impl ListenerSet {
    fn start(&self, publish: impl FnOnce()) -> Result<()> {
        // Connections can arrive on the first port while another is still binding.
        // Release the workers only when the whole profile is ready to serve.
        let mut ready = self.ready.write();
        if *ready {
            return Ok(());
        }
        for (index, listener) in self.entries.iter().enumerate() {
            if let Err(error) = listener.start() {
                for started in &self.entries[..index] {
                    let _ = started.stop();
                }
                return Err(error);
            }
        }
        publish();
        *ready = true;
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        *self.ready.write() = false;
        for listener in &self.entries {
            listener.stop()?;
        }
        Ok(())
    }
}

/// The synchronous inbound contract: `start` spawns the accept loop(s) and
/// returns once listening; `stop` cancels and joins them.
pub trait InboundListener: Send + Sync {
    fn start(&self) -> Result<()>;
    fn stop(&self) -> Result<()>;
    fn tag(&self) -> &str;
}

impl InboundManager {
    pub fn new(
        config: Arc<RwLock<Config>>,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
    ) -> Result<Self> {
        let listeners = Self::build_listeners(&config.read(), &router, &outbound_manager);
        Ok(Self {
            config,
            router,
            outbound_manager,
            listeners: parking_lot::Mutex::new(listeners),
        })
    }

    fn build_listeners(
        config: &Config,
        router: &Arc<Router>,
        outbound_manager: &Arc<OutboundManager>,
    ) -> ListenerSet {
        let mut listeners = Vec::new();
        let ready = Arc::new(RwLock::new(false));
        let auth = Arc::new(InboundAuth::new(config.general.authentication.as_deref()));
        for inbound_config in &config.inbounds {
            let listener: Box<dyn InboundListener> = match inbound_config.inbound_type {
                InboundType::Http => Box::new(HttpInbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    Arc::clone(&auth),
                    Arc::clone(&ready),
                )),
                InboundType::Socks5 => Box::new(Socks5Inbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    Arc::clone(&auth),
                    Arc::clone(&ready),
                )),
                InboundType::Mixed => Box::new(MixedInbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    Arc::clone(&auth),
                    Arc::clone(&ready),
                )),
                InboundType::Redir => {
                    #[cfg(any(target_os = "android", target_os = "linux"))]
                    {
                        Box::new(TransparentInbound::new(
                            inbound_config.clone(),
                            Arc::clone(router),
                            Arc::clone(outbound_manager),
                            Arc::clone(&ready),
                            transparent::TransparentMode::Redirect,
                        ))
                    }
                    #[cfg(not(any(target_os = "android", target_os = "linux")))]
                    {
                        tracing::warn!(
                            "Unsupported inbound type on this platform: {:?}",
                            inbound_config.inbound_type
                        );
                        continue;
                    }
                }
                InboundType::Tproxy => {
                    #[cfg(any(target_os = "android", target_os = "linux"))]
                    {
                        Box::new(TransparentInbound::new(
                            inbound_config.clone(),
                            Arc::clone(router),
                            Arc::clone(outbound_manager),
                            Arc::clone(&ready),
                            transparent::TransparentMode::Tproxy,
                        ))
                    }
                    #[cfg(not(any(target_os = "android", target_os = "linux")))]
                    {
                        tracing::warn!(
                            "Unsupported inbound type on this platform: {:?}",
                            inbound_config.inbound_type
                        );
                        continue;
                    }
                }
                InboundType::Tun => {
                    tracing::warn!(
                        "Unsupported inbound type: {:?}",
                        inbound_config.inbound_type
                    );
                    continue;
                }
                InboundType::Mitm => {
                    #[cfg(feature = "tls-mitm")]
                    {
                        Box::new(mitm::MitmInbound::new(
                            inbound_config.clone(),
                            Arc::clone(router),
                            Arc::clone(outbound_manager),
                            Arc::clone(&auth),
                            Arc::clone(&ready),
                        ))
                    }
                    #[cfg(not(feature = "tls-mitm"))]
                    {
                        tracing::warn!("MITM inbound requires the tls-mitm feature");
                        continue;
                    }
                }
            };
            listeners.push(listener);
        }
        ListenerSet {
            entries: listeners,
            ready,
        }
    }

    pub fn start(&self) -> Result<()> {
        self.listeners.lock().start(|| {})
    }

    pub fn stop(&self) -> Result<()> {
        self.listeners.lock().stop()
    }

    /// Rebuild listeners without starting a stopped engine.
    pub fn reload(&self) -> Result<()> {
        let next = self.prepare_reload(&self.config.read());
        self.install_listeners(next, || {})
    }

    pub(super) fn prepare_reload(&self, config: &Config) -> ListenerSet {
        Self::build_listeners(config, &self.router, &self.outbound_manager)
    }

    pub(super) fn install_listeners(
        &self,
        next: ListenerSet,
        publish: impl FnOnce(),
    ) -> Result<()> {
        let mut current = self.listeners.lock();
        let running = *current.ready.read();
        if running {
            // The two profiles can share a port. Keep the old instances for rollback.
            current.stop()?;
            if let Err(error) = next.start(publish) {
                current.start(|| {}).map_err(|restore| Error::network(format!(
                    "Failed to reload listeners: {error}. Failed to restore previous listeners: {restore}"
                )))?;
                return Err(error);
            }
        } else {
            publish();
        }
        *current = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::parse_listen_addr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn parses_ipv4_listen_address() {
        assert_eq!(
            parse_listen_addr("127.0.0.1", 7890).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7890)
        );
    }

    #[test]
    fn parses_bracketed_and_unbracketed_ipv6_listen_addresses() {
        let expected = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 7890);
        assert_eq!(parse_listen_addr("::1", 7890).unwrap(), expected);
        assert_eq!(parse_listen_addr("[::1]", 7890).unwrap(), expected);
    }

    #[test]
    fn rejects_non_ip_listen_address() {
        assert!(parse_listen_addr("localhost", 7890).is_err());
    }
}
