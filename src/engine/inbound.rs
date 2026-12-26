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
mod datagrams;
mod forward;
mod http;
#[cfg(feature = "tls-mitm")]
mod mitm;
#[cfg(feature = "tls-mitm")]
pub use mitm::{HttpModule, HttpModuleReport, MitmScripts};
mod mixed;
mod protocol;
mod session;
mod socks5;
#[cfg(test)]
pub(crate) use socks5::serve_connection as serve_test_socks;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) mod transparent;

pub(crate) use crate::flow::sniff;
pub use auth::InboundAuth;

/// Access rules are fixed at listener creation. Module revisions are shared
/// with the manager, so a reload must also recheck the new listener scope.
#[derive(Default)]
pub(crate) struct ProxyAccess {
    auth: InboundAuth,
    #[cfg(feature = "tls-mitm")]
    cleartext: Option<mitm::Cleartext>,
    #[cfg(feature = "tls-mitm")]
    tun_inspection: Option<mitm::TunInspection>,
}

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
    .map_err(|error| Error::network_io(format_args!("Failed to create {name} socket"), error))?;
    // Winsock permits two live listeners with SO_REUSEADDR to claim the
    // same endpoint. Keep its default binding rules across engine instances.
    #[cfg(not(windows))]
    socket
        .set_reuse_address(true)
        .map_err(|error| Error::network_io("Failed to set SO_REUSEADDR", error))?;
    if addr.ip().is_ipv6() && addr.ip().is_unspecified() {
        socket.set_only_v6(false).map_err(|error| {
            Error::network_io(
                format_args!("Failed to enable dual-stack {name} listener"),
                error,
            )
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
        Error::network_io(
            format_args!("Failed to bind {name} listener to {addr}"),
            error,
        )
    })?;
    socket
        .listen(1024)
        .map_err(|error| Error::network_io(format_args!("Failed to listen on {addr}"), error))?;
    let listener: TcpListener = socket.into();
    let bound = listener.local_addr().map_err(|error| {
        Error::network_io(format_args!("Failed to read bound {name} address"), error)
    })?;
    Ok((listener, bound))
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn set_transparent_socket_options(
    socket: &socket2::Socket,
    addr: SocketAddr,
    name: &str,
) -> Result<()> {
    set_ip_flags(
        socket,
        addr,
        name,
        libc::IP_TRANSPARENT,
        libc::IPV6_TRANSPARENT,
    )
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn set_ip_flags(
    socket: &socket2::Socket,
    addr: SocketAddr,
    name: &str,
    ipv4: libc::c_int,
    ipv6: libc::c_int,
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
        IpAddr::V4(_) => set_option(libc::SOL_IP, ipv4),
        IpAddr::V6(ip) if ip.is_unspecified() => {
            set_option(libc::SOL_IPV6, ipv6)?;
            set_option(libc::SOL_IP, ipv4)
        }
        IpAddr::V6(_) => set_option(libc::SOL_IPV6, ipv6),
    }
}

/// Inbound connection manager
pub struct InboundManager {
    #[cfg(feature = "tls-mitm")]
    mitm_scripts: Arc<MitmScripts>,
    config: Arc<RwLock<Config>>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    listeners: parking_lot::Mutex<ListenerSet>,
    salt_histories: protocol::SaltHistories,
}

pub(super) struct ListenerSet {
    entries: Vec<Box<dyn InboundListener>>,
    ready: Arc<RwLock<bool>>,
}

impl ListenerSet {
    fn start(&self, publish: impl FnOnce() -> Result<()>) -> Result<()> {
        // Connections can arrive on the first port while another is still binding.
        // Release the workers only when the whole profile is ready to serve.
        let mut ready = self.ready.write();
        if *ready {
            return publish();
        }
        let mut started = 0;
        let bound = self.entries.iter().try_for_each(|listener| {
            listener.start()?;
            started += 1;
            Ok(())
        });
        if let Err(error) = bound.and_then(|()| publish()) {
            drop(ready);
            for listener in &self.entries[..started] {
                let _ = listener.stop();
            }
            return Err(error);
        }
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
        #[cfg(feature = "tls-mitm")]
        let mitm_scripts = Arc::new(MitmScripts::default());
        let salt_histories = protocol::SaltHistories::default();
        let listeners = Self::build_listeners(
            &salt_histories,
            &config.read(),
            &router,
            &outbound_manager,
            #[cfg(feature = "tls-mitm")]
            &mitm_scripts,
        );
        Ok(Self {
            #[cfg(feature = "tls-mitm")]
            mitm_scripts,
            config,
            router,
            outbound_manager,
            listeners: parking_lot::Mutex::new(listeners),
            salt_histories,
        })
    }

    /// Local, instance-specific HTTP policies. Bindings survive listener reloads.
    #[cfg(feature = "tls-mitm")]
    pub fn mitm_scripts(&self) -> &MitmScripts {
        &self.mitm_scripts
    }

    fn build_listeners(
        salt_histories: &protocol::SaltHistories,
        config: &Config,
        router: &Arc<Router>,
        outbound_manager: &Arc<OutboundManager>,
        #[cfg(feature = "tls-mitm")] mitm_scripts: &Arc<MitmScripts>,
    ) -> ListenerSet {
        let mut listeners = Vec::new();
        let ready = Arc::new(RwLock::new(false));
        let auth = Arc::new(InboundAuth::new(config.general.authentication.as_deref()));
        #[cfg(feature = "tls-mitm")]
        let authorities: std::collections::HashMap<_, _> = config
            .inbounds
            .iter()
            .filter(|listener| listener.inbound_type == InboundType::Mitm)
            .map(|listener| (listener.tag.as_str(), mitm::TunInspection::default()))
            .collect();
        for inbound_config in &config.inbounds {
            let access = || {
                Arc::new(ProxyAccess {
                    auth: auth.as_ref().clone(),
                    #[cfg(feature = "tls-mitm")]
                    cleartext: crate::engine::config::inspection::inspection_hosts(
                        inbound_config,
                        config.general.authentication.as_deref(),
                    )
                    .ok()
                    .map(|allowed| {
                        mitm::Cleartext::new(
                            inbound_config.tag.clone(),
                            allowed,
                            mitm_scripts.clone(),
                        )
                    }),
                    #[cfg(feature = "tls-mitm")]
                    tun_inspection: inbound_config
                        .options
                        .get("tun-mitm")
                        .and_then(nextjson::Value::as_str)
                        .and_then(|tag| authorities.get(tag))
                        .cloned(),
                })
            };
            let listener: Box<dyn InboundListener> = match inbound_config.inbound_type {
                InboundType::Http => Box::new(HttpInbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    access(),
                    Arc::clone(&ready),
                )),
                InboundType::Socks5 => Box::new(Socks5Inbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    access(),
                    Arc::clone(&ready),
                )),
                InboundType::Mixed => Box::new(MixedInbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    access(),
                    Arc::clone(&ready),
                )),
                InboundType::Trojan
                | InboundType::Vless
                | InboundType::GostRelay
                | InboundType::Shadowsocks
                | InboundType::Snell => Box::new(protocol::ProtocolInbound::new(
                    inbound_config.clone(),
                    Arc::clone(router),
                    Arc::clone(outbound_manager),
                    Arc::clone(&ready),
                    salt_histories,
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
                            Arc::clone(mitm_scripts),
                            authorities[inbound_config.tag.as_str()].clone(),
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
        self.start_with(|| Ok(()))
    }

    pub(super) fn start_with(&self, publish: impl FnOnce() -> Result<()>) -> Result<()> {
        self.listeners.lock().start(publish)
    }

    pub fn stop(&self) -> Result<()> {
        self.listeners.lock().stop()
    }

    /// Rebuild listeners without starting a stopped engine.
    pub fn reload(&self) -> Result<()> {
        let next = self.prepare_reload(&self.config.read());
        self.install_listeners(next, || Ok(()))
    }

    pub(super) fn prepare_reload(&self, config: &Config) -> ListenerSet {
        Self::build_listeners(
            &self.salt_histories,
            config,
            &self.router,
            &self.outbound_manager,
            #[cfg(feature = "tls-mitm")]
            &self.mitm_scripts,
        )
    }

    pub(super) fn install_listeners(
        &self,
        next: ListenerSet,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut current = self.listeners.lock();
        let running = *current.ready.read();
        if running {
            // The two profiles can share a port. Keep the old instances for rollback.
            current.stop()?;
            if let Err(error) = next.start(publish) {
                current.start(|| Ok(())).map_err(|restore| Error::network(format!(
                    "Failed to reload listeners: {error}. Failed to restore previous listeners: {restore}"
                )))?;
                return Err(error);
            }
        } else {
            publish()?;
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
    fn tcp_listener_rejects_a_second_owner_until_shutdown() {
        for host in ["127.0.0.1", "::1"] {
            let bind = |port| super::bind_tcp_listener(host, port, "test");
            let (first, addr) = bind(0).unwrap();
            assert!(bind(addr.port()).is_err());
            drop(first);
            let (_second, rebound) = bind(addr.port()).unwrap();
            assert_eq!(rebound, addr);
        }
    }

    #[test]
    fn failed_publication_rebinds_previous_listener_and_releases_candidate() {
        use crate::engine::{Config, Corduit, error::Error};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::time::Duration;

        let bind = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = bind().local_addr().unwrap().port();
        let profile =
            |p| Config::import_yaml(&format!("mixed-port: {p}\nrules: ['MATCH,REJECT']")).unwrap();
        let engine = Corduit::from_profile(profile(port)).unwrap();
        engine.start().unwrap();
        let candidate = bind().local_addr().unwrap().port();
        let manager = engine.proxy_manager();
        let inbound = manager.inbound_manager();
        let next = inbound.prepare_reload(&profile(candidate).config);
        assert!(
            inbound
                .install_listeners(next, || Err(Error::network("publication failed")))
                .is_err()
        );
        let _released = TcpListener::bind((Ipv4Addr::LOCALHOST, candidate)).unwrap();
        let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket.write_all(&[5, 1, 0]).unwrap();
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 0]);
        drop(socket);
        engine.stop().unwrap();
    }

    #[test]
    fn rejects_non_ip_listen_address() {
        assert!(parse_listen_addr("localhost", 7890).is_err());
    }
}
