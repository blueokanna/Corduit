//! Native Tailscale outbound.
//!
//! Supports the official control plane and Headscale (ts2021 Noise control
//! protocol + HTTP/2 register/map streaming, WireGuard data plane over direct
//! UDP with DERP relay fallback) and a static WireGuard peer mode that
//! delegates to the native WireGuard outbound. Opt-in mesh forwarding uses
//! only the control-mode node's authenticated tailnet addresses.

mod mesh;

use super::ip_stack::inbound::Service;
use super::ip_stack::{self as stack, IpLink};
use super::wireguard::WireguardOutbound;
use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::transient;
use crate::common::stream::BoxStream;
use crate::engine::config::{OutboundConfig, OutboundType};
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::tailscale::control::{self, ControlConnection, ControlEndpoint};
use crate::protocol::tailscale::derp::{DerpClient, DerpEvent};
use crate::protocol::tailscale::disco;
use crate::protocol::tailscale::filter::Policy;
use crate::protocol::tailscale::key;
use crate::protocol::tailscale::map::{Netmap, Peer};
use crate::protocol::wireguard::{
    HandshakeFlight, HandshakeInitiation, HandshakeState, WireGuardTunnel, WireguardSession,
};
use nextjson::Value;
use parking_lot::{Condvar, Mutex};
use smoltcp::wire::IpAddress;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(25);
const HANDSHAKE_RETRY: Duration = Duration::from_secs(2);
const DERP_RETRY: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(5);
const CONTROL_ATTEMPT: Duration = Duration::from_secs(15);
const MAX_PENDING_PACKETS: usize = 64;
const MAX_PENDING_BYTES: usize = 256 * 1024;
const MAX_INCOMING_PACKETS: usize = 64;
const MAX_INCOMING_BYTES: usize = 256 * 1024;
const MAX_CA_BYTES: u64 = 4 << 20;

fn option<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(Value::as_str)
}

fn option_string(config: &OutboundConfig, names: &[&str]) -> Option<String> {
    option(config, names).map(str::to_string)
}

fn option_bool(config: &OutboundConfig, names: &[&str]) -> bool {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn option_u64(config: &OutboundConfig, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(Value::as_u64)
        .or_else(|| option(config, names).and_then(|value| value.trim().parse::<u64>().ok()))
}

fn read_roots(config: &OutboundConfig) -> Result<Vec<Vec<u8>>> {
    let Some(value) = option(
        config,
        &[
            "ca-cert",
            "ca",
            "server-ca",
            "server-cert",
            "root-ca",
            "control-ca",
            "ca-certificate",
        ],
    ) else {
        return Ok(Vec::new());
    };
    if value.len() > MAX_CA_BYTES as usize {
        return Err(Error::config("Tailscale ca-cert value is too large"));
    }
    if value.contains("-----BEGIN") {
        return courierust::courierust_tls::x509::parse_pem_certificates(value)
            .map_err(|e| Error::config(format!("Tailscale ca-cert: {e}")));
    }
    let metadata = std::fs::metadata(value)
        .map_err(|e| Error::config(format!("Tailscale ca-cert '{value}': {e}")))?;
    if metadata.len() > MAX_CA_BYTES {
        return Err(Error::config("Tailscale ca-cert file is too large"));
    }
    let bytes = std::fs::read(value)
        .map_err(|e| Error::config(format!("Tailscale ca-cert '{value}': {e}")))?;
    if bytes.starts_with(b"-----BEGIN") {
        let text = String::from_utf8(bytes)
            .map_err(|_| Error::config("Tailscale ca-cert is not UTF-8 PEM"))?;
        courierust::courierust_tls::x509::parse_pem_certificates(&text)
            .map_err(|e| Error::config(format!("Tailscale ca-cert: {e}")))
    } else {
        Ok(vec![bytes])
    }
}

fn parse_host_port(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let port = suffix.strip_prefix(':')?.parse::<u16>().ok()?;
        return (port != 0 && !host.is_empty()).then(|| (host.to_string(), port));
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    (port != 0).then(|| (host.to_string(), port))
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("Tailscale connection timed out"))
}

/// Tailscale outbound proxy.
pub struct TailscaleOutbound {
    tag: String,
    server: Option<(String, u16)>,
    mode: Mode,
}

enum Mode {
    Static(WireguardOutbound),
    Control(Arc<ControlOutbound>),
}

impl TailscaleOutbound {
    /// Check the opt-in service list without creating a node or reading key files.
    pub fn validate_mesh_options(config: &OutboundConfig) -> Result<()> {
        mesh::services(config).map(drop)
    }

    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let services = mesh::services(&config)?;
        let peer_text = option(
            &config,
            &[
                "peer-public-key",
                "peerPublicKey",
                "public-key",
                "static-peer",
            ],
        );
        let has_control = option(
            &config,
            &[
                "control-url",
                "controlUrl",
                "control-server",
                "server-url",
                "serverUrl",
                "login-server",
            ],
        )
        .is_some()
            || option(
                &config,
                &[
                    "auth-key",
                    "authKey",
                    "authkey",
                    "preauth-key",
                    "preAuthKey",
                ],
            )
            .is_some();
        let peer_key = peer_text.and_then(|text| key::parse_public_key(text).ok());
        if !has_control && let Some(peer_key) = peer_key {
            return Self::static_mode(config, peer_key);
        }
        if !has_control
            && config.server.as_deref().is_none_or(|s| s.trim().is_empty())
            && option(&config, &["control-url", "controlUrl", "login-server"]).is_none()
        {
            return Err(Error::config(
                "Tailscale requires auth-key/control-url (official control plane or Headscale) or a static WireGuard peer (peer-public-key/private-key/server/port)",
            ));
        }
        if peer_text.is_some() && peer_key.is_none() && !has_control {
            return Err(Error::config("Invalid Tailscale peer-public-key"));
        }
        let control = ControlOutbound::new(config, services)?;
        let server = Some((control.endpoint.host.clone(), control.endpoint.port));
        let tag = control.tag.clone();
        Ok(Self {
            tag,
            server,
            mode: Mode::Control(Arc::new(control)),
        })
    }

    fn static_mode(config: OutboundConfig, peer_key: [u8; 32]) -> Result<Self> {
        let private_text = option(
            &config,
            &["private-key", "privateKey", "node-key", "nodeKey"],
        )
        .ok_or_else(|| Error::config("Tailscale static mode requires private-key"))?;
        let private_key = key::parse_private_key(private_text)
            .map_err(|_| Error::config("Invalid Tailscale static private key"))?;
        let mut server = config
            .server
            .clone()
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control));
        let mut port = config.port.filter(|p| *p != 0);
        if server.is_none() || port.is_none() {
            let endpoint = option(&config, &["endpoint", "static-peer"]).unwrap_or("");
            let (host, endpoint_port) = parse_host_port(endpoint).ok_or_else(|| {
                Error::config("Tailscale static mode requires server/port or endpoint")
            })?;
            server = Some(host);
            port = Some(endpoint_port);
        }
        let mut options = HashMap::new();
        let b64 = |bytes: &[u8; 32]| courierust::courierust_crypto::base64::encode(bytes);
        options.insert("private-key".to_string(), Value::from(b64(&private_key)));
        options.insert("public-key".to_string(), Value::from(b64(&peer_key)));
        if let Some(psk) = option(
            &config,
            &["preshared-key", "presharedKey", "pre-shared-key"],
        ) {
            let psk = key::parse_private_key(psk)
                .map_err(|_| Error::config("Invalid Tailscale preshared-key"))?;
            options.insert("preshared-key".to_string(), Value::from(b64(&psk)));
        }
        options.insert(
            "local-address".to_string(),
            Value::from(
                option(&config, &["local-address", "localAddress", "ip", "ipv6"])
                    .unwrap_or("100.64.0.2"),
            ),
        );
        if let Some(mtu) = option_u64(&config, &["mtu"]) {
            options.insert("mtu".to_string(), Value::from(mtu));
        }
        let mut adapted = config.clone();
        adapted.outbound_type = OutboundType::Wireguard;
        adapted.server = server;
        adapted.port = port;
        adapted.options = options;
        let inner = WireguardOutbound::new(adapted)?;
        let server = inner.server_addr();
        Ok(Self {
            tag: config.tag,
            server,
            mode: Mode::Static(inner),
        })
    }
}

struct ControlOutbound {
    tag: String,
    endpoint: ControlEndpoint,
    auth_key: Option<String>,
    hostname: String,
    backend_log_id: String,
    machine_private: [u8; 32],
    node_private: [u8; 32],
    disco_private: [u8; 32],
    node_public: [u8; 32],
    server_key_override: Option<[u8; 32]>,
    extra_roots: Vec<Vec<u8>>,
    advertise_exit_node: bool,
    mtu: usize,
    state_file: Option<PathBuf>,
    state_dirty: Mutex<bool>,
    link: Mutex<Option<Arc<ControlLink>>>,
    services: Arc<[Service]>,
    serving: Arc<AtomicBool>,
    supervisor: Mutex<Option<mesh::Supervisor>>,
}

impl ControlOutbound {
    fn endpoint(config: &OutboundConfig) -> Result<ControlEndpoint> {
        let raw_url = option(
            config,
            &[
                "control-url",
                "controlUrl",
                "control-server",
                "server-url",
                "serverUrl",
                "login-server",
            ],
        )
        .map(str::to_string)
        .or_else(|| {
            config
                .server
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .map(|server| {
                    if server.contains("://") {
                        server.clone()
                    } else if let Some(port) = config.port.filter(|p| *p != 0) {
                        format!("https://{server}:{port}")
                    } else {
                        format!("https://{server}")
                    }
                })
        })
        .unwrap_or_else(|| "https://controlplane.tailscale.com".to_string());
        ControlEndpoint::parse(&raw_url)
            .map_err(|e| Error::config(format!("Tailscale control URL: {e}")))
    }

    fn new(config: OutboundConfig, services: Vec<Service>) -> Result<Self> {
        let endpoint = Self::endpoint(&config)?;
        let auth_key = option_string(
            &config,
            &[
                "auth-key",
                "authKey",
                "authkey",
                "preauth-key",
                "preAuthKey",
            ],
        )
        .filter(|s| !s.is_empty() && !s.contains(char::is_control));
        let hostname = option_string(&config, &["hostname"])
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "corduit".to_string());
        if option(&config, &["local-address", "localAddress", "ip", "ipv6"]).is_some() {
            return Err(Error::config(
                "Tailscale control mode obtains its address from the control plane; \
                 local-address is only valid in static WireGuard mode",
            ));
        }
        let mut backend_log = [0u8; 16];
        getrandom::fill(&mut backend_log)
            .map_err(|_| Error::config("Tailscale randomness unavailable"))?;
        let backend_log_id = crate::crypto::codec::hex_encode(&backend_log);
        let state_file = option_string(&config, &["state", "state-file", "stateFile"])
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let mut machine_key: Option<[u8; 32]> = None;
        let mut node_key: Option<[u8; 32]> = None;
        let mut disco_key: Option<[u8; 32]> = None;
        if let Some(path) = &state_file
            && path.exists()
        {
            let text = std::fs::read_to_string(path)
                .map_err(|e| Error::config(format!("Tailscale state '{}': {e}", path.display())))?;
            let value: Value = nextjson::from_str(&text)
                .map_err(|e| Error::config(format!("Tailscale state JSON: {e}")))?;
            let parse_field = |name: &str| -> Result<Option<[u8; 32]>> {
                match value.get(name).and_then(Value::as_str) {
                    Some(text) => key::parse_private_key(text).map(Some).map_err(|_| {
                        Error::config(format!("Tailscale state field '{name}' invalid"))
                    }),
                    None => Ok(None),
                }
            };
            machine_key = parse_field("machine_key")?;
            node_key = parse_field("node_key")?;
            disco_key = parse_field("disco_key")?;
        }
        if let Some(text) = option(&config, &["machine-key", "machineKey"]) {
            machine_key = Some(
                key::parse_private_key(text)
                    .map_err(|_| Error::config("Invalid Tailscale machine-key"))?,
            );
        }
        if let Some(text) = option(
            &config,
            &["node-key", "nodeKey", "private-key", "privateKey"],
        ) {
            node_key = Some(
                key::parse_private_key(text)
                    .map_err(|_| Error::config("Invalid Tailscale node-key"))?,
            );
        }
        let dirty = machine_key.is_none() || node_key.is_none() || disco_key.is_none();
        let generate = || -> Result<[u8; 32]> {
            key::generate_private_key()
                .map_err(|_| Error::config("Tailscale key generation failed"))
        };
        let machine_private = match machine_key {
            Some(key) => key,
            None => generate()?,
        };
        let node_private = match node_key {
            Some(key) => key,
            None => generate()?,
        };
        let disco_private = match disco_key {
            Some(key) => key,
            None => generate()?,
        };
        let node_public = key::public_from_private(&node_private);
        let server_key_override = option(
            &config,
            &[
                "control-key",
                "controlKey",
                "server-public-key",
                "serverPublicKey",
            ],
        )
        .map(|text| {
            key::parse_public_key(text).map_err(|_| Error::config("Invalid Tailscale control-key"))
        })
        .transpose()?;
        let extra_roots = read_roots(&config)?;
        let advertise_exit_node =
            option_bool(&config, &["advertise-exit-node", "advertiseExitNode"]);
        let mtu = option_u64(&config, &["mtu"]).unwrap_or(1280) as usize;
        if !(576..=65472).contains(&mtu) {
            return Err(Error::config("Invalid Tailscale MTU"));
        }
        Ok(Self {
            tag: config.tag,
            endpoint,
            auth_key,
            hostname,
            backend_log_id,
            machine_private,
            node_private,
            disco_private,
            node_public,
            server_key_override,
            extra_roots,
            advertise_exit_node,
            mtu,
            state_file,
            state_dirty: Mutex::new(dirty),
            link: Mutex::new(None),
            services: services.into(),
            serving: Arc::new(AtomicBool::new(false)),
            supervisor: Mutex::new(None),
        })
    }

    fn persist_state(&self) -> Result<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let mut dirty = self.state_dirty.lock();
        if !*dirty && path.exists() {
            return Ok(());
        }
        let mut map = nextjson::Map::new();
        map.insert(
            "machine_key".to_string(),
            Value::from(key::format_private(&self.machine_private)),
        );
        map.insert(
            "node_key".to_string(),
            Value::from(key::format_private(&self.node_private)),
        );
        map.insert(
            "disco_key".to_string(),
            Value::from(key::format_private(&self.disco_private)),
        );
        let json = nextjson::to_string(&Value::Object(map))
            .map_err(|e| Error::config(format!("Tailscale state encode: {e}")))?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| {
                Error::config(format!(
                    "Tailscale state directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json.as_bytes()).map_err(|e| {
            Error::network(format!("Tailscale state write '{}': {e}", tmp.display()))
        })?;
        #[cfg(unix)]
        {
            let mut permissions = std::fs::metadata(&tmp)
                .map_err(|e| {
                    Error::network(format!("Tailscale state metadata '{}': {e}", tmp.display()))
                })?
                .permissions();
            permissions.set_mode(0o600);
            std::fs::set_permissions(&tmp, permissions).map_err(|e| {
                Error::network(format!(
                    "Tailscale state permissions '{}': {e}",
                    tmp.display()
                ))
            })?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            Error::network(format!("Tailscale state rename '{}': {e}", path.display()))
        })?;
        *dirty = false;
        Ok(())
    }

    fn hostinfo(&self) -> Value {
        control::hostinfo(
            &self.hostname,
            &self.backend_log_id,
            self.advertise_exit_node,
        )
    }

    fn destination(&self, target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
        let current = self
            .link
            .lock()
            .as_ref()
            .map(|link| link.runtime.netmap.lock().clone());
        let netmap = current.unwrap_or_default();
        let ip = match target {
            TargetAddr::Ip(addr) => addr.ip(),
            TargetAddr::Domain(host, port) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    ip
                } else if let Some(ip) = netmap.resolve_name(host) {
                    ip
                } else {
                    crate::common::socket::resolve_destination(host, *port, remaining(deadline)?)?
                        .into_iter()
                        .find_map(|addr| netmap.peer_for_ip(addr.ip()).map(|_| addr.ip()))
                        .ok_or_else(|| {
                            Error::network(format!(
                                "Tailscale target '{host}' is not in the tailnet"
                            ))
                        })?
                }
            }
        };
        let port = match target {
            TargetAddr::Ip(addr) => addr.port(),
            TargetAddr::Domain(_, port) => *port,
        };
        if port == 0 || !IpAddress::from(ip).is_unicast() || ip.is_loopback() {
            return Err(Error::network("Tailscale target is not a unicast address"));
        }
        if netmap.peer_for_ip(ip).is_none() {
            return Err(Error::network("Tailscale target has no tailnet route"));
        }
        Ok(SocketAddr::new(ip, port))
    }

    fn connected(&self, deadline: Instant, cancel: &CancellationToken) -> Result<Arc<ControlLink>> {
        let mut current = loop {
            if cancel.is_cancelled() {
                return Err(Error::network("Tailscale connection cancelled"));
            }
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        // A retained outbound cannot resurrect a retired mesh node, or dial
        // during the interval between preparation and profile activation.
        if !self.services.is_empty() && !self.serving.load(Ordering::Acquire) {
            return Err(Error::network("Tailscale mesh service is inactive"));
        }
        if let Some(link) = current.as_ref().filter(|link| link.reusable()) {
            return Ok(link.clone());
        }
        if let Some(old) = current.take() {
            old.stop();
        }
        self.persist_state()?;
        let network = courierust::courierust_net::outbound::generation();
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .map_err(|e| Error::network(format!("Tailscale UDP bind: {e}")))?;
        let udp_v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok();
        udp.set_read_timeout(Some(POLL))?;
        if let Some(udp_v6) = &udp_v6 {
            udp_v6.set_read_timeout(Some(POLL))?;
        }
        let local_port = udp
            .local_addr()
            .map_err(|e| Error::network(format!("Tailscale UDP address: {e}")))?
            .port();
        let local_port_v6 = udp_v6
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
            .map(|addr| addr.port());
        let endpoints: Vec<SocketAddr> = local_interface_ips(&self.endpoint)
            .into_iter()
            .filter_map(|ip| {
                let port = if ip.is_ipv4() {
                    Some(local_port)
                } else {
                    local_port_v6
                }?;
                Some(SocketAddr::new(ip, port))
            })
            .collect();
        if endpoints.is_empty() {
            tracing::debug!("Tailscale control endpoint has no local interface address");
        }
        let local_endpoints = endpoints.clone();
        let runtime = Arc::new(Runtime::new(
            network,
            (!self.services.is_empty()).then(|| self.serving.clone()),
        ));
        let control_config = ControlThreadConfig {
            endpoint: self.endpoint.clone(),
            auth_key: self.auth_key.clone(),
            hostinfo: self.hostinfo(),
            node_public: self.node_public,
            disco_private: self.disco_private,
            machine_private: self.machine_private,
            server_key_override: self.server_key_override,
            extra_roots: self.extra_roots.clone(),
            endpoints,
        };
        let control_runtime = runtime.clone();
        let control_dial = crate::common::socket::DialContext::current();
        let control_handle = std::thread::Builder::new()
            .name("corduit-tailscale-control".into())
            .spawn(move || {
                control_dial.scope(|| control_thread(control_config, control_runtime))
            })?;
        // Wait for the initial network map or a fatal control error.
        let netmap = loop {
            if let Some(message) = runtime.fatal.lock().clone() {
                runtime.stop();
                let _ = control_handle.join();
                return Err(Error::network(format!("Tailscale control: {message}")));
            }
            if cancel.is_cancelled() || !runtime.active() {
                runtime.stop();
                let _ = control_handle.join();
                return Err(Error::network("Tailscale connection cancelled"));
            }
            let mut guard = runtime.netmap.lock();
            if guard.self_node.is_some() {
                break guard.clone();
            }
            let left = match remaining(deadline) {
                Ok(left) => left,
                Err(error) => {
                    drop(guard);
                    runtime.stop();
                    let _ = control_handle.join();
                    return Err(error);
                }
            };
            runtime
                .changed
                .wait_for(&mut guard, left.min(Duration::from_millis(100)));
        };
        let self_node = netmap
            .self_node
            .as_ref()
            .ok_or_else(|| Error::network("Tailscale map has no node"))?;
        let mut links: Vec<Arc<IpLink>> = Vec::new();
        let mut v4 = None;
        let mut v6 = None;
        for prefix in &self_node.addresses {
            match prefix.addr {
                IpAddr::V4(ip) if v4.is_none() && !ip.is_loopback() && !ip.is_unspecified() => {
                    let link = Arc::new(IpLink::new(IpAddr::V4(ip), self.mtu, network));
                    v4 = Some(link.clone());
                    links.push(link);
                }
                IpAddr::V6(ip)
                    if v6.is_none()
                        && !ip.is_loopback()
                        && !ip.is_unspecified()
                        && self.mtu >= 1280 =>
                {
                    let link = Arc::new(IpLink::new(IpAddr::V6(ip), self.mtu, network));
                    v6 = Some(link.clone());
                    links.push(link);
                }
                _ => {}
            }
        }
        if links.is_empty() {
            runtime.stop();
            let _ = control_handle.join();
            return Err(Error::network(
                "Tailscale node has no usable IPv4/IPv6 tailnet address",
            ));
        }
        *runtime.links.lock() = links;
        let link = Arc::new(ControlLink {
            runtime: runtime.clone(),
            v4: v4.clone(),
            v6: v6.clone(),
            handles: Mutex::new(Vec::new()),
        });
        let driver_runtime = runtime.clone();
        let driver_keys = DriverKeys {
            node_private: self.node_private,
            node_public: self.node_public,
            disco_private: self.disco_private,
            disco_public: key::public_from_private(&self.disco_private),
            local_endpoints,
            extra_roots: self.extra_roots.clone(),
            mtu: self.mtu,
            services: self.services.clone(),
        };
        let driver_dial = crate::common::socket::DialContext::current();
        // Reserve service ports before publishing the link to outbound callers.
        let driver = DataDriver::new(driver_runtime.clone(), v4, v6, udp, udp_v6, driver_keys);
        let driver_handle = match std::thread::Builder::new()
            .name("corduit-tailscale".into())
            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
            .spawn(move || {
                if let Err(err) = driver_dial.scope(|| driver.run()) {
                    tracing::debug!(%err, "Tailscale driver stopped");
                }
                driver_runtime.stop();
            }) {
            Ok(handle) => handle,
            Err(error) => {
                runtime.stop();
                let _ = control_handle.join();
                return Err(error.into());
            }
        };
        {
            let mut handles = link.handles.lock();
            handles.push(control_handle);
            handles.push(driver_handle);
        }
        *current = Some(link.clone());
        Ok(link)
    }
}

fn local_interface_ips(endpoint: &ControlEndpoint) -> Vec<IpAddr> {
    let timeout = Duration::from_secs(2);
    let Ok(addrs) = crate::common::socket::resolve_host(&endpoint.host, endpoint.port, timeout)
    else {
        return Vec::new();
    };
    let mut local = Vec::new();
    for target in addrs {
        let probe = if target.is_ipv4() {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        };
        let Ok(probe) = probe else {
            continue;
        };
        if probe.connect(target).is_err() {
            continue;
        }
        let Ok(ip) = probe.local_addr().map(|addr| addr.ip()) else {
            continue;
        };
        if !ip.is_unspecified() && !local.contains(&ip) {
            local.push(ip);
        }
    }
    local
}

struct Runtime {
    netmap: Mutex<Netmap>,
    policy: Option<Mutex<Policy>>,
    serving: Option<Arc<AtomicBool>>,
    cancel_control: Option<CancellationToken>,
    generation: AtomicU64,
    changed: Condvar,
    stopped: AtomicBool,
    network: u64,
    links: Mutex<Vec<Arc<IpLink>>>,
    fatal: Mutex<Option<String>>,
}

impl Runtime {
    fn new(network: u64, serving: Option<Arc<AtomicBool>>) -> Self {
        Self {
            netmap: Mutex::new(Netmap::default()),
            policy: serving.as_ref().map(|_| Mutex::default()),
            cancel_control: serving.as_ref().map(|_| CancellationToken::new()),
            serving,
            generation: AtomicU64::new(0),
            changed: Condvar::new(),
            stopped: AtomicBool::new(false),
            network,
            links: Mutex::new(Vec::new()),
            fatal: Mutex::new(None),
        }
    }

    fn active(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && self
                .serving
                .as_ref()
                .is_none_or(|flag| flag.load(Ordering::Acquire))
            && self.network == courierust::courierust_net::outbound::generation()
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(cancel) = &self.cancel_control {
            cancel.cancel();
        }
        for link in self.links.lock().iter() {
            link.stop();
        }
        self.changed.notify_all();
    }

    fn fail(&self, message: String) {
        *self.fatal.lock() = Some(message);
        self.stop();
    }
}

struct ControlThreadConfig {
    endpoint: ControlEndpoint,
    auth_key: Option<String>,
    hostinfo: Value,
    node_public: [u8; 32],
    disco_private: [u8; 32],
    machine_private: [u8; 32],
    server_key_override: Option<[u8; 32]>,
    extra_roots: Vec<Vec<u8>>,
    endpoints: Vec<SocketAddr>,
}

enum ControlFailure {
    Fatal(String),
    Retry(String),
}

fn run_control_session(
    config: &ControlThreadConfig,
    runtime: &Runtime,
) -> std::result::Result<(), ControlFailure> {
    let deadline = Instant::now() + CONTROL_ATTEMPT;
    let server_key = match config.server_key_override {
        Some(key) => key,
        None => control::fetch_key_with_cancel(
            &config.endpoint,
            &config.extra_roots,
            deadline,
            runtime.cancel_control.as_ref(),
        )
        .map_err(|e| ControlFailure::Retry(format!("fetch control key: {e}")))?,
    };
    let mut conn = ControlConnection::open_with_cancel(
        &config.endpoint,
        &config.machine_private,
        &server_key,
        &config.extra_roots,
        deadline,
        runtime.cancel_control.as_ref(),
    )
    .map_err(|e| ControlFailure::Retry(format!("control handshake: {e}")))?;
    conn.set_lb_node_key(&config.node_public);
    let register = control::build_register_request(
        &config.node_public,
        config.auth_key.as_deref(),
        config.hostinfo.clone(),
    );
    let register_body = nextjson::to_string(&register)
        .map_err(|e| ControlFailure::Retry(format!("register encode: {e}")))?;
    let response = match conn.register(register_body.as_bytes(), deadline) {
        Ok(response) => response,
        Err(crate::protocol::ProtocolError::Network(message)) if message.contains("HTTP 4") => {
            return Err(ControlFailure::Fatal(message));
        }
        Err(e) => return Err(ControlFailure::Retry(format!("register: {e}"))),
    };
    if let Err(message) = control::register_response_error(&response) {
        return Err(ControlFailure::Fatal(message));
    }
    if runtime.policy.is_some() {
        let authorized = std::str::from_utf8(&response)
            .ok()
            .and_then(|text| nextjson::from_str::<Value>(text).ok())
            .is_some_and(|body| {
                body.get("MachineAuthorized").and_then(Value::as_bool) == Some(true)
                    && body
                        .get("NodeKeyExpired")
                        .is_none_or(|v| v.as_bool() == Some(false))
            });
        if !authorized {
            return Err(ControlFailure::Fatal(
                "mesh registration not authorized".into(),
            ));
        }
    }
    let disco_public = key::public_from_private(&config.disco_private);
    let map_request = control::build_map_request(
        &config.node_public,
        &disco_public,
        config.hostinfo.clone(),
        &config.endpoints,
    );
    let map_body = nextjson::to_string(&map_request)
        .map_err(|e| ControlFailure::Retry(format!("map encode: {e}")))?;
    conn.start_map(map_body.as_bytes(), deadline)
        .map_err(|e| ControlFailure::Retry(format!("map start: {e}")))?;
    let mut last_map = Instant::now();
    let result = 'stream: loop {
        if !runtime.active() {
            break Ok(());
        }
        if runtime.policy.is_some() && last_map.elapsed() >= Duration::from_secs(120) {
            break Err(ControlFailure::Retry("mesh map stream timed out".into()));
        }
        match conn.poll_map() {
            Ok(frames) => {
                for frame in frames {
                    let value = std::str::from_utf8(&frame)
                        .ok()
                        .and_then(|text| nextjson::from_str::<Value>(text).ok());
                    let mut netmap = runtime.netmap.lock();
                    let Some(value) = value.filter(|v| netmap.apply(v).is_ok()) else {
                        if runtime.policy.is_some() {
                            break 'stream Err(ControlFailure::Retry("invalid mesh map".into()));
                        }
                        continue;
                    };
                    let mut policy = runtime.policy.as_ref().map(Mutex::lock);
                    if let Some(policy) = policy.as_mut()
                        && policy.apply(&value, &netmap, config.node_public).is_none()
                    {
                        break 'stream Err(ControlFailure::Retry(
                            "invalid mesh authorization map".into(),
                        ));
                    }
                    last_map = Instant::now();
                    runtime.generation.fetch_add(1, Ordering::AcqRel);
                    runtime.changed.notify_all();
                }
            }
            Err(e) => break Err(ControlFailure::Retry(format!("map stream: {e}"))),
        }
    };
    if runtime.policy.is_some() && result.is_err() {
        runtime.stop();
    }
    conn.close();
    result
}

fn control_thread(config: ControlThreadConfig, runtime: Arc<Runtime>) {
    let mut backoff = Duration::from_millis(250);
    while runtime.active() {
        match run_control_session(&config, &runtime) {
            Ok(()) => {
                if !runtime.active() {
                    break;
                }
                backoff = Duration::from_millis(250);
            }
            Err(ControlFailure::Fatal(message)) => {
                runtime.fail(message);
                return;
            }
            Err(ControlFailure::Retry(message)) => {
                if runtime.policy.is_some() {
                    // The mesh supervisor reconnects with an empty ACL and peer set.
                    runtime.fail(message);
                    return;
                }
                tracing::debug!(%message, "Tailscale control retry");
            }
        }
        let end = Instant::now() + backoff.min(Duration::from_secs(5));
        while Instant::now() < end && runtime.active() {
            std::thread::sleep(Duration::from_millis(25));
        }
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

struct ControlLink {
    runtime: Arc<Runtime>,
    v4: Option<Arc<IpLink>>,
    v6: Option<Arc<IpLink>>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl ControlLink {
    fn reusable(&self) -> bool {
        self.runtime.active()
            && self.v4.as_ref().is_none_or(|link| link.active())
            && self.v6.as_ref().is_none_or(|link| link.active())
    }

    fn stop(&self) {
        self.runtime.stop();
        let handles: Vec<JoinHandle<()>> = self.handles.lock().drain(..).collect();
        for handle in handles {
            let _ = handle.join();
        }
    }

    fn link_for(&self, ip: IpAddr) -> Result<Arc<IpLink>> {
        let link = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        link.clone()
            .filter(|link| link.active())
            .ok_or_else(|| Error::network("Tailscale tunnel has no address for the target family"))
    }

    fn tcp(
        &self,
        remote: SocketAddr,
        deadline: Instant,
        token: &CancellationToken,
        io_deadline: Option<Instant>,
    ) -> Result<stack::Channel> {
        self.link_for(remote.ip())?
            .tcp(remote, deadline, token, io_deadline)
    }

    fn exchange(&self, remote: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.link_for(remote.ip())?.exchange(remote, data)
    }

    fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        remote: SocketAddr,
    ) -> Result<()> {
        self.link_for(remote.ip())?
            .submit(target, data, sink, || Ok(remote))
    }
}

struct DriverKeys {
    node_private: [u8; 32],
    node_public: [u8; 32],
    disco_private: [u8; 32],
    disco_public: [u8; 32],
    local_endpoints: Vec<SocketAddr>,
    extra_roots: Vec<Vec<u8>>,
    mtu: usize,
    services: Arc<[Service]>,
}

struct PeerState {
    info: Peer,
    tunnel: WireGuardTunnel,
    flight: HandshakeFlight,
    direct: Option<SocketAddr>,
    direct_index: usize,
    use_derp: bool,
    next_handshake: Instant,
    attempts: u32,
    pending: VecDeque<Vec<u8>>,
    pending_bytes: usize,
    previous: Option<Arc<WireguardSession>>,
    handshake_via_derp: bool,
    handshake_target: Option<SocketAddr>,
    disco_shared: Option<[u8; 32]>,
    next_disco: Instant,
}

struct DerpConn {
    region: i64,
    client: DerpClient,
}

struct DataDriver {
    runtime: Arc<Runtime>,
    v4: Option<Arc<IpLink>>,
    v6: Option<Arc<IpLink>>,
    udp: UdpSocket,
    keys: DriverKeys,
    peers: HashMap<[u8; 32], PeerState>,
    session_indices: HashMap<u32, [u8; 32]>,
    handshake_indices: HashMap<u32, [u8; 32]>,
    route_index: HashMap<[u8; 18], [u8; 32]>,
    seen_generation: Option<u64>,
    derp: Option<DerpConn>,
    derp_failed_at: Option<Instant>,
    udp_v6: Option<UdpSocket>,
    incoming_v4: Vec<Vec<u8>>,
    incoming_v6: Vec<Vec<u8>>,
    incoming_v4_bytes: usize,
    incoming_v6_bytes: usize,
    work_keys: Vec<[u8; 32]>,
    forwarder: Option<mesh::Forwarder>,
}

fn direct_endpoints(peer: &Peer) -> Vec<SocketAddr> {
    peer.endpoints
        .iter()
        .copied()
        .filter(|addr| {
            let usable = match addr.ip() {
                IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
                IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
            };
            addr.port() != 0 && usable
        })
        .collect()
}

impl DataDriver {
    fn new(
        runtime: Arc<Runtime>,
        v4: Option<Arc<IpLink>>,
        v6: Option<Arc<IpLink>>,
        udp: UdpSocket,
        udp_v6: Option<UdpSocket>,
        keys: DriverKeys,
    ) -> Self {
        let forwarder = runtime
            .policy
            .as_ref()
            .map(|_| mesh::Forwarder::new(&keys, &v4, &v6));
        Self {
            runtime,
            forwarder,
            v4,
            v6,
            udp,
            udp_v6,
            keys,
            peers: HashMap::new(),
            session_indices: HashMap::new(),
            handshake_indices: HashMap::new(),
            route_index: HashMap::new(),
            seen_generation: None,
            derp: None,
            derp_failed_at: None,
            incoming_v4: Vec::new(),
            incoming_v6: Vec::new(),
            incoming_v4_bytes: 0,
            incoming_v6_bytes: 0,
            work_keys: Vec::new(),
        }
    }

    fn run(mut self) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        while self.runtime.active() {
            self.sync_netmap();
            // Maintain the home DERP connection even when we have no
            // outbound traffic, so peers can initiate relayed connections.
            if self
                .derp
                .as_ref()
                .is_none_or(|conn| conn.client.is_closed())
            {
                self.ensure_derp();
            }
            self.poll_mesh();
            self.poll_stacks();
            self.service_timers();
            match self.udp.recv_from(&mut buf) {
                Ok((n, src)) => {
                    self.handle_datagram(&buf[..n], Some(src), None);
                }
                Err(e) if transient(&e) => {}
                Err(e) => return Err(Error::network(format!("Tailscale UDP read: {e}"))),
            }
            if let Some(udp_v6) = &self.udp_v6 {
                match udp_v6.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        self.handle_datagram(&buf[..n], Some(src), None);
                    }
                    Err(e) if transient(&e) => {}
                    Err(e) => return Err(Error::network(format!("Tailscale IPv6 UDP read: {e}"))),
                }
            }
            self.poll_derp();
        }
        Ok(())
    }

    fn sync_netmap(&mut self) {
        let generation = self.runtime.generation.load(Ordering::Acquire);
        if self.seen_generation == Some(generation) {
            return;
        }
        self.seen_generation = Some(generation);
        let netmap = self.runtime.netmap.lock().clone();
        self.route_index.clear();
        let mut routes = Vec::new();
        for peer in netmap.peers.values() {
            for prefix in &peer.allowed_ips {
                routes.push((*prefix, peer.key));
            }
        }
        routes.sort_by(|left, right| {
            right
                .0
                .bits
                .cmp(&left.0.bits)
                .then_with(|| left.1.cmp(&right.1))
        });
        for (prefix, key) in routes {
            self.route_index
                .entry(route_key(prefix.addr, prefix.bits))
                .or_insert(key);
        }
        let live: HashMap<[u8; 32], Peer> = netmap
            .peers
            .values()
            .map(|peer| (peer.key, peer.clone()))
            .collect();
        self.peers.retain(|key, _| live.contains_key(key));
        for (key, peer) in live {
            let endpoints = direct_endpoints(&peer);
            let disco_shared = peer.disco_key.and_then(|disco_key| {
                crate::protocol::tailscale::nacl_box::beforenm(&self.keys.disco_private, &disco_key)
                    .ok()
            });
            match self.peers.get_mut(&key) {
                Some(state) => {
                    if state.info.disco_key != peer.disco_key {
                        state.disco_shared = disco_shared;
                        state.next_disco = Instant::now();
                    }
                    if state.info.endpoints != peer.endpoints {
                        state.direct = endpoints.first().copied();
                        if state.direct.is_none() {
                            state.use_derp = true;
                        }
                    }
                    state.info = peer;
                }
                None => {
                    let direct = endpoints.first().copied();
                    let tunnel = WireGuardTunnel::new(
                        self.keys.node_private,
                        key,
                        None,
                        direct.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                    );
                    self.peers.insert(
                        key,
                        PeerState {
                            info: peer,
                            tunnel,
                            flight: HandshakeFlight::default(),
                            direct,
                            direct_index: 0,
                            use_derp: direct.is_none(),
                            next_handshake: Instant::now(),
                            attempts: 0,
                            pending: VecDeque::new(),
                            pending_bytes: 0,
                            previous: None,
                            handshake_via_derp: false,
                            handshake_target: direct,
                            disco_shared,
                            next_disco: Instant::now(),
                        },
                    );
                }
            }
        }
        self.session_indices.clear();
        self.handshake_indices.clear();
        for (key, peer) in &self.peers {
            if let Some(session) = &peer.tunnel.session {
                self.session_indices
                    .insert(session.transport_keys.send_index, *key);
            }
            if let Some(previous) = &peer.previous {
                self.session_indices
                    .insert(previous.transport_keys.send_index, *key);
            }
            if let Some(handshake) = &peer.tunnel.handshake_state {
                self.handshake_indices.insert(handshake.local_index, *key);
            }
        }
        if let Some(home) = netmap.home_region()
            && self
                .derp
                .as_ref()
                .is_some_and(|conn| conn.region != home.id)
        {
            self.derp = None;
        }
    }

    fn poll_stacks(&mut self) {
        let v4 = self.v4.clone();
        let v6 = self.v6.clone();
        let mut outgoing = Vec::new();
        if let Some(link) = &v4 {
            let (packets, deliveries) = {
                let mut stack = link.stack.lock();
                let incoming = std::mem::take(&mut self.incoming_v4);
                self.incoming_v4_bytes = 0;
                let (packets, deliveries, changed) = stack.poll(incoming);
                if changed {
                    link.changed.notify_all();
                }
                (packets, deliveries)
            };
            for reply in deliveries {
                reply.deliver();
            }
            outgoing.extend(packets);
        }
        if let Some(link) = &v6 {
            let (packets, deliveries) = {
                let mut stack = link.stack.lock();
                let incoming = std::mem::take(&mut self.incoming_v6);
                self.incoming_v6_bytes = 0;
                let (packets, deliveries, changed) = stack.poll(incoming);
                if changed {
                    link.changed.notify_all();
                }
                (packets, deliveries)
            };
            for reply in deliveries {
                reply.deliver();
            }
            outgoing.extend(packets);
        }
        for packet in outgoing {
            if packet.len() > self.keys.mtu {
                continue;
            }
            let Some(dst) = destination_ip(&packet) else {
                continue;
            };
            let Some(key) = self.route_for(dst) else {
                continue;
            };
            self.send_ip_packet(&key, packet);
        }
    }

    fn route_for(&self, address: IpAddr) -> Option<[u8; 32]> {
        let max = if address.is_ipv4() { 32u8 } else { 128u8 };
        for bits in (0..=max).rev() {
            if let Some(key) = self.route_index.get(&route_key(address, bits)) {
                return Some(*key);
            }
        }
        None
    }

    fn send_ip_packet(&mut self, key: &[u8; 32], packet: Vec<u8>) {
        let now = Instant::now();
        let mut action: Option<(bool, Option<SocketAddr>, Vec<u8>)> = None;
        let mut need_handshake = false;
        let mut drop_pending = false;
        {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            let session = peer
                .tunnel
                .session
                .clone()
                .filter(|session| !session.is_expired());
            if peer.tunnel.session.is_some() && session.is_none() {
                peer.tunnel.session = None;
            }
            if let Some(session) = session {
                let mut encrypted = packet;
                if session.encrypt_packet_in_place(&mut encrypted).is_ok() {
                    action = Some((peer.use_derp, peer.direct, encrypted));
                }
                if session.needs_rekey()
                    && peer.tunnel.handshake_state.is_none()
                    && now >= peer.next_handshake
                {
                    need_handshake = true;
                }
            } else {
                if peer.pending.len() < MAX_PENDING_PACKETS
                    && peer.pending_bytes + packet.len() <= MAX_PENDING_BYTES
                {
                    peer.pending_bytes += packet.len();
                    peer.pending.push_back(packet);
                } else {
                    drop_pending = true;
                }
                if peer.tunnel.handshake_state.is_none() || now >= peer.next_handshake {
                    need_handshake = true;
                }
            }
        }
        let _ = drop_pending;
        if let Some((via_derp, target, encrypted)) = action {
            self.send_message(key, via_derp, target, &encrypted);
        }
        if need_handshake {
            self.start_handshake(key, now);
        }
    }

    fn start_handshake(&mut self, key: &[u8; 32], now: Instant) {
        let has_home_derp = self.runtime.netmap.lock().home_region().is_some();
        let message = {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            let endpoints = direct_endpoints(&peer.info);
            let has_direct = !endpoints.is_empty();
            if peer.tunnel.handshake_state.is_none() {
                peer.next_handshake = now + HANDSHAKE_RETRY;
            } else {
                // Retry: alternate between direct and DERP when both exist.
                if peer.use_derp && has_direct {
                    peer.use_derp = false;
                } else if (!peer.use_derp && has_home_derp) || !has_direct {
                    peer.use_derp = true;
                }
                peer.next_handshake = now + HANDSHAKE_RETRY;
            }
            if !has_direct {
                peer.use_derp = true;
            }
            if !has_home_derp && !has_direct {
                return;
            }
            let target = if peer.use_derp {
                peer.direct
            } else {
                let index = if peer.tunnel.handshake_state.is_some() {
                    peer.direct_index.wrapping_add(1)
                } else {
                    peer.direct_index
                };
                peer.direct_index = index;
                let chosen = endpoints.get(index % endpoints.len()).copied();
                peer.direct = chosen;
                chosen
            };
            peer.attempts = peer.attempts.wrapping_add(1);
            let Ok(message) = peer.flight.begin(&mut peer.tunnel) else {
                return;
            };
            peer.handshake_via_derp = peer.use_derp;
            peer.handshake_target = target.or(peer.direct);
            (peer.use_derp, target.or(peer.direct), message)
        };
        if let Some(index) = self
            .peers
            .get(key)
            .and_then(|peer| peer.tunnel.handshake_state.as_ref())
            .map(|state| state.local_index)
        {
            self.handshake_indices.retain(|_, value| value != key);
            self.handshake_indices.insert(index, *key);
        }
        if message.0 {
            self.send_call_me_maybe(key);
        }
        self.send_message(key, message.0, message.1, &message.2);
    }

    fn send_call_me_maybe(&mut self, key: &[u8; 32]) {
        let Some((shared, endpoints)) = self.peers.get(key).and_then(|peer| {
            peer.disco_shared.zip(
                (!self.keys.local_endpoints.is_empty()).then(|| self.keys.local_endpoints.clone()),
            )
        }) else {
            return;
        };
        let Ok(packet) =
            disco::seal_call_me_maybe_precomputed(&shared, &self.keys.disco_public, &endpoints)
        else {
            return;
        };
        if self.ensure_derp()
            && let Some(conn) = self.derp.as_mut()
        {
            let _ = conn.client.send_packet(key, &packet);
        }
    }

    fn ensure_derp(&mut self) -> bool {
        if let Some(conn) = &self.derp
            && !conn.client.is_closed()
        {
            return true;
        }
        self.derp = None;
        if self
            .derp_failed_at
            .is_some_and(|at| at.elapsed() < DERP_RETRY)
        {
            return false;
        }
        let region = self.runtime.netmap.lock().home_region().cloned();
        let Some(region) = region else {
            self.derp_failed_at = Some(Instant::now());
            return false;
        };
        let nodes: Vec<_> = region
            .nodes
            .iter()
            .filter(|n| !n.stun_only)
            .cloned()
            .collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut last_error = None;
        for node in nodes {
            let left = match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left,
                _ => break,
            };
            match DerpClient::connect(
                &node,
                &self.keys.node_private,
                &self.keys.extra_roots,
                Instant::now() + left,
            ) {
                Ok(client) => {
                    tracing::debug!(region = region.id, node = %node.name, "Tailscale DERP connected");
                    self.derp = Some(DerpConn {
                        region: region.id,
                        client,
                    });
                    self.derp_failed_at = None;
                    return true;
                }
                Err(e) => last_error = Some(e),
            }
        }
        if let Some(e) = last_error {
            tracing::debug!(%e, "Tailscale DERP connect failed");
        }
        self.derp_failed_at = Some(Instant::now());
        false
    }

    fn send_message(
        &mut self,
        key: &[u8; 32],
        via_derp: bool,
        direct: Option<SocketAddr>,
        message: &[u8],
    ) -> bool {
        if via_derp
            && self.ensure_derp()
            && let Some(conn) = self.derp.as_mut()
            && conn.client.send_packet(key, message).is_ok()
        {
            return true;
        }
        if let Some(addr) = direct {
            let socket = if addr.is_ipv6() {
                self.udp_v6.as_ref()
            } else {
                Some(&self.udp)
            };
            if let Some(socket) = socket
                && socket.send_to(message, addr).is_ok()
            {
                return true;
            }
        }
        false
    }

    fn flush_pending(&mut self, key: &[u8; 32], via_derp: bool, target: Option<SocketAddr>) {
        let mut encrypted = Vec::new();
        {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            let Some(session) = peer.tunnel.session.clone() else {
                return;
            };
            let pending = std::mem::take(&mut peer.pending);
            peer.pending_bytes = 0;
            for mut packet in pending {
                if session.encrypt_packet_in_place(&mut packet).is_ok() {
                    encrypted.push(packet);
                }
            }
        }
        for bytes in encrypted {
            self.send_message(key, via_derp, target, &bytes);
        }
    }

    fn poll_derp(&mut self) {
        let Some(mut conn) = self.derp.take() else {
            return;
        };
        let mut events = Vec::new();
        let mut failed = false;
        for _ in 0..16 {
            match conn.client.poll() {
                Ok(Some(event)) => events.push(event),
                Ok(None) => break,
                Err(e) => {
                    tracing::debug!(%e, "Tailscale DERP poll failed");
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            // Put the live connection back before dispatching events. Event
            // handlers may send a response through DERP, and must reuse this
            // authenticated connection instead of opening a second one that
            // would be overwritten below.
            self.derp = Some(conn);
        }
        let mut restart = false;
        for event in events {
            match event {
                DerpEvent::Packet { source, data } => {
                    self.handle_datagram(&data, None, Some(source));
                }
                DerpEvent::PeerGone { .. } => {}
                DerpEvent::Restarting => restart = true,
            }
        }
        if restart {
            self.derp = None;
        }
    }

    fn handle_datagram(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        derp_source: Option<[u8; 32]>,
    ) {
        if disco::looks_like(data) {
            self.handle_disco(data, src, derp_source);
            return;
        }
        if data.len() < 4 {
            return;
        }
        match data[0] {
            1 => self.handle_initiation(data, src, derp_source),
            2 => self.handle_response(data, src, derp_source),
            3 => self.handle_cookie(data),
            4 => self.handle_transport(data, src, derp_source),
            _ => {}
        }
    }

    fn handle_disco(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        derp_source: Option<[u8; 32]>,
    ) {
        let Some(sender) = disco::source(data) else {
            return;
        };
        let key = self
            .peers
            .iter()
            .find_map(|(key, peer)| (peer.info.disco_key == Some(sender)).then_some(*key));
        let Some(key) = key else {
            return;
        };
        let Some(shared) = self.peers.get(&key).and_then(|peer| peer.disco_shared) else {
            return;
        };
        let Ok(Some(message)) = disco::open_precomputed(&shared, data) else {
            return;
        };
        match message {
            disco::Message::Ping { txid, .. } => {
                let Some(observed) = src else {
                    return;
                };
                let Ok(reply) =
                    disco::seal_pong_precomputed(&shared, &self.keys.disco_public, txid, observed)
                else {
                    return;
                };
                if derp_source.is_some() {
                    self.send_message(&key, true, None, &reply);
                } else {
                    self.send_discovery_packet(observed, &reply);
                }
                if let Some(peer) = self.peers.get_mut(&key) {
                    peer.direct = Some(observed);
                    peer.use_derp = false;
                    peer.next_disco = Instant::now() + Duration::from_secs(5);
                }
            }
            disco::Message::Pong {
                source: observed, ..
            } => {
                let endpoint = src.unwrap_or(observed);
                if let Some(peer) = self.peers.get_mut(&key) {
                    peer.direct = Some(endpoint);
                    peer.use_derp = false;
                    peer.next_handshake = Instant::now();
                    peer.next_disco = Instant::now() + Duration::from_secs(5);
                }
            }
            disco::Message::CallMeMaybe { endpoints } => {
                self.send_discovery_probes(&shared, &endpoints);
            }
        }
    }

    fn send_discovery_packet(&self, endpoint: SocketAddr, packet: &[u8]) {
        let socket = if endpoint.is_ipv6() {
            self.udp_v6.as_ref()
        } else {
            Some(&self.udp)
        };
        if let Some(socket) = socket {
            let _ = socket.send_to(packet, endpoint);
        }
    }

    fn send_discovery_probes(&self, shared: &[u8; 32], endpoints: &[SocketAddr]) {
        let txid = crate::engine::random::bytes::<{ disco::PING_TXID_LEN }>();
        let Ok(packet) = disco::seal_ping_precomputed(
            shared,
            &self.keys.disco_public,
            txid,
            &self.keys.node_public,
        ) else {
            return;
        };
        for endpoint in endpoints {
            self.send_discovery_packet(*endpoint, &packet);
        }
    }

    fn handle_initiation(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        derp_source: Option<[u8; 32]>,
    ) {
        let Ok(init) = HandshakeInitiation::from_bytes(data) else {
            return;
        };
        let Ok(mut state) =
            HandshakeState::new_responder(self.keys.node_private, self.keys.node_public, None)
        else {
            return;
        };
        let Ok(remote) = state.process_initiation(&init) else {
            return;
        };
        if !self.peers.contains_key(&remote) {
            return;
        }
        let Ok((response, keys)) = state.create_response() else {
            return;
        };
        let via_derp = derp_source.is_some();
        let target = if via_derp { None } else { src };
        let session = Arc::new(WireguardSession::new(keys));
        {
            let Some(peer) = self.peers.get_mut(&remote) else {
                return;
            };
            peer.previous = peer.tunnel.session.replace(session);
            peer.tunnel.handshake_state = None;
            peer.use_derp = via_derp;
            if let Some(src) = src {
                peer.direct = Some(src);
            }
            peer.next_handshake = Instant::now() + HANDSHAKE_RETRY;
        }
        self.handshake_indices.retain(|_, key| key != &remote);
        self.session_indices.retain(|_, key| key != &remote);
        if let Some(peer) = self.peers.get(&remote) {
            if let Some(session) = &peer.tunnel.session {
                self.session_indices
                    .insert(session.transport_keys.send_index, remote);
            }
            if let Some(previous) = &peer.previous {
                self.session_indices
                    .insert(previous.transport_keys.send_index, remote);
            }
        }
        let _ = self.send_message(&remote, via_derp, target.or(src), &response.to_bytes());
        self.flush_pending(&remote, via_derp, target.or(src));
    }

    fn handle_response(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        derp_source: Option<[u8; 32]>,
    ) {
        if data.len() != 92 {
            return;
        }
        let receiver_index = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let key = self.handshake_indices.get(&receiver_index).copied();
        let Some(key) = key else {
            return;
        };
        let via_derp = derp_source.is_some();
        let (ok, current_index, previous_index) = {
            let Some(peer) = self.peers.get_mut(&key) else {
                return;
            };
            let previous_index = peer
                .tunnel
                .session
                .as_ref()
                .map(|session| session.transport_keys.send_index);
            let previous = peer.tunnel.session.clone();
            let result = peer.tunnel.process_handshake_response(data).is_ok();
            if result {
                peer.previous = previous;
                if via_derp {
                    peer.use_derp = true;
                } else if let Some(src) = src {
                    peer.use_derp = false;
                    peer.direct = Some(src);
                }
                peer.handshake_via_derp = via_derp;
                peer.next_handshake = Instant::now() + HANDSHAKE_RETRY;
            }
            let current_index = peer
                .tunnel
                .session
                .as_ref()
                .map(|session| session.transport_keys.send_index);
            (result, current_index, previous_index)
        };
        if !ok {
            return;
        }
        self.handshake_indices.remove(&receiver_index);
        self.session_indices.retain(|_, owner| owner != &key);
        if let Some(index) = current_index {
            self.session_indices.insert(index, key);
        }
        if let Some(index) = previous_index {
            self.session_indices.insert(index, key);
        }
        let target = if via_derp { None } else { src };
        if let Some(peer) = self.peers.get(&key)
            && let Some(session) = peer.tunnel.session.clone()
            && let Ok(keepalive) = session.create_keepalive()
        {
            let _ = self.send_message(&key, via_derp, target, &keepalive);
        }
        self.flush_pending(&key, via_derp, target);
    }

    fn handle_cookie(&mut self, data: &[u8]) {
        if data.len() != 64 {
            return;
        }
        let index = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let Some(key) = self.handshake_indices.get(&index).copied() else {
            return;
        };
        let retry = self.peers.get_mut(&key).and_then(|peer| {
            peer.flight
                .retry(&mut peer.tunnel, data)
                .ok()
                .flatten()
                .map(|retry| (retry, peer.handshake_via_derp, peer.handshake_target))
        });
        if let Some((retry, via_derp, target)) = retry {
            self.send_message(&key, via_derp, target, &retry);
        }
    }

    fn handle_transport(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        derp_source: Option<[u8; 32]>,
    ) {
        if data.len() < 32 {
            return;
        }
        let receiver_index = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let key = self.session_indices.get(&receiver_index).copied();
        let Some(key) = key else {
            return;
        };
        let plaintext = {
            let Some(peer) = self.peers.get_mut(&key) else {
                return;
            };
            let mut plain = None;
            if let Some(session) = peer.tunnel.session.as_ref() {
                plain = session.decrypt_packet(data).ok();
            }
            if plain.is_none()
                && let Some(session) = peer.previous.as_ref()
            {
                if session.is_expired() {
                    peer.previous = None;
                } else {
                    plain = session.decrypt_packet(data).ok();
                }
            }
            if plain.is_some() {
                if derp_source.is_some() {
                    peer.use_derp = true;
                } else if let Some(src) = src {
                    peer.use_derp = false;
                    peer.direct = Some(src);
                }
            }
            plain
        };
        let Some(plain) = plaintext else {
            return;
        };
        if plain.is_empty() || plain.len() > self.keys.mtu {
            return;
        }
        let Some(plain) = self.intercept(key, plain) else {
            return;
        };
        match plain[0] >> 4 {
            4 if self.v4.is_some()
                && self.incoming_v4.len() < MAX_INCOMING_PACKETS
                && self.incoming_v4_bytes + plain.len() <= MAX_INCOMING_BYTES =>
            {
                self.incoming_v4_bytes += plain.len();
                self.incoming_v4.push(plain);
            }
            6 if self.v6.is_some()
                && self.incoming_v6.len() < MAX_INCOMING_PACKETS
                && self.incoming_v6_bytes + plain.len() <= MAX_INCOMING_BYTES =>
            {
                self.incoming_v6_bytes += plain.len();
                self.incoming_v6.push(plain);
            }
            _ => {}
        }
    }

    fn service_timers(&mut self) {
        let now = Instant::now();
        self.work_keys.clear();
        self.work_keys.extend(self.peers.keys().copied());
        for index in 0..self.work_keys.len() {
            let key = self.work_keys[index];
            let discovery = self.peers.get(&key).and_then(|peer| {
                (now >= peer.next_disco)
                    .then(|| peer.disco_shared.zip(Some(direct_endpoints(&peer.info))))
                    .flatten()
            });
            if let Some((shared, endpoints)) = discovery {
                self.send_discovery_probes(&shared, &endpoints);
                if let Some(peer) = self.peers.get_mut(&key) {
                    peer.next_disco = now + Duration::from_secs(5);
                }
            }
            let action = {
                let Some(peer) = self.peers.get(&key) else {
                    continue;
                };
                if now < peer.next_handshake {
                    continue;
                }
                if peer.tunnel.handshake_state.is_some() {
                    true
                } else if let Some(session) = &peer.tunnel.session {
                    session.is_expired() || session.needs_rekey()
                } else {
                    !peer.pending.is_empty()
                }
            };
            if action {
                self.start_handshake(&key, now);
            }
        }
    }
}

fn route_key(address: IpAddr, bits: u8) -> [u8; 18] {
    let mut key = [0u8; 18];
    match address {
        IpAddr::V4(address) => {
            key[0] = 4;
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits as u32)
            };
            key[13..17].copy_from_slice(&(u32::from(address) & mask).to_be_bytes());
        }
        IpAddr::V6(address) => {
            key[0] = 6;
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits as u32)
            };
            key[1..17].copy_from_slice(&(u128::from(address) & mask).to_be_bytes());
        }
    }
    key[17] = bits;
    key
}

fn destination_ip(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

impl Drop for TailscaleOutbound {
    fn drop(&mut self) {
        if let Mode::Control(control) = &self.mode {
            control.stop_inbound();
        }
    }
}

impl Drop for ControlOutbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl super::ManagedService for TailscaleOutbound {
    fn prepare_service(
        &self,
        dial: crate::common::socket::DialContext,
        ready: Arc<AtomicBool>,
    ) -> Result<()> {
        match &self.mode {
            Mode::Control(control) => control.start_inbound(dial, ready),
            Mode::Static(_) => Ok(()),
        }
    }
}

impl OutboundProxy for TailscaleOutbound {
    fn connect(&self) -> Result<()> {
        match &self.mode {
            Mode::Static(inner) => inner.connect(),
            Mode::Control(control) => control
                .connected(Instant::now() + SETUP, &CancellationToken::new())
                .map(drop),
        }
    }

    fn disconnect(&self) -> Result<()> {
        match &self.mode {
            Mode::Static(inner) => inner.disconnect(),
            Mode::Control(control) => {
                control.stop_inbound();
                Ok(())
            }
        }
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        self.server.clone()
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        match &self.mode {
            Mode::Static(inner) => inner.relay_udp_packet(target, data),
            Mode::Control(control) => {
                let deadline = Instant::now() + SETUP;
                let link = control.connected(deadline, &CancellationToken::new())?;
                let remote = control.destination(target, deadline)?;
                link.exchange(remote, data)
            }
        }
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        match &self.mode {
            Mode::Static(inner) => inner.udp_submit(target, data, sink),
            Mode::Control(control) => {
                let deadline = Instant::now() + SETUP;
                let link = control.connected(deadline, &CancellationToken::new())?;
                let remote = control.destination(target, deadline)?;
                link.submit(target, data, sink, remote)
            }
        }
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        match &self.mode {
            Mode::Static(inner) => inner.test_http_latency(url, timeout),
            Mode::Control(control) => {
                let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
                let deadline = Instant::now() + probe.remaining()?;
                let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
                let token = CancellationToken::new();
                let link = control.connected(deadline, &token)?;
                let remote = control.destination(&target, deadline)?;
                let stream = link.tcp(remote, deadline, &token, Some(deadline))?;
                probe.finish_stream(Box::new(stream))
            }
        }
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
        match &self.mode {
            Mode::Static(inner) => inner.relay_tcp_with_connection(inbound, target, connection),
            Mode::Control(control) => {
                let deadline = Instant::now() + SETUP;
                let token = cancellation_for(connection.as_ref());
                let link = control.connected(deadline, &token)?;
                let peer = control.destination(&target, deadline)?;
                let stream = link.tcp(peer, deadline, &token, None)?;
                if let Some(tracked) = &connection {
                    tracked.set_destination_ip(Some(peer.ip().to_string()));
                }
                relay_streams!(inbound, stream, connection)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    mod mesh_tests;
    use super::*;
    use crate::protocol::tailscale::mock::MockControl;
    use crate::protocol::wireguard::{HandshakeInitiation, HandshakeState, generate_keypair};
    use std::sync::atomic::AtomicBool;

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let [last] = remainder {
            sum += (*last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_udp_reply(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src_ip);
        pseudo.extend_from_slice(&dst_ip);
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let csum = checksum(&pseudo);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        let total = 20 + udp.len();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let ip_sum = checksum(&ip);
        ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        ip.extend_from_slice(&udp);
        ip
    }

    type ParsedUdp = ([u8; 4], [u8; 4], u16, u16, Vec<u8>);

    fn parse_udp(packet: &[u8]) -> Option<ParsedUdp> {
        if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
            return None;
        }
        let ihl = (packet[0] & 0x0f) as usize * 4;
        if packet.len() < ihl + 8 {
            return None;
        }
        let mut src = [0u8; 4];
        src.copy_from_slice(&packet[12..16]);
        let mut dst = [0u8; 4];
        dst.copy_from_slice(&packet[16..20]);
        let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
        let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
        let len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
        if len < 8 || ihl + len > packet.len() {
            return None;
        }
        Some((
            src,
            dst,
            src_port,
            dst_port,
            packet[ihl + 8..ihl + len].to_vec(),
        ))
    }

    type ParsedUdp6 = ([u8; 16], [u8; 16], u16, u16, Vec<u8>);

    fn build_udp_reply_v6(
        src_ip: [u8; 16],
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        let mut pseudo = Vec::with_capacity(40 + udp_len);
        pseudo.extend_from_slice(&src_ip);
        pseudo.extend_from_slice(&dst_ip);
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&udp);
        let csum = checksum(&pseudo);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        ip[6] = 17;
        ip[7] = 64;
        ip[8..24].copy_from_slice(&src_ip);
        ip[24..40].copy_from_slice(&dst_ip);
        ip.extend_from_slice(&udp);
        ip
    }

    fn parse_udp_v6(packet: &[u8]) -> Option<ParsedUdp6> {
        if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 17 {
            return None;
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        if payload_len < 8 || 40 + payload_len > packet.len() {
            return None;
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&packet[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&packet[24..40]);
        let src_port = u16::from_be_bytes([packet[40], packet[41]]);
        let dst_port = u16::from_be_bytes([packet[42], packet[43]]);
        let len = u16::from_be_bytes([packet[44], packet[45]]) as usize;
        if len < 8 || len > payload_len {
            return None;
        }
        Some((src, dst, src_port, dst_port, packet[48..40 + len].to_vec()))
    }

    #[test]
    fn control_plane_and_wireguard_data_path_with_mock_peer() {
        let (peer_priv, peer_pub) = generate_keypair().unwrap();
        let peer_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        peer_socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let peer_thread = std::thread::spawn(move || {
            let mut session: Option<WireguardSession> = None;
            let mut buf = vec![0u8; 65536];
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((n, src)) = peer_socket.recv_from(&mut buf) else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                if packet.len() == 148 && packet[0] == 1 {
                    let Ok(init) = HandshakeInitiation::from_bytes(&packet) else {
                        continue;
                    };
                    let Ok(mut state) = HandshakeState::new_responder(peer_priv, peer_pub, None)
                    else {
                        continue;
                    };
                    if state.process_initiation(&init).is_err() {
                        continue;
                    }
                    let Ok((response, keys)) = state.create_response() else {
                        continue;
                    };
                    session = Some(WireguardSession::new(keys));
                    let _ = peer_socket.send_to(&response.to_bytes(), src);
                } else if packet.len() >= 32 && packet[0] == 4 {
                    let Some(session) = session.as_ref() else {
                        continue;
                    };
                    let Ok(plain) = session.decrypt_packet(&packet) else {
                        continue;
                    };
                    let Some((src_ip, dst_ip, src_port, dst_port, payload)) = parse_udp(&plain)
                    else {
                        continue;
                    };
                    if src_ip != [100, 64, 0, 1] || dst_ip != [100, 64, 0, 2] {
                        continue;
                    }
                    let _ = tx.send(payload.clone());
                    if payload == b"ping" {
                        let reply = build_udp_reply(
                            [100, 64, 0, 2],
                            [100, 64, 0, 1],
                            dst_port,
                            src_port,
                            b"pong",
                        );
                        if let Ok(encrypted) = session.encrypt_packet(&reply) {
                            let _ = peer_socket.send_to(&encrypted, src);
                        }
                    }
                }
            }
        });
        let selector = |peer_key: [u8; 32], endpoint: SocketAddr| {
            format!(
                r#"{{
                    "Node": {{"ID": 1, "StableID": "self", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["100.64.0.1/32"]}},
                    "Peers": [{{"ID": 7, "Name": "peer.tail.ts.net.", "Key": "{}", "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"], "Endpoints": ["{}"]}}]
                }}"#,
                key::format_node_public(&peer_key),
                endpoint
            )
        };
        let mock = MockControl::spawn(Some(selector(peer_pub, peer_addr)));
        let mut options = HashMap::new();
        options.insert("control-url".to_string(), Value::from(mock.url.clone()));
        options.insert("auth-key".to_string(), Value::from("tskey-auth-test"));
        options.insert("hostname".to_string(), Value::from("corduit-test"));
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "TS".to_string(),
            server: None,
            port: None,
            options,
        };
        let outbound = TailscaleOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("100.64.0.2".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), b"ping");
        outbound.disconnect().unwrap();
        stop.store(true, Ordering::Release);
        let _ = peer_thread.join();
    }

    #[test]
    fn control_plane_and_ipv6_wireguard_data_path_with_mock_peer() {
        let (peer_priv, peer_pub) = generate_keypair().unwrap();
        let peer_socket = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        peer_socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peer_addr = peer_socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let peer_thread = std::thread::spawn(move || {
            let mut session: Option<WireguardSession> = None;
            let mut buf = vec![0u8; 65536];
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((n, src)) = peer_socket.recv_from(&mut buf) else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                if packet.len() == 148 && packet[0] == 1 {
                    let Ok(init) = HandshakeInitiation::from_bytes(&packet) else {
                        continue;
                    };
                    let Ok(mut state) = HandshakeState::new_responder(peer_priv, peer_pub, None)
                    else {
                        continue;
                    };
                    if state.process_initiation(&init).is_err() {
                        continue;
                    }
                    let Ok((response, keys)) = state.create_response() else {
                        continue;
                    };
                    session = Some(WireguardSession::new(keys));
                    let _ = peer_socket.send_to(&response.to_bytes(), src);
                } else if packet.len() >= 32 && packet[0] == 4 {
                    let Some(session) = session.as_ref() else {
                        continue;
                    };
                    let Ok(plain) = session.decrypt_packet(&packet) else {
                        continue;
                    };
                    let Some((src_ip, dst_ip, src_port, dst_port, payload)) = parse_udp_v6(&plain)
                    else {
                        continue;
                    };
                    if src_ip != Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1).octets()
                        || dst_ip != Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2).octets()
                    {
                        continue;
                    }
                    let _ = tx.send(payload.clone());
                    if payload == b"ping" {
                        let reply = build_udp_reply_v6(dst_ip, src_ip, dst_port, src_port, b"pong");
                        if let Ok(encrypted) = session.encrypt_packet(&reply) {
                            let _ = peer_socket.send_to(&encrypted, src);
                        }
                    }
                }
            }
        });
        let selector = |peer_key: [u8; 32], endpoint: SocketAddr| {
            format!(
                r#"{{
                    "Node": {{"ID": 1, "StableID": "self", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["fd7a:115c:a1e0::1/128"]}},
                    "Peers": [{{"ID": 7, "Name": "peer.tail.ts.net.", "Key": "{}", "Addresses": ["fd7a:115c:a1e0::2/128"], "AllowedIPs": ["fd7a:115c:a1e0::2/128"], "Endpoints": ["[{}]:{}"]}}]
                }}"#,
                key::format_node_public(&peer_key),
                endpoint.ip(),
                endpoint.port()
            )
        };
        let mock = MockControl::spawn(Some(selector(peer_pub, peer_addr)));
        let mut options = HashMap::new();
        options.insert("control-url".to_string(), Value::from(mock.url.clone()));
        options.insert("auth-key".to_string(), Value::from("tskey-auth-test"));
        options.insert("hostname".to_string(), Value::from("corduit-test-v6"));
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "TS-V6".to_string(),
            server: None,
            port: None,
            options,
        };
        let outbound = TailscaleOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("fd7a:115c:a1e0::2".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), b"ping");
        outbound.disconnect().unwrap();
        stop.store(true, Ordering::Release);
        let _ = peer_thread.join();
    }
}

#[cfg(test)]
mod derp_tests {
    use super::*;
    use crate::protocol::tailscale::derp::mock_derp::MockDerp;
    use crate::protocol::tailscale::mock::MockControl;
    use crate::protocol::wireguard::generate_keypair;

    #[test]
    fn control_plane_derp_fallback_relays_wireguard() {
        let (peer_priv, peer_pub) = generate_keypair().unwrap();
        let derp = MockDerp::spawn_wireguard_peer(peer_priv, peer_pub);
        let map = format!(
            r#"{{
                "Node": {{"ID": 1, "StableID": "self", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["100.64.0.1/32"], "HomeDERP": 1}},
                "DERPMap": {{"Regions": {{"1": {{"RegionID": 1, "Nodes": [{{"Name": "1a", "HostName": "localhost", "IPv4": "127.0.0.1", "DERPPort": {}, "STUNPort": -1, "STUNOnly": false}}]}}}}}},
                "Peers": [{{"ID": 7, "Name": "peer.tail.ts.net.", "Key": "{}", "Addresses": ["100.64.0.2/32"], "AllowedIPs": ["100.64.0.2/32"], "Endpoints": [], "HomeDERP": 1}}]
            }}"#,
            derp.node.derp_port,
            key::format_node_public(&peer_pub)
        );
        let mock = MockControl::spawn(Some(map));
        let mut options = HashMap::new();
        options.insert("control-url".to_string(), Value::from(mock.url.clone()));
        options.insert("auth-key".to_string(), Value::from("tskey-auth-test"));
        options.insert("hostname".to_string(), Value::from("corduit-test"));
        options.insert("ca-cert".to_string(), Value::from(derp.ca_pem.clone()));
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "TS".to_string(),
            server: None,
            port: None,
            options,
        };
        let outbound = TailscaleOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("100.64.0.2".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        outbound.disconnect().unwrap();
    }
}

#[cfg(test)]
mod static_tests {
    use super::*;
    use crate::protocol::wireguard::{HandshakeInitiation, HandshakeState, generate_keypair};
    use std::sync::atomic::AtomicBool;

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (chunks, remainder) = data.as_chunks::<2>();
        for chunk in chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let [last] = remainder {
            sum += (*last as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udp_reply(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut udp = Vec::with_capacity(udp_len);
        udp.extend_from_slice(&src_port.to_be_bytes());
        udp.extend_from_slice(&dst_port.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(payload);
        let mut pseudo = src_ip.to_vec();
        pseudo.extend_from_slice(&dst_ip);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let csum = checksum(&pseudo);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let s = checksum(&ip);
        ip[10..12].copy_from_slice(&s.to_be_bytes());
        ip.extend_from_slice(&udp);
        ip
    }

    #[test]
    fn static_peer_mode_uses_wireguard_outbound() {
        let (peer_priv, peer_pub) = generate_keypair().unwrap();
        let (client_priv, _) = generate_keypair().unwrap();
        let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peer_addr = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut session: Option<WireguardSession> = None;
            let mut buf = vec![0u8; 65536];
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((n, src)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                if packet.len() == 148 && packet[0] == 1 {
                    let Ok(init) = HandshakeInitiation::from_bytes(&packet) else {
                        continue;
                    };
                    let Ok(mut state) = HandshakeState::new_responder(peer_priv, peer_pub, None)
                    else {
                        continue;
                    };
                    if state.process_initiation(&init).is_err() {
                        continue;
                    }
                    let Ok((response, keys)) = state.create_response() else {
                        continue;
                    };
                    session = Some(WireguardSession::new(keys));
                    let _ = socket.send_to(&response.to_bytes(), src);
                } else if packet.len() >= 32 && packet[0] == 4 {
                    let Some(session) = session.as_ref() else {
                        continue;
                    };
                    let Ok(plain) = session.decrypt_packet(&packet) else {
                        continue;
                    };
                    if plain.len() < 28 || plain[9] != 17 {
                        continue;
                    }
                    let ihl = (plain[0] & 0x0f) as usize * 4;
                    let mut src_ip = [0u8; 4];
                    src_ip.copy_from_slice(&plain[12..16]);
                    let mut dst_ip = [0u8; 4];
                    dst_ip.copy_from_slice(&plain[16..20]);
                    let src_port = u16::from_be_bytes([plain[ihl], plain[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([plain[ihl + 2], plain[ihl + 3]]);
                    let len = u16::from_be_bytes([plain[ihl + 4], plain[ihl + 5]]) as usize;
                    if ihl + len > plain.len() {
                        continue;
                    }
                    if &plain[ihl + 8..ihl + len] == b"ping" {
                        let reply = udp_reply(dst_ip, src_ip, dst_port, src_port, b"pong");
                        if let Ok(enc) = session.encrypt_packet(&reply) {
                            let _ = socket.send_to(&enc, src);
                        }
                    }
                }
            }
        });
        let mut options = HashMap::new();
        options.insert(
            "private-key".to_string(),
            Value::from(crate::crypto::codec::hex_encode(&client_priv)),
        );
        options.insert(
            "peer-public-key".to_string(),
            Value::from(crate::crypto::codec::hex_encode(&peer_pub)),
        );
        options.insert("local-address".to_string(), Value::from("100.64.0.1"));
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "TS-STATIC".to_string(),
            server: Some("127.0.0.1".to_string()),
            port: Some(peer_addr.port()),
            options,
        };
        let outbound = TailscaleOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("100.64.0.2".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        outbound.disconnect().unwrap();
        stop.store(true, Ordering::Release);
        let _ = thread.join();
    }

    #[test]
    #[ignore = "requires CORDUIT_HEADSCALE_URL and CORDUIT_HEADSCALE_AUTHKEY"]
    fn control_plane_interop_with_headscale() {
        let url = std::env::var("CORDUIT_HEADSCALE_URL")
            .expect("set CORDUIT_HEADSCALE_URL to a running Headscale HTTP(S) URL");
        let auth_key = std::env::var("CORDUIT_HEADSCALE_AUTHKEY")
            .expect("set CORDUIT_HEADSCALE_AUTHKEY to a reusable preauth key");
        let state_path =
            std::env::temp_dir().join(format!("corduit-headscale-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_path);
        let mut options = HashMap::new();
        options.insert("control-url".to_string(), Value::from(url));
        options.insert("auth-key".to_string(), Value::from(auth_key));
        options.insert(
            "hostname".to_string(),
            Value::from("corduit-headscale-interop"),
        );
        options.insert(
            "state-file".to_string(),
            Value::from(state_path.to_string_lossy().to_string()),
        );
        if let Ok(ca_pem) = std::env::var("CORDUIT_HEADSCALE_CA_CERT") {
            options.insert("ca-cert".to_string(), Value::from(ca_pem));
        }
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "TS-HEADSCALE".to_string(),
            server: None,
            port: None,
            options,
        };
        let outbound = TailscaleOutbound::new(config.clone()).unwrap();
        let (node_public, machine_private) = match &outbound.mode {
            Mode::Control(control) => (control.node_public, control.machine_private),
            Mode::Static(_) => panic!("expected control mode"),
        };
        outbound.connect().unwrap();
        let link = match &outbound.mode {
            Mode::Control(control) => control.link.lock().clone().expect("Tailscale control link"),
            Mode::Static(_) => unreachable!(),
        };
        let netmap = link.runtime.netmap.lock().clone();
        let self_node = netmap.self_node.as_ref().expect("self node in netmap");
        assert!(
            self_node
                .addresses
                .iter()
                .any(|prefix| prefix.addr.is_ipv4()),
            "self node has no Tailscale IPv4 address: {:?}",
            self_node.addresses
        );
        outbound.disconnect().unwrap();
        assert!(state_path.exists(), "state file was not persisted");
        let reloaded = TailscaleOutbound::new(config).unwrap();
        match &reloaded.mode {
            Mode::Control(control) => {
                assert_eq!(control.node_public, node_public);
                assert_eq!(control.machine_private, machine_private);
            }
            Mode::Static(_) => panic!("expected control mode"),
        }
        let _ = std::fs::remove_file(&state_path);
    }

    #[test]
    #[ignore = "requires CORDUIT_HEADSCALE_URL, CORDUIT_HEADSCALE_AUTHKEY and CORDUIT_HEADSCALE_CA_CERT"]
    fn derp_relay_interop_with_headscale() {
        let url = std::env::var("CORDUIT_HEADSCALE_URL")
            .expect("set CORDUIT_HEADSCALE_URL to a running Headscale HTTPS URL");
        let auth_key = std::env::var("CORDUIT_HEADSCALE_AUTHKEY")
            .expect("set CORDUIT_HEADSCALE_AUTHKEY to a reusable preauth key");
        let ca_pem = std::env::var("CORDUIT_HEADSCALE_CA_CERT")
            .expect("set CORDUIT_HEADSCALE_CA_CERT to the Headscale CA PEM");
        let roots = courierust::courierust_tls::x509::parse_pem_certificates(&ca_pem)
            .expect("valid CORDUIT_HEADSCALE_CA_CERT");
        let make_config = |hostname: &str, state_path: &std::path::Path| {
            let mut options = HashMap::new();
            options.insert("control-url".to_string(), Value::from(url.clone()));
            options.insert("auth-key".to_string(), Value::from(auth_key.clone()));
            options.insert("hostname".to_string(), Value::from(hostname));
            options.insert("ca-cert".to_string(), Value::from(ca_pem.clone()));
            options.insert(
                "state-file".to_string(),
                Value::from(state_path.to_string_lossy().to_string()),
            );
            OutboundConfig {
                outbound_type: OutboundType::Tailscale,
                tag: format!("TS-{hostname}"),
                server: None,
                port: None,
                options,
            }
        };
        let state_a =
            std::env::temp_dir().join(format!("corduit-derp-a-{}.json", std::process::id()));
        let state_b =
            std::env::temp_dir().join(format!("corduit-derp-b-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_a);
        let _ = std::fs::remove_file(&state_b);
        let out_a = TailscaleOutbound::new(make_config("corduit-derp-a", &state_a)).unwrap();
        let out_b = TailscaleOutbound::new(make_config("corduit-derp-b", &state_b)).unwrap();
        let (node_pub_a, node_priv_a) = match &out_a.mode {
            Mode::Control(control) => (control.node_public, control.node_private),
            Mode::Static(_) => panic!("expected control mode"),
        };
        let (node_pub_b, node_priv_b) = match &out_b.mode {
            Mode::Control(control) => (control.node_public, control.node_private),
            Mode::Static(_) => panic!("expected control mode"),
        };
        out_a.connect().expect("register node A with Headscale");
        out_b.connect().expect("register node B with Headscale");
        let link_a = match &out_a.mode {
            Mode::Control(control) => control.link.lock().clone().expect("control link A"),
            Mode::Static(_) => unreachable!(),
        };
        let link_b = match &out_b.mode {
            Mode::Control(control) => control.link.lock().clone().expect("control link B"),
            Mode::Static(_) => unreachable!(),
        };
        // Wait until each node sees the other in its Tailscale netmap.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let a_sees_b = link_a
                .runtime
                .netmap
                .lock()
                .peers
                .values()
                .any(|peer| peer.key == node_pub_b);
            let b_sees_a = link_b
                .runtime
                .netmap
                .lock()
                .peers
                .values()
                .any(|peer| peer.key == node_pub_a);
            if a_sees_b && b_sees_a {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Headscale netmap did not propagate peers: a_sees_b={a_sees_b} b_sees_a={b_sees_a}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        // Full outbound data plane: node A relays UDP through the real
        // Headscale DERP to node B's inner IP stack, which echoes it.
        let b_ip = link_b
            .runtime
            .netmap
            .lock()
            .self_node
            .as_ref()
            .expect("node B self entry")
            .addresses
            .iter()
            .find(|prefix| prefix.addr.is_ipv4())
            .expect("node B IPv4 address")
            .addr;
        link_b
            .v4
            .as_ref()
            .expect("node B IPv4 link")
            .enable_udp_echo(9999)
            .expect("enable UDP echo on node B");
        let echo = b"corduit-real-derp-data-plane";
        let reply = out_a
            .relay_udp_packet(&TargetAddr::Ip(SocketAddr::new(b_ip, 9999)), echo)
            .expect("Tailscale UDP relay over real Headscale DERP");
        assert_eq!(reply, echo);
        let region = link_a
            .runtime
            .netmap
            .lock()
            .home_region()
            .cloned()
            .expect("Headscale embedded DERP region in netmap");
        let node = region
            .nodes
            .iter()
            .find(|node| !node.stun_only)
            .cloned()
            .expect("DERP node in region");
        let mut client_a = DerpClient::connect(
            &node,
            &node_priv_a,
            &roots,
            Instant::now() + Duration::from_secs(10),
        )
        .expect("DERP client A");
        let mut client_b = DerpClient::connect(
            &node,
            &node_priv_b,
            &roots,
            Instant::now() + Duration::from_secs(10),
        )
        .expect("DERP client B");
        let payload = b"corduit-headscale-derp-interop";
        client_a
            .send_packet(&node_pub_b, payload)
            .expect("send via real DERP");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match client_b.poll().expect("DERP poll B") {
                Some(DerpEvent::Packet { source, data }) => {
                    if source == node_pub_a && data == payload {
                        break;
                    }
                }
                Some(_) => {}
                None => {
                    assert!(Instant::now() < deadline, "DERP relay packet timed out");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
        client_a.close();
        client_b.close();
        out_a.disconnect().unwrap();
        out_b.disconnect().unwrap();
        let _ = std::fs::remove_file(&state_a);
        let _ = std::fs::remove_file(&state_b);
    }
}
