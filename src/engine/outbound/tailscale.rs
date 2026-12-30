//! Native Tailscale outbound.
//!
//! Supports the official control plane and Headscale (ts2021 Noise control
//! protocol + HTTP/2 register/map streaming, WireGuard data plane over direct
//! UDP with DERP relay fallback), a locally configured private roster and a
//! static WireGuard peer mode. Opt-in service forwarding requires an exact
//! authenticated host identity and a matching grant.

mod discovery;
mod mesh;
mod relay;
mod status;
pub use status::MeshStatus;

use super::ip_stack::inbound::Service;
use super::ip_stack::{self as stack, IpLink};
use super::wireguard::WireguardOutbound;
use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::transient;
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
#[cfg(test)]
use crate::engine::config::OutboundType;
use crate::engine::config::mesh_options::tailscale::{
    ControlOptions, MapSource, TailscaleOptions, port_mappings,
};
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::tailscale::control::{self, ControlConnection, ControlEndpoint};
use crate::protocol::tailscale::derp::{DerpClient, DerpEvent};
use crate::protocol::tailscale::disco;
use crate::protocol::tailscale::filter::Policy;
use crate::protocol::tailscale::key;
use crate::protocol::tailscale::map::{ControlMap, Peer};

#[cfg(test)]
use crate::protocol::tailscale::map::Netmap;
use crate::protocol::wireguard::{
    HandshakeFlight, HandshakeInitiation, HandshakeState, WireGuardTunnel, WireguardSession,
};
use nextjson::Value;
use parking_lot::{Condvar, Mutex};
use smoltcp::wire::IpAddress;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(25);
const HANDSHAKE_RETRY: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(5);
const CONTROL_ATTEMPT: Duration = Duration::from_secs(15);
const MAX_PENDING_PACKETS: usize = 64;
const MAX_PENDING_BYTES: usize = 256 * 1024;
const MAX_INCOMING_PACKETS: usize = 64;
const MAX_INCOMING_BYTES: usize = 256 * 1024;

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
    Static(Box<WireguardOutbound>),
    Control(Arc<ControlOutbound>),
}

impl TailscaleOutbound {
    /// Check the opt-in service list without creating a node or reading key files.
    pub fn validate_mesh_options(config: &OutboundConfig) -> Result<()> {
        port_mappings(config).map(drop)
    }

    pub fn new(config: OutboundConfig) -> Result<Self> {
        let (mode, server) = match TailscaleOptions::parse(&config)? {
            TailscaleOptions::Static(adapted) => {
                let inner = WireguardOutbound::new(adapted)?;
                let server = inner.server_addr();
                (Mode::Static(Box::new(inner)), server)
            }
            TailscaleOptions::Control(options) => {
                let control = ControlOutbound::new(config.tag.clone(), *options)?;
                let server = match &control.source {
                    MapSource::Managed(endpoint) => Some((endpoint.host.clone(), endpoint.port)),
                    MapSource::Private(_) => None,
                };
                (Mode::Control(Arc::new(control)), server)
            }
        };
        Ok(Self {
            tag: config.tag,
            server,
            mode,
        })
    }
}

struct ControlOutbound {
    tag: String,
    source: MapSource,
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
    fn new(tag: String, options: ControlOptions) -> Result<Self> {
        let ControlOptions {
            source,
            auth_key,
            hostname,
            state_file,
            machine_key,
            node_key,
            disco_key,
            server_key_override,
            extra_roots,
            advertise_exit_node,
            mtu,
            mappings,
        } = options;
        let mut backend_log = [0u8; 16];
        getrandom::fill(&mut backend_log)
            .map_err(|_| Error::config("Tailscale randomness unavailable"))?;
        let backend_log_id = crate::crypto::codec::hex_encode(&backend_log);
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
        let services = mappings
            .into_iter()
            .map(|mapping| Service {
                protocol: mapping.protocol,
                port: mapping.port,
                target: mapping.target,
            })
            .collect();
        Ok(Self {
            tag,
            source,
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
            services,
            serving: Arc::new(AtomicBool::new(false)),
            supervisor: Mutex::new(None),
        })
    }

    fn persist_state(&self) -> Result<()> {
        use std::io::Write;
        use zeroize::Zeroizing;

        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let mut dirty = self.state_dirty.lock();
        if !*dirty
            && path
                .try_exists()
                .map_err(|e| Error::network(format!("Tailscale state '{}': {e}", path.display())))?
        {
            return Ok(());
        }
        let machine = Zeroizing::new(key::format_private(&self.machine_private));
        let node = Zeroizing::new(key::format_private(&self.node_private));
        let disco = Zeroizing::new(key::format_private(&self.disco_private));
        // Only the fixed ASCII prefix and lowercase hex enter these fields.
        let json = Zeroizing::new(format!(
            r#"{{"machine_key":"{}","node_key":"{}","disco_key":"{}"}}"#,
            *machine, *node, *disco
        ));
        crate::engine::private_file::replace(path, |file| {
            file.write_all(json.as_bytes())?;
            file.sync_all()
        })
        .map_err(|e| Error::network(format!("Tailscale state write '{}': {e}", path.display())))?;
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
        let link = self
            .link
            .lock()
            .clone()
            .ok_or_else(|| Error::network("inactive mesh"))?;
        let roster = &link.runtime.netmap;
        let ip = match target {
            TargetAddr::Ip(addr) => addr.ip(),
            TargetAddr::Domain(host, port) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    ip
                } else if let Some(ip) = {
                    let map = roster.lock();
                    map.network.resolve_name(host)
                } {
                    ip
                } else if matches!(self.source, MapSource::Private(_)) {
                    return Err(Error::network("unknown private mesh device"));
                } else {
                    let addresses = crate::common::socket::resolve_destination(
                        host,
                        *port,
                        remaining(deadline)?,
                    )?;
                    let netmap = roster.lock();
                    addresses
                        .into_iter()
                        .find_map(|addr| netmap.network.peer_for_ip(addr.ip()).map(|_| addr.ip()))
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
        if roster.lock().network.peer_for_ip(ip).is_none() {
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
        let network = crate::common::socket::transport::begin_dial();
        let bind_port = match &self.source {
            MapSource::Private(mesh) => mesh.port,
            _ => 0,
        };
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, bind_port))
            .map_err(|e| Error::network(format!("Tailscale UDP bind: {e}")))?;
        let udp_v6 = (|| -> std::io::Result<UdpSocket> {
            let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
            socket.set_only_v6(true)?;
            socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), bind_port).into())?;
            Ok(socket.into())
        })()
        .ok();
        udp.set_nonblocking(true)?;
        if let Some(udp_v6) = &udp_v6 {
            udp_v6.set_nonblocking(true)?;
        }
        let local_port = udp
            .local_addr()
            .map_err(|e| Error::network(format!("Tailscale UDP address: {e}")))?
            .port();
        let local_port_v6 = udp_v6
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
            .map(|addr| addr.port());
        let interfaces = match &self.source {
            MapSource::Managed(endpoint) => local_interface_ips(endpoint),
            MapSource::Private(_) => Vec::new(),
        };
        let endpoints: Vec<SocketAddr> = interfaces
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
        let mut control_handle = match &self.source {
            MapSource::Private(mesh) => {
                if let Some(policy) = runtime.policy.as_ref() {
                    *policy.lock() = Policy::private(&mesh.map, &mesh.grants);
                }
                runtime.netmap.lock().network = mesh.map.clone();
                None
            }
            MapSource::Managed(endpoint) => {
                let control_config = ControlThreadConfig {
                    endpoint: endpoint.clone(),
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
                Some(
                    std::thread::Builder::new()
                        .name("corduit-tailscale-control".into())
                        .spawn(move || {
                            control_dial.scope(|| control_thread(control_config, control_runtime))
                        })?,
                )
            }
        };
        let stop_control = |handle: &mut Option<JoinHandle<()>>| {
            runtime.stop();
            if let Some(handle) = handle.take() {
                let _ = handle.join();
            }
        };
        // Wait for the initial network map or a fatal control error.
        let netmap = loop {
            if let Some(message) = runtime.fatal.lock().clone() {
                stop_control(&mut control_handle);
                return Err(Error::network(format!("Tailscale control: {message}")));
            }
            if cancel.is_cancelled() || !runtime.active() {
                stop_control(&mut control_handle);
                return Err(Error::network("Tailscale connection cancelled"));
            }
            let mut guard = runtime.netmap.lock();
            if let Some(node) = &guard.network.self_node {
                break node.clone();
            }
            let left = match remaining(deadline) {
                Ok(left) => left,
                Err(error) => {
                    drop(guard);
                    stop_control(&mut control_handle);
                    return Err(error);
                }
            };
            runtime
                .changed
                .wait_for(&mut guard, left.min(Duration::from_millis(100)));
        };
        let self_node = netmap;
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
            stop_control(&mut control_handle);
            return Err(Error::network(
                "Tailscale node has no usable IPv4/IPv6 tailnet address",
            ));
        }
        *runtime.links.lock() = links;
        let (query, requests) = if matches!(&self.source, MapSource::Private(_)) {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let link = Arc::new(ControlLink {
            query,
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
            extra_roots: self.extra_roots.clone().into(),
            mtu: self.mtu,
            services: self.services.clone(),
        };
        let driver_dial = crate::common::socket::DialContext::current();
        // Reserve service ports before publishing the link to outbound callers.
        let mut driver = DataDriver::new(driver_runtime.clone(), v4, v6, udp, udp_v6, driver_keys);
        driver.requests = requests;
        if let MapSource::Private(mesh) = &self.source {
            driver.derp.redundant_udp = mesh.redundant_udp;
            if let Some(options) = &mesh.turn {
                driver.turn = Some(Box::new(discovery::Turn::new(
                    options.server,
                    crate::nat::turn::Allocation::new(
                        &options.username,
                        &options.password,
                        &options.allowed,
                    )
                    .expect("validated TURN options"),
                )));
            } else {
                let mut discovery = discovery::Discovery::new(mesh, &self.node_private);
                if mesh.cloudflare_stun {
                    discovery.cloudflare(remaining(deadline)?.min(Duration::from_secs(2)));
                }
                driver.discovery = Some(Box::new(discovery));
            }
        }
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
                stop_control(&mut control_handle);
                return Err(error.into());
            }
        };
        {
            let mut handles = link.handles.lock();
            handles.extend(control_handle);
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
    netmap: Mutex<ControlMap>,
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
            netmap: Mutex::new(ControlMap::default()),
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

impl Drop for ControlThreadConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.auth_key.zeroize();
        self.disco_private.zeroize();
        self.machine_private.zeroize();
    }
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
                        && policy
                            .apply(&value, &netmap.network, config.node_public)
                            .is_none()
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
                    // Reconnect with an empty ACL and peer set.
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
    query: Option<std::sync::mpsc::SyncSender<status::Reply>>,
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
    extra_roots: Arc<[Vec<u8>]>,
    mtu: usize,
    services: Arc<[Service]>,
}

impl Drop for DriverKeys {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.node_private.zeroize();
        self.disco_private.zeroize();
    }
}

struct PeerState {
    info: Peer,
    tunnel: WireGuardTunnel,
    flight: HandshakeFlight,
    direct: Option<SocketAddr>,
    direct_index: usize,
    use_derp: bool,
    // A private peer can lose access to its configured home while our own
    // connection to that region stays healthy. Zero uses the configured home.
    relay_override: i64,
    // Local DERP connection that carried the last confirmed private handshake.
    relay_connection: u64,
    relay_region: i64,
    next_handshake: Instant,
    activity: relay::Activity,
    pending: VecDeque<(Instant, Vec<u8>)>,
    pending_bytes: usize,
    previous: Option<Arc<WireguardSession>>,
    // A responder cannot use a new keypair for sending until it receives
    // authenticated transport from the initiator (including an empty packet).
    unconfirmed: Option<Arc<WireguardSession>>,
    // A redundant UDP copy can beat the initiator's keepalive to us.
    unconfirmed_connection: u64,
    latest_initiation: Option<[u8; 12]>,
    handshake_region: Option<i64>,
    handshake_target: Option<SocketAddr>,
    disco_shared: Option<[u8; 32]>,
    disco_probe: Option<([u8; disco::PING_TXID_LEN], Instant)>,
    next_disco: Instant,
}

impl Drop for PeerState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.disco_shared.zeroize();
    }
}

struct DataDriver {
    requests: Option<std::sync::mpsc::Receiver<status::Reply>>,
    turn: Option<Box<discovery::Turn>>,
    discovery: Option<Box<discovery::Discovery>>,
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
    derp: relay::Relays,
    udp_v6: Option<UdpSocket>,
    incoming_v4: Vec<Vec<u8>>,
    incoming_v6: Vec<Vec<u8>>,
    incoming_v4_bytes: usize,
    incoming_v6_bytes: usize,
    timer_work: Vec<([u8; 32], bool)>,
    forwarder: Option<mesh::Forwarder>,
}

fn usable_endpoint(addr: &SocketAddr) -> bool {
    let usable = match addr.ip() {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    };
    addr.port() != 0 && usable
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
            discovery: None,
            requests: None,
            turn: None,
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
            derp: relay::Relays::default(),
            incoming_v4: Vec::new(),
            incoming_v6: Vec::new(),
            incoming_v4_bytes: 0,
            incoming_v6_bytes: 0,
            timer_work: Vec::new(),
        }
    }

    fn run(mut self) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        #[cfg(any(unix, windows))]
        let mut set = crate::common::readiness::PollSet::default();
        while self.runtime.active() {
            self.sync_netmap();
            // Maintain the home DERP connection even when we have no
            // outbound traffic, so peers can initiate relayed connections.
            self.derp.maintain(&self.runtime, &self.keys);
            self.discover();
            // Arm before draining both producer queues. A DERP datagram can
            // then reach either the service or client stack in this turn.
            for link in self.v4.iter().chain(&self.v6) {
                link.wake.arm_queue();
            }
            let more = self.poll_derp();
            self.poll_mesh();
            self.poll_stacks();
            self.service_timers();
            self.publish_status();
            let delay = if more { Duration::ZERO } else { POLL };
            #[cfg(any(unix, windows))]
            let ready = {
                set.clear();
                if let Some(mesh) = &self.forwarder {
                    mesh.watch(&mut set);
                }
                match crate::common::driver_wake::DriverWake::wait_datagrams(
                    &mut set,
                    &self.udp,
                    self.udp_v6.as_ref(),
                    [&self.v4, &self.v6].map(|link| link.as_ref().map(|l| &l.wake)),
                    delay,
                ) {
                    Ok(ready) => ready,
                    Err(e) if transient(&e) => continue,
                    Err(e) => return Err(e.into()),
                }
            };
            #[cfg(not(any(unix, windows)))]
            let ready = {
                std::thread::sleep(delay);
                [true, true]
            };
            for (ipv6, readable) in [false, true].into_iter().zip(ready) {
                if !readable {
                    continue;
                }
                for _ in 0..32 {
                    let socket = if ipv6 {
                        let Some(socket) = &self.udp_v6 else { break };
                        socket
                    } else {
                        &self.udp
                    };
                    match socket.recv_from(&mut buf) {
                        Ok((n, src)) => self.receive_udp(&buf[..n], src),
                        Err(e)
                            if transient(&e)
                                || matches!(
                                    e.kind(),
                                    std::io::ErrorKind::ConnectionReset
                                        | std::io::ErrorKind::ConnectionRefused
                                ) =>
                        {
                            break;
                        }
                        Err(e) => return Err(Error::network(format!("Tailscale UDP read: {e}"))),
                    }
                }
            }
        }
        self.release_turn();
        Ok(())
    }

    fn sync_netmap(&mut self) {
        let generation = self.runtime.generation.load(Ordering::Acquire);
        if self.seen_generation == Some(generation) {
            return;
        }
        self.seen_generation = Some(generation);
        let netmap = self.runtime.netmap.lock();
        self.derp.sync(&netmap, self.discovery.is_some());
        self.route_index.clear();
        let mut live = HashMap::with_capacity(netmap.network.peers.len());
        for peer in netmap.network.peers.values() {
            for prefix in &peer.allowed_ips {
                self.route_index
                    .entry(route_key(prefix.addr, prefix.bits))
                    .and_modify(|old| *old = (*old).min(peer.key))
                    .or_insert(peer.key);
            }
            live.insert(peer.key, peer.clone());
        }
        drop(netmap);
        self.peers.retain(|key, _| live.contains_key(key));
        for (key, mut peer) in live {
            peer.endpoints.retain(usable_endpoint);
            let endpoints = &peer.endpoints;
            let disco_shared = || {
                peer.disco_key.and_then(|disco_key| {
                    crate::protocol::tailscale::nacl_box::beforenm(
                        &self.keys.disco_private,
                        &disco_key,
                    )
                    .ok()
                })
            };
            match self.peers.get_mut(&key) {
                Some(state) => {
                    if state.info.disco_key != peer.disco_key {
                        zeroize::Zeroize::zeroize(&mut state.disco_shared);
                        state.disco_shared = disco_shared();
                        state.disco_probe = None;
                        state.next_disco = Instant::now();
                    }
                    if state.info.endpoints != peer.endpoints {
                        state.direct = endpoints.first().copied();
                        state.use_derp = state.direct.is_none();
                    }
                    state.relay_override = 0;
                    // A refreshed map cannot vouch for the peer's session.
                    // Preserve the pending reply deadline or departure marker.
                    state.info = peer;
                }
                None => {
                    let disco_shared = disco_shared();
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
                            relay_override: 0,
                            relay_connection: 0,
                            relay_region: 0,
                            next_handshake: Instant::now(),
                            activity: relay::Activity::Idle,
                            pending: VecDeque::new(),
                            pending_bytes: 0,
                            previous: None,
                            unconfirmed: None,
                            unconfirmed_connection: 0,
                            latest_initiation: None,
                            handshake_region: None,
                            handshake_target: direct,
                            disco_shared,
                            disco_probe: None,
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
            if let Some(next) = &peer.unconfirmed {
                self.session_indices
                    .insert(next.transport_keys.send_index, *key);
            }
            if let Some(handshake) = &peer.tunnel.handshake_state {
                self.handshake_indices.insert(handshake.local_index, *key);
            }
        }
    }

    fn poll_stacks(&mut self) {
        fn poll(
            link: Option<&IpLink>,
            incoming: &mut Vec<Vec<u8>>,
            bytes: &mut usize,
        ) -> Vec<Vec<u8>> {
            let Some(link) = link else { return Vec::new() };
            let (packets, deliveries) = {
                let mut stack = link.stack.lock();
                *bytes = 0;
                let (packets, deliveries, changed) = stack.poll(incoming.drain(..));
                if changed {
                    link.changed.notify_all();
                }
                (packets, deliveries)
            };
            for reply in deliveries {
                reply.deliver();
            }
            packets
        }
        let v4 = poll(
            self.v4.as_deref(),
            &mut self.incoming_v4,
            &mut self.incoming_v4_bytes,
        );
        let v6 = poll(
            self.v6.as_deref(),
            &mut self.incoming_v6,
            &mut self.incoming_v6_bytes,
        );
        for packet in v4.into_iter().chain(v6) {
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
        let duplicate = self.derp.protects_udp(&packet);
        let mut action: Option<(bool, Option<SocketAddr>, Vec<u8>)> = None;
        let mut need_handshake = false;
        {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            if let Some(expired) = peer.tunnel.session.take_if(|s| s.is_expired()) {
                self.session_indices
                    .remove(&expired.transport_keys.send_index);
            }
            // Keep old keys available to authenticate delayed packets. A
            // departed peer must complete a new handshake before we send.
            peer.activity.expire(now);
            let changed_path = self.derp.needs_handshake(peer);
            if let Some(session) = &peer.tunnel.session
                && !matches!(peer.activity, relay::Activity::Departed)
                && (!changed_path || (duplicate && self.derp.has_udp_path(peer)))
            {
                let mut encrypted = packet;
                if session.encrypt_packet_in_place(&mut encrypted).is_ok() {
                    action = Some((peer.use_derp, peer.direct, encrypted));
                }
                if (changed_path || session.needs_rekey())
                    && peer.tunnel.handshake_state.is_none()
                    && peer.unconfirmed.is_none()
                    && now >= peer.next_handshake
                {
                    need_handshake = true;
                }
            } else {
                if peer.pending.len() < MAX_PENDING_PACKETS
                    && peer.pending_bytes + packet.len() <= MAX_PENDING_BYTES
                {
                    peer.pending_bytes += packet.len();
                    peer.pending.push_back((now, packet));
                }
                if now >= peer.next_handshake
                    || (peer.tunnel.handshake_state.is_none() && peer.unconfirmed.is_none())
                {
                    need_handshake = true;
                }
            }
        }
        if let Some((via_derp, target, encrypted)) = action {
            if via_derp && duplicate {
                self.enqueue_redundant_udp(key, encrypted, None);
            } else {
                self.send_message(key, via_derp, target, encrypted);
            }
        }
        if need_handshake {
            self.start_handshake(key, now);
        }
    }

    fn start_handshake(&mut self, key: &[u8; 32], now: Instant) {
        if self.turn.as_ref().is_some_and(|turn| !turn.ready()) {
            return;
        }
        let message = {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            let has_home_derp = self.derp.route(peer).is_some();
            let has_direct = peer.direct.is_some() || !peer.info.endpoints.is_empty();
            if peer.tunnel.handshake_state.is_none() {
                peer.next_handshake = now + HANDSHAKE_RETRY;
            } else {
                // DERP does not send NotHere for ordinary WireGuard packets.
                // Advance on timeout unless another event already moved us.
                if peer
                    .handshake_region
                    .is_some_and(|id| id == self.derp.selected(peer))
                {
                    self.derp.advance_peer(peer);
                }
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
            let endpoints = &peer.info.endpoints;
            let target = if peer.use_derp
                || endpoints.is_empty()
                || (self.discovery.is_some()
                    && peer.direct.is_some()
                    && peer.tunnel.handshake_state.is_none())
            {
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
            let Ok(message) = peer.flight.begin(&mut peer.tunnel, 1) else {
                return;
            };
            peer.handshake_region = if peer.use_derp {
                self.derp.route(peer)
            } else {
                None
            };
            peer.handshake_target = target.or(peer.direct);
            (peer.use_derp, target.or(peer.direct), message)
        };
        self.index_handshake(key);
        if message.0 {
            self.send_call_me_maybe(key);
        }
        self.send_message(key, message.0, message.1, message.2);
    }

    fn index_handshake(&mut self, key: &[u8; 32]) {
        if let Some(index) = self
            .peers
            .get(key)
            .and_then(|peer| peer.tunnel.handshake_state.as_ref())
            .map(|state| state.local_index)
        {
            self.handshake_indices.retain(|_, value| value != key);
            self.handshake_indices.insert(index, *key);
        }
    }

    fn send_call_me_maybe(&mut self, key: &[u8; 32]) {
        let Some(shared) = self.peers.get(key).and_then(|peer| peer.disco_shared) else {
            return;
        };
        let endpoints = &self.keys.local_endpoints;
        if endpoints.is_empty() {
            return;
        }
        let Ok(packet) =
            disco::seal_call_me_maybe_precomputed(&shared, &self.keys.disco_public, endpoints)
        else {
            return;
        };
        self.enqueue_relay(key, packet, None);
    }

    fn send_message(
        &mut self,
        key: &[u8; 32],
        via_derp: bool,
        direct: Option<SocketAddr>,
        message: Vec<u8>,
    ) -> bool {
        if via_derp {
            return self.enqueue_relay(key, message, None);
        }
        let Some(addr) = direct else { return false };
        let sent = if let Some(turn) = &self.turn {
            if !self
                .peers
                .get(key)
                .is_some_and(|peer| peer.info.endpoints.contains(&addr))
            {
                return false;
            }
            let Some(packet) = turn.send(addr, &message) else {
                return false;
            };
            self.send_udp(turn.server, &packet)
        } else {
            self.send_udp(addr, &message)
        };
        if sent
            && (self.discovery.is_some() || self.turn.is_some())
            && message.len() > 32
            && message.starts_with(&[4, 0, 0, 0])
            && let Some(peer) = self.peers.get_mut(key)
        {
            peer.activity.sent(Instant::now());
        }
        sent
    }

    fn send_udp(&self, addr: SocketAddr, message: &[u8]) -> bool {
        let socket = if addr.is_ipv6() {
            self.udp_v6.as_ref()
        } else {
            Some(&self.udp)
        };
        socket.is_some_and(|socket| socket.send_to(message, addr).is_ok())
    }

    fn flush_pending(&mut self, key: &[u8; 32], via_derp: bool, target: Option<SocketAddr>) {
        let (pending, session) = {
            let Some(peer) = self.peers.get_mut(key) else {
                return;
            };
            if self.derp.needs_handshake(peer) {
                // Queued handshake responses may outlive their TLS connection.
                return;
            }
            let Some(session) = peer.tunnel.session.clone() else {
                return;
            };
            let pending = std::mem::take(&mut peer.pending);
            peer.pending_bytes = 0;
            (pending, session)
        };
        for (created, mut packet) in pending {
            if created.elapsed() > SETUP
                || destination_ip(&packet)
                    .and_then(|ip| self.route_for(ip))
                    .as_ref()
                    != Some(key)
            {
                continue;
            }
            let duplicate = via_derp && self.derp.protects_udp(&packet);
            if session.encrypt_packet_in_place(&mut packet).is_ok() {
                if duplicate {
                    self.enqueue_redundant_udp(key, packet, None);
                } else {
                    self.send_message(key, via_derp, target, packet);
                }
            }
        }
    }

    fn poll_derp(&mut self) -> bool {
        let mut more = false;
        for i in 0..self.derp.count() {
            for n in 1..=32 {
                let Some((region, connection, event)) = self.derp.event(i) else {
                    break;
                };
                more |= n == 32;
                match event {
                    DerpEvent::Packet { source, data } if self.peers.contains_key(&source) => {
                        self.handle_datagram(
                            &data,
                            None,
                            Some(relay::Source {
                                key: source,
                                region,
                                connection,
                            }),
                        );
                    }
                    DerpEvent::PeerGone { source } => {
                        if let Some(peer) = self.peers.get_mut(&source) {
                            self.derp.peer_gone(i, connection, peer);
                        }
                    }
                    _ => {}
                }
            }
        }
        more
    }

    fn handle_datagram(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) {
        if self.discovery.is_some() && self.discovery_packet(data, src, relay) {
            return;
        }
        let derp_source = relay.map(|from| from.key);
        if disco::looks_like(data) {
            self.handle_disco(data, src, derp_source);
            return;
        }
        if data.len() < 4 {
            return;
        }
        match data[0] {
            1 => self.handle_initiation(data, src, relay),
            2 => self.handle_response(data, src, relay),
            3 => self.handle_cookie(data, derp_source),
            4 => self.handle_transport(data, src, relay),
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
        if derp_source.is_some_and(|source| source != key) {
            return;
        }
        let Some(shared) = self.peers.get(&key).and_then(|peer| peer.disco_shared) else {
            return;
        };
        let Ok(Some(message)) = disco::open_precomputed(&shared, data) else {
            return;
        };
        match message {
            disco::Message::Ping { txid, node_key } => {
                if node_key.is_some_and(|id| id != key) {
                    return;
                }
                let Some(observed) = src else {
                    return;
                };
                let Ok(reply) =
                    disco::seal_pong_precomputed(&shared, &self.keys.disco_public, txid, observed)
                else {
                    return;
                };
                self.send_discovery_packet(observed, &reply);
                if self.peers.get(&key).is_some_and(|p| {
                    p.direct != Some(observed)
                        && p.disco_probe
                            .is_none_or(|(_, t)| t.elapsed() > Duration::from_secs(1))
                }) {
                    self.send_discovery_probes(key, &shared, Some(&[observed]));
                }
            }
            disco::Message::Pong { txid, .. } => {
                if let Some(endpoint) = src
                    && let Some(peer) = self.peers.get_mut(&key)
                    && peer
                        .disco_probe
                        .is_some_and(|(id, t)| id == txid && t.elapsed() < Duration::from_secs(5))
                {
                    peer.disco_probe = None;
                    peer.direct = Some(endpoint);
                    peer.use_derp = false;
                    peer.next_handshake = Instant::now();
                    peer.next_disco = Instant::now() + Duration::from_secs(5);
                }
            }
            disco::Message::CallMeMaybe { endpoints } => {
                if derp_source == Some(key) {
                    self.send_discovery_probes(key, &shared, Some(&endpoints));
                }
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

    fn send_discovery_probes(
        &mut self,
        key: [u8; 32],
        shared: &[u8; 32],
        endpoints: Option<&[SocketAddr]>,
    ) {
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        if endpoints.unwrap_or(&peer.info.endpoints).is_empty() {
            return;
        }
        let txid = crate::engine::random::bytes::<{ disco::PING_TXID_LEN }>();
        let Ok(packet) = disco::seal_ping_precomputed(
            shared,
            &self.keys.disco_public,
            txid,
            &self.keys.node_public,
        ) else {
            return;
        };
        peer.disco_probe = Some((txid, Instant::now()));
        let endpoints = endpoints.unwrap_or(&self.peers[&key].info.endpoints);
        for endpoint in endpoints.iter().filter(|e| usable_endpoint(e)).take(32) {
            self.send_discovery_packet(*endpoint, &packet);
        }
    }

    fn handle_initiation(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) {
        let Ok(init) = HandshakeInitiation::from_bytes(data) else {
            return;
        };
        let Ok(mut state) =
            HandshakeState::new_responder(self.keys.node_private, self.keys.node_public, None)
        else {
            return;
        };
        let Ok((remote, ts)) = state.process_initiation_with_timestamp(&init) else {
            return;
        };
        let Some(peer) = self.peers.get(&remote) else {
            return;
        };
        if peer.latest_initiation.is_some_and(|last| ts <= last)
            || relay.is_some_and(|from| from.key != remote)
            || !self.allowed_turn_source(&remote, src)
        {
            return;
        }
        // A private roster resolves simultaneous initiations by key order.
        // Managed peers can use a different handshake implementation.
        if (self.discovery.is_some() || self.turn.is_some())
            && peer.tunnel.handshake_state.is_some()
            && self.keys.node_public > remote
        {
            return;
        }
        let Ok((response, keys)) = state.create_response() else {
            return;
        };
        if self.session_indices.contains_key(&keys.send_index) {
            return;
        }
        let Some(peer) = self.peers.get_mut(&remote) else {
            return;
        };
        peer.latest_initiation = Some(ts);
        peer.unconfirmed_connection = relay.map_or(0, |from| from.connection);
        self.session_indices.insert(keys.send_index, remote);
        let next = Arc::new(WireguardSession::new(keys));
        if let Some(replaced) = peer.unconfirmed.replace(next) {
            self.session_indices
                .remove(&replaced.transport_keys.send_index);
        }
        if let Some(flight) = peer.tunnel.handshake_state.take() {
            self.handshake_indices.remove(&flight.local_index);
        }
        peer.handshake_region = None;
        peer.next_handshake = Instant::now() + HANDSHAKE_RETRY;
        // A caller may only be reachable through this alternate. Reply on it
        // without moving the active session until the peer confirms the keys.
        if let Some(from) = relay.filter(|_| self.discovery.is_some()) {
            self.enqueue_in_region(from.region, &remote, response.to_bytes(), None);
        } else {
            self.send_message(&remote, relay.is_some(), src, response.to_bytes());
        }
    }

    fn handle_response(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) {
        if data.len() != 92 {
            return;
        }
        let receiver_index = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let key = self.handshake_indices.get(&receiver_index).copied();
        let Some(key) = key else {
            return;
        };
        if relay.is_some_and(|from| from.key != key) || !self.allowed_turn_source(&key, src) {
            return;
        }
        let via_derp = relay.is_some();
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
                peer.unconfirmed = None;
                peer.unconfirmed_connection = 0;
                peer.activity = relay::Activity::Idle;
                self.derp.confirmed(peer, relay);
                if via_derp {
                    peer.use_derp = true;
                } else if let Some(src) = src {
                    peer.use_derp = false;
                    peer.direct = Some(src);
                }
                peer.handshake_region = None;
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
            self.send_message(&key, via_derp, target, keepalive);
        }
        self.flush_pending(&key, via_derp, target);
    }

    fn handle_cookie(&mut self, data: &[u8], derp_source: Option<[u8; 32]>) {
        if data.len() != 64 {
            return;
        }
        let index = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let Some(key) = self.handshake_indices.get(&index).copied() else {
            return;
        };
        if derp_source.is_some_and(|source| source != key) {
            return;
        }
        let retry = self.peers.get_mut(&key).and_then(|peer| {
            peer.flight
                .retry(&mut peer.tunnel, data, 1)
                .ok()
                .flatten()
                .map(|retry| {
                    (
                        retry,
                        peer.handshake_region.is_some(),
                        peer.handshake_target,
                    )
                })
        });
        if let Some((retry, via_derp, target)) = retry {
            // A cookie retry changes the local receiver index.
            self.index_handshake(&key);
            self.send_message(&key, via_derp, target, retry);
        }
    }

    fn handle_transport(
        &mut self,
        data: &[u8],
        src: Option<SocketAddr>,
        relay: Option<relay::Source>,
    ) {
        if data.len() < 32 {
            return;
        }
        let receiver_index = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let key = self.session_indices.get(&receiver_index).copied();
        let Some(key) = key else {
            return;
        };
        if relay.is_some_and(|from| from.key != key) || !self.allowed_turn_source(&key, src) {
            return;
        }
        let Some(peer) = self.peers.get_mut(&key) else {
            return;
        };
        let matches_index =
            |s: &Arc<WireguardSession>| s.transport_keys.send_index == receiver_index;
        let current = peer.tunnel.session.as_ref().is_some_and(matches_index);
        let confirmed = peer.unconfirmed.as_ref().is_some_and(matches_index);
        let session = if current {
            &peer.tunnel.session
        } else if confirmed {
            &peer.unconfirmed
        } else {
            &peer.previous
        };
        let Some(plain) = session.as_ref().and_then(|s| s.decrypt_packet(data).ok()) else {
            return;
        };
        if confirmed {
            if let Some(old) = peer.previous.take() {
                self.session_indices.remove(&old.transport_keys.send_index);
            }
            peer.previous = std::mem::replace(&mut peer.tunnel.session, peer.unconfirmed.take());
            peer.activity = relay::Activity::Idle;
            self.derp.confirm_responder(peer, relay);
        }
        let now = Instant::now();
        peer.activity.expire(now);
        // Delayed packets from the previous keypair cannot move the route.
        if (current || confirmed) && !matches!(peer.activity, relay::Activity::Departed) {
            if self.discovery.is_some() || self.turn.is_some() {
                peer.activity.received(!plain.is_empty(), now);
            }
            if relay.is_some() {
                peer.use_derp = true;
            } else if let Some(src) = src {
                peer.use_derp = false;
                peer.direct = Some(src);
            }
        }
        if confirmed {
            self.flush_pending(&key, relay.is_some(), src);
        }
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
        self.timer_work.clear();
        for (&key, peer) in &mut self.peers {
            const LIFETIME: Duration =
                Duration::from_secs(crate::protocol::wireguard::REJECT_AFTER_TIME);
            for (slot, lifetime) in [
                (&mut peer.tunnel.session, LIFETIME),
                (&mut peer.previous, LIFETIME),
                (&mut peer.unconfirmed, SETUP),
            ] {
                if let Some(expired) =
                    slot.take_if(|s| now.saturating_duration_since(s.created_at) >= lifetime)
                {
                    self.session_indices
                        .remove(&expired.transport_keys.send_index);
                }
            }
            if peer.unconfirmed.is_none() {
                peer.unconfirmed_connection = 0;
            }
            peer.activity.expire(now);
            let had_pending = !peer.pending.is_empty();
            while peer
                .pending
                .front()
                .is_some_and(|(created, _)| now.saturating_duration_since(*created) > SETUP)
            {
                if let Some((_, expired)) = peer.pending.pop_front() {
                    peer.pending_bytes -= expired.len();
                }
            }
            let due = now >= peer.next_handshake;
            // Service responses cannot be queued. Give their handshake one
            // full response window, but cancel a drained backlog immediately.
            if peer.pending.is_empty()
                && (due || had_pending)
                && let Some(state) = peer.tunnel.handshake_state.take()
            {
                self.handshake_indices.remove(&state.local_index);
                peer.handshake_region = None;
                peer.handshake_target = None;
            }
            let handshake = due && !peer.pending.is_empty();
            if handshake
                || (peer.disco_shared.is_some() && now >= peer.next_disco)
                || matches!(peer.activity, relay::Activity::ReplyDue(at) if now >= at)
            {
                self.timer_work.push((key, handshake));
            }
        }
        for index in 0..self.timer_work.len() {
            let (key, handshake) = self.timer_work[index];
            if let Some(peer) = self.peers.get_mut(&key)
                && let Some(shared) = peer.disco_shared.filter(|_| now >= peer.next_disco)
            {
                peer.next_disco = now + Duration::from_secs(5);
                self.send_discovery_probes(key, &shared, None);
            }
            if handshake {
                self.start_handshake(&key, now);
            }
            if let Some(peer) = self.peers.get_mut(&key)
                && matches!(peer.activity, relay::Activity::ReplyDue(at) if now >= at)
            {
                peer.activity = relay::Activity::Idle;
                if let Ok(keepalive) = peer.tunnel.create_keepalive() {
                    let (via_derp, direct) = (peer.use_derp, peer.direct);
                    self.send_message(&key, via_derp, direct, keepalive);
                }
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
        use zeroize::Zeroize;
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
        self.auth_key.zeroize();
        self.machine_private.zeroize();
        self.node_private.zeroize();
        self.disco_private.zeroize();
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
    fn as_tailscale(&self) -> Option<&TailscaleOutbound> {
        Some(self)
    }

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
                let target = TargetAddr::from(&probe);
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
        check_derp_fallback(false);
    }

    #[test]
    fn control_plane_derp_peer_only_region_works_without_a_local_home() {
        check_derp_fallback(true);
    }

    fn check_derp_fallback(peer_only: bool) {
        let (peer_priv, peer_pub) = generate_keypair().unwrap();
        let derp = MockDerp::spawn_wireguard_peer(peer_priv, peer_pub);
        let map = format!(
            r#"{{
                "Node": {{"ID": 1, "StableID": "self", "Name": "self.tail.ts.net.", "Key": "nodekey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Addresses": ["100.64.0.1/32"], "HomeDERP": 1}},
                "DERPMap": {{"Regions": {{"1": {{"RegionID": 1, "NoMeasureNoHome": {peer_only}, "Nodes": [{{"Name": "1a", "HostName": "localhost", "IPv4": "127.0.0.1", "IPv6": "none", "DERPPort": {}, "STUNPort": -1, "STUNOnly": false}}]}}}}}},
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
    fn tailscale_state_preserves_keys_and_rejects_invalid_files_before_dial() {
        use std::fs;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        let old_temp = path.with_extension("tmp");
        fs::write(&old_temp, b"unrelated file").unwrap();
        let config = OutboundConfig {
            outbound_type: OutboundType::Tailscale,
            tag: "state".into(),
            server: None,
            port: None,
            options: HashMap::from([
                ("control-url".into(), Value::from("https://control.invalid")),
                ("state-file".into(), Value::from(path.to_str().unwrap())),
            ]),
        };
        let load = || {
            let Mode::Control(control) = &TailscaleOutbound::new(config.clone()).unwrap().mode
            else {
                unreachable!()
            };
            control.clone()
        };
        let original = load();
        assert!(!path.exists());
        original.persist_state().unwrap();
        let reloaded = load();
        assert_eq!(original.node_public, reloaded.node_public);
        assert!(original.machine_private == reloaded.machine_private);
        assert!(original.disco_private == reloaded.disco_private);
        let saved = fs::read(&path).unwrap();
        let key = key::format_private(&original.node_private);
        fs::write(&path, format!(r#"{{"node_key":"{key}"}}"#)).unwrap();
        let partial = load();
        assert_eq!(partial.node_public, original.node_public);
        partial.persist_state().unwrap();
        assert!(load().disco_private == partial.disco_private);
        assert_eq!(fs::read(&old_temp).unwrap(), b"unrelated file");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        for invalid in [
            "null".to_owned(),
            "{}".into(),
            "[]".into(),
            r#"{"other":true}"#.into(),
            r#"{"node_key":null}"#.into(),
            r#"{"disco_key":15}"#.into(),
            format!(r#"{{"node_key":"{key}","node_\u006bey":"{key}"}}"#),
            format!(
                r#"{{"machine_key":"{}"}}"#,
                key::format_node_public(&original.node_public)
            ),
            format!(
                "{}{}",
                " ".repeat(16 << 10),
                String::from_utf8_lossy(&saved)
            ),
        ] {
            fs::write(&path, &invalid).unwrap();
            assert!(TailscaleOutbound::new(config.clone()).is_err());
            assert!(fs::read(&path).unwrap() == invalid.as_bytes());
        }
    }

    #[test]
    #[ignore = "requires CORDUIT_HEADSCALE_URL and CORDUIT_HEADSCALE_AUTHKEY"]
    fn control_plane_interop_with_headscale() {
        let url = std::env::var("CORDUIT_HEADSCALE_URL")
            .expect("set CORDUIT_HEADSCALE_URL to a running Headscale HTTP(S) URL");
        let auth_key = std::env::var("CORDUIT_HEADSCALE_AUTHKEY")
            .expect("set CORDUIT_HEADSCALE_AUTHKEY to a reusable preauth key");
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("identity.json");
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
        let netmap = link.runtime.netmap.lock().network.clone();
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
        let dir = tempfile::tempdir().unwrap();
        let state_a = dir.path().join("a.json");
        let state_b = dir.path().join("b.json");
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
                .network
                .peers
                .values()
                .any(|peer| peer.key == node_pub_b);
            let b_sees_a = link_b
                .runtime
                .netmap
                .lock()
                .network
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
        // The isolated Headscale fixture blocks direct UDP. Exercise the
        // complete WireGuard data path with each device initiating traffic.
        for (sender, receiver, marker) in [(&out_a, &link_b, 0x51), (&out_b, &link_a, 0x72)] {
            let addresses = receiver
                .runtime
                .netmap
                .lock()
                .network
                .self_node
                .as_ref()
                .expect("Headscale self entry")
                .addresses
                .clone();
            for ipv4 in [true, false] {
                let Some(ip) = addresses.iter().find(|p| p.addr.is_ipv4() == ipv4) else {
                    assert!(!ipv4 && std::env::var_os("CORDUIT_HEADSCALE_DUAL_STACK").is_none());
                    continue;
                };
                receiver
                    .link_for(ip.addr)
                    .unwrap()
                    .enable_udp_echo(9999)
                    .unwrap();
                let target = TargetAddr::Ip(SocketAddr::new(ip.addr, 9999));
                for size in [1, 37, 1200] {
                    let packet = vec![marker + u8::from(ipv4); size];
                    assert_eq!(sender.relay_udp_packet(&target, &packet).unwrap(), packet);
                }
            }
        }
        let region = link_a
            .runtime
            .netmap
            .lock()
            .network
            .home_region()
            .cloned()
            .expect("Headscale embedded DERP region in netmap");
        let node = region
            .nodes
            .iter()
            .find(|node| !node.stun_only)
            .cloned()
            .expect("DERP node in region");
        // Reusing a node identity on two live DERP connections can redirect
        // frames to the other client. Close both drivers before the raw test.
        out_a.disconnect().unwrap();
        out_b.disconnect().unwrap();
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
    }
}
