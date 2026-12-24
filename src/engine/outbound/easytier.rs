//! Native EasyTier outbound.
//!
//! Joins an EasyTier virtual network over the official TCP peer protocol:
//! peer handshake (`HandShake` protobuf), network-secret payload encryption,
//! OSPF route synchronization over the `OspfRouteRpc` service, and Data
//! packets carrying inner IP traffic through a seed/static peer.

use super::ip_stack::{self as stack, IpLink};
use super::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::common::cancel::CancellationToken;
use crate::common::driver_wake::transient;
use crate::common::stream::BoxStream;
use crate::crypto::hash::Sha256;
use crate::crypto::mac::Hmac;
use crate::crypto::util::ct_eq;
use crate::engine::config::OutboundConfig;
use crate::engine::connection_tracker::{TrackedConnection, cancellation_for};
use crate::engine::error::{Error, Result};
use crate::protocol::easytier::crypto::{EncryptionAlgorithm, PacketCipher, network_secret_digest};
use crate::protocol::easytier::noise::NoiseXxInitiator;
use crate::protocol::easytier::proto::{
    self, FLAG_ENCRYPTED, HandshakeMessage, PacketType, PeerConnInfo, PeerConnNoiseMsg1Pb,
    PeerConnNoiseMsg2Pb, PeerConnNoiseMsg3Pb, PeerHeader, RoutePeerInfo, RpcCompressionInfo,
    RpcPacket, SyncRouteInfoRequest, SyncRouteInfoResponse,
};
use crate::protocol::easytier::secure::SecureSession;
use nextjson::Value;
use parking_lot::{Condvar, Mutex};
use smoltcp::wire::IpAddress;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(super) const SETUP: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(5);
const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const SYNC_INTERVAL: Duration = Duration::from_secs(10);
const RPC_CHUNK: usize = 900;
const MAX_INCOMING_PACKETS: usize = 64;
const MAX_INCOMING_BYTES: usize = 256 * 1024;
const MAX_RPC_ENTRIES: usize = 64;
const MAX_RPC_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAME_BODY: usize = 1 << 20;
const MAX_ROUTE_PEERS: usize = 4096;
const MAX_ROUTE_CIDRS: usize = 8192;
const RPC_ENTRY_TTL: Duration = Duration::from_secs(30);
const CLIENT_ENCRYPTION_ALGORITHM: &str = "aes-gcm";
const SECURE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const FLAG_LIVENESS_PROBE: u8 = 0x20;
const FLAG_LIVENESS_ECHO: u8 = 0x80;
const RPC_COMPRESSION_NONE: u32 = 0;

fn option<'a>(config: &'a OutboundConfig, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(Value::as_str)
}

fn option_string(config: &OutboundConfig, names: &[&str]) -> Option<String> {
    option(config, names).map(str::to_string)
}

fn option_u64(config: &OutboundConfig, names: &[&str]) -> Option<u64> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(Value::as_u64)
        .or_else(|| option(config, names).and_then(|value| value.trim().parse::<u64>().ok()))
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("EasyTier connection timed out"))
}

fn random_u32_nonzero() -> Result<u32> {
    loop {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes)
            .map_err(|_| Error::config("EasyTier randomness unavailable"))?;
        let value = u32::from_le_bytes(bytes);
        if value != 0 {
            return Ok(value);
        }
    }
}

fn random_u64() -> Result<u64> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| Error::config("EasyTier randomness unavailable"))?;
    Ok(u64::from_le_bytes(bytes))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::config("EasyTier randomness unavailable"))?;
    Ok(bytes)
}

#[derive(Clone, Copy, Debug)]
struct Cidr {
    addr: IpAddr,
    bits: u8,
}

impl Cidr {
    fn parse(value: &str) -> Option<Self> {
        let (addr, bits) = match value.split_once('/') {
            Some((addr, bits)) => (addr.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?),
            None => {
                let addr = value.parse::<IpAddr>().ok()?;
                (addr, if addr.is_ipv4() { 32 } else { 128 })
            }
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some(Self { addr, bits })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - self.bits as u32)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - self.bits as u32)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn parse_peer_endpoint(server: &str, default_port: u16) -> Result<(String, u16)> {
    let invalid = || Error::config("Invalid EasyTier endpoint");
    let server = server.trim();
    let authority = match server.split_once("://") {
        Some((scheme, value)) if scheme.eq_ignore_ascii_case("tcp") => {
            value.strip_suffix('/').unwrap_or(value)
        }
        Some(_) => {
            return Err(Error::config(
                "EasyTier outbound supports the tcp transport",
            ));
        }
        None => server,
    };
    if authority.contains(char::is_whitespace)
        || authority.contains(char::is_control)
        || authority.contains(['/', '@', '?', '#', '\\'])
    {
        return Err(invalid());
    }
    if let Ok(endpoint) = authority.parse::<SocketAddr>() {
        return (endpoint.port() != 0)
            .then(|| (endpoint.ip().to_string(), endpoint.port()))
            .ok_or_else(invalid);
    }
    let (host, port) = if authority.parse::<Ipv6Addr>().is_ok() {
        (authority, default_port)
    } else if let Some(host) = authority
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        host.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        (host, default_port)
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, port.parse::<u16>().map_err(|_| invalid())?)
    } else {
        (authority, default_port)
    };
    if host.is_empty() || host.contains(['[', ']']) || port == 0 {
        return Err(invalid());
    }
    Ok((host.to_owned(), port))
}

#[derive(Clone, Copy, Debug)]
struct LocalAddress {
    ip: IpAddr,
    prefix: u8,
}

impl LocalAddress {
    fn parse(value: &str) -> Option<Self> {
        if let Some((addr, bits)) = value.split_once('/') {
            let ip = addr.parse::<IpAddr>().ok()?;
            let bits = bits.parse::<u8>().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (bits <= max).then_some(Self { ip, prefix: bits })
        } else {
            let ip = value.parse::<IpAddr>().ok()?;
            Some(Self {
                ip,
                prefix: if ip.is_ipv4() { 24 } else { 64 },
            })
        }
    }
}

/// EasyTier outbound proxy.
pub struct EasytierOutbound {
    tag: String,
    server: String,
    port: u16,
    network_name: String,
    secret: Option<String>,
    digest: [u8; 32],
    cipher: PacketCipher,
    secure_mode: bool,
    my_peer_id: u32,
    hostname: String,
    instance_id: [u8; 16],
    peer_route_id: u64,
    local: LocalAddress,
    mtu: usize,
    link: Mutex<Option<Arc<Link>>>,
}

struct SessionConfig {
    server: String,
    port: u16,
    network_name: String,
    secret: Option<String>,
    digest: [u8; 32],
    cipher: PacketCipher,
    secure_mode: bool,
    my_peer_id: u32,
    hostname: String,
    instance_id: [u8; 16],
    peer_route_id: u64,
    local: LocalAddress,
    mtu: usize,
}

impl EasytierOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let (server_raw, port) = {
            let endpoint_option = option(
                &config,
                &[
                    "peer",
                    "static-peer",
                    "server-url",
                    "control-url",
                    "public-server",
                    "relay-server",
                ],
            );
            let server = endpoint_option
                .or(config.server.as_deref())
                .ok_or_else(|| Error::config("Invalid EasyTier server"))?;
            parse_peer_endpoint(server, config.port.unwrap_or(11010))?
        };
        if let Some(protocol) = option(&config, &["protocol"])
            && !matches!(protocol.trim().to_ascii_lowercase().as_str(), "tcp")
        {
            return Err(Error::config(
                "EasyTier outbound supports the tcp transport",
            ));
        }
        let network_name = option_string(&config, &["network-name", "networkName"])
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .unwrap_or_else(|| "default".to_string());
        let secret = option_string(
            &config,
            &["network-secret", "networkSecret", "secret", "credential"],
        );
        let secure_mode = config
            .options
            .get("secure-mode")
            .or_else(|| config.options.get("secureMode"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if secure_mode && secret.is_none() {
            return Err(Error::config(
                "EasyTier secure mode requires network-secret",
            ));
        }
        let digest = match &secret {
            Some(secret) => network_secret_digest(&network_name, secret),
            None => [0u8; 32],
        };
        let cipher = PacketCipher::new(
            secret.as_deref().unwrap_or(""),
            EncryptionAlgorithm::AesGcm,
            true,
        );
        let peer_id_configured = ["peer-id", "peerId"]
            .iter()
            .any(|name| config.options.contains_key(*name));
        let my_peer_id = match option_u64(&config, &["peer-id", "peerId"]) {
            Some(value) if (1..=u32::MAX as u64).contains(&value) => value as u32,
            Some(_) => return Err(Error::config("Invalid EasyTier peer-id")),
            None if peer_id_configured => return Err(Error::config("Invalid EasyTier peer-id")),
            None => random_u32_nonzero()?,
        };
        let hostname = option_string(&config, &["hostname", "instance-name"])
            .filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))
            .or_else(|| std::env::var("COMPUTERNAME").ok())
            .or_else(|| std::env::var("HOSTNAME").ok())
            .unwrap_or_else(|| "corduit".to_string());
        let local = match option(
            &config,
            &["local-address", "localAddress", "ip", "ipv4", "ipv6"],
        ) {
            Some(value) => LocalAddress::parse(value)
                .ok_or_else(|| Error::config("Invalid EasyTier local address"))?,
            None => {
                let host = random_bytes::<1>()?[0];
                LocalAddress {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 126, 126, 2 + (host % 250))),
                    prefix: 24,
                }
            }
        };
        let mtu = option_u64(&config, &["mtu"]).unwrap_or(1380);
        if !(576..=1900).contains(&mtu) {
            return Err(Error::config("Invalid EasyTier MTU (576..=1900)"));
        }
        let instance_id = random_bytes::<16>()?;
        let peer_route_id = random_u64()?;
        Ok(Self {
            tag: config.tag,
            server: server_raw,
            port,
            network_name,
            secret,
            digest,
            cipher,
            secure_mode,
            my_peer_id,
            hostname,
            instance_id,
            peer_route_id,
            local,
            mtu: mtu as usize,
            link: Mutex::new(None),
        })
    }

    fn session_config(&self) -> SessionConfig {
        SessionConfig {
            server: self.server.clone(),
            port: self.port,
            network_name: self.network_name.clone(),
            secret: self.secret.clone(),
            digest: self.digest,
            cipher: self.cipher.clone(),
            secure_mode: self.secure_mode,
            my_peer_id: self.my_peer_id,
            hostname: self.hostname.clone(),
            instance_id: self.instance_id,
            peer_route_id: self.peer_route_id,
            local: self.local,
            mtu: self.mtu,
        }
    }

    fn connected(&self, deadline: Instant, cancel: &CancellationToken) -> Result<Arc<Link>> {
        let mut current = loop {
            if cancel.is_cancelled() {
                return Err(Error::network("EasyTier connection cancelled"));
            }
            if let Some(guard) = self
                .link
                .try_lock_for(remaining(deadline)?.min(Duration::from_millis(100)))
            {
                break guard;
            }
        };
        if let Some(link) = current.as_ref().filter(|link| link.reusable()) {
            return Ok(link.clone());
        }
        if let Some(old) = current.take() {
            old.stop();
        }
        let network = courierust::courierust_net::outbound::generation();
        let inner = Arc::new(IpLink::new(self.local.ip, self.mtu, network));
        let runtime = Arc::new(Runtime::new(network, inner.clone()));
        let link = Arc::new(Link {
            runtime: runtime.clone(),
            inner: inner.clone(),
            local: self.local,
            worker: Mutex::new(None),
        });
        let config = self.session_config();
        let worker_runtime = runtime.clone();
        let dial = crate::common::socket::DialContext::current();
        let handle = std::thread::Builder::new()
            .name("corduit-easytier".into())
            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
            .spawn(move || dial.scope(|| worker_loop(config, worker_runtime, deadline)))?;
        *link.worker.lock() = Some(handle);
        let ready = (|| {
            let mut guard = runtime.table.lock();
            loop {
                if let Some(error) = runtime.error.lock().take() {
                    return Err(error);
                }
                if cancel.is_cancelled() || !runtime.active() {
                    return Err(Error::network("EasyTier connection cancelled"));
                }
                let left = remaining(deadline)?;
                if guard.seed_ready() {
                    return Ok(());
                }
                runtime
                    .changed
                    .wait_for(&mut guard, left.min(Duration::from_millis(100)));
            }
        })();
        if let Err(error) = ready {
            link.stop();
            return Err(error);
        }
        *current = Some(link.clone());
        Ok(link)
    }
}

#[derive(Default)]
struct RouteTable {
    peers: HashMap<u32, RoutePeerInfo>,
    ipv4_map: HashMap<Ipv4Addr, u32>,
    ipv6_map: HashMap<Ipv6Addr, u32>,
    proxy_cidrs: Vec<(Cidr, u32)>,
    seed_peer_id: Option<u32>,
    seed_session_id: u64,
}

impl RouteTable {
    fn seed_ready(&self) -> bool {
        self.seed_peer_id
            .is_some_and(|seed| self.peers.contains_key(&seed))
            && self.seed_session_id != 0
    }

    fn route_peer(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(ip) => {
                if let Some(peer) = self.ipv4_map.get(&ip) {
                    return Some(*peer);
                }
            }
            IpAddr::V6(ip) => {
                if let Some(peer) = self.ipv6_map.get(&ip) {
                    return Some(*peer);
                }
            }
        }
        self.proxy_cidrs
            .iter()
            .filter(|(cidr, _)| cidr.contains(ip))
            .max_by_key(|(cidr, _)| cidr.bits)
            .map(|(_, peer)| *peer)
    }

    fn resolve_hostname(&self, host: &str) -> Option<IpAddr> {
        let wanted = host.trim_end_matches('.');
        self.peers
            .values()
            .filter_map(|peer| {
                let name = peer.hostname.as_deref()?.trim_end_matches('.');
                name.eq_ignore_ascii_case(wanted).then_some(peer)
            })
            .min_by_key(|peer| peer.peer_id)
            .and_then(|peer| {
                peer.ipv4_addr
                    .map(IpAddr::V4)
                    .or(peer.ipv6_addr.map(IpAddr::V6))
            })
    }

    fn update_peer(&mut self, info: RoutePeerInfo) -> bool {
        if info.peer_id == 0 {
            return false;
        }
        if !self.peers.contains_key(&info.peer_id) && self.peers.len() >= MAX_ROUTE_PEERS {
            return false;
        }
        if let Some(old) = self.peers.get(&info.peer_id)
            && info.version <= old.version
            && info.version != 0
        {
            return false;
        }
        // Remove stale address mappings for this peer.
        self.ipv4_map.retain(|_, peer| *peer != info.peer_id);
        self.ipv6_map.retain(|_, peer| *peer != info.peer_id);
        self.proxy_cidrs.retain(|(_, peer)| *peer != info.peer_id);
        if let Some(ip) = info.ipv4_addr {
            self.ipv4_map.insert(ip, info.peer_id);
        }
        if let Some(ip) = info.ipv6_addr {
            self.ipv6_map.insert(ip, info.peer_id);
        }
        for cidr in info.proxy_cidrs.iter().take(MAX_ROUTE_CIDRS) {
            if let Some(cidr) = Cidr::parse(cidr) {
                if self.proxy_cidrs.len() >= MAX_ROUTE_CIDRS {
                    break;
                }
                self.proxy_cidrs.push((cidr, info.peer_id));
            }
        }
        self.peers.insert(info.peer_id, info);
        true
    }
}

struct Runtime {
    table: Mutex<RouteTable>,
    changed: Condvar,
    stopped: AtomicBool,
    network: u64,
    error: Mutex<Option<Error>>,
    socket: Mutex<Option<TcpStream>>,
    link: Arc<IpLink>,
}

impl Runtime {
    fn new(network: u64, link: Arc<IpLink>) -> Self {
        Self {
            table: Mutex::new(RouteTable::default()),
            changed: Condvar::new(),
            stopped: AtomicBool::new(false),
            network,
            error: Mutex::new(None),
            socket: Mutex::new(None),
            link,
        }
    }

    fn active(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
            && self.network == courierust::courierust_net::outbound::generation()
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(socket) = self.socket.lock().take() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        self.link.stop();
        self.changed.notify_all();
    }
}

struct Link {
    runtime: Arc<Runtime>,
    inner: Arc<IpLink>,
    local: LocalAddress,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl std::ops::Deref for Link {
    type Target = Arc<IpLink>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Link {
    fn reusable(&self) -> bool {
        self.runtime.active() && self.inner.active()
    }

    fn stop(&self) {
        self.runtime.stop();
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }

    fn destination(&self, target: &TargetAddr, deadline: Instant) -> Result<SocketAddr> {
        let local_v4 = self.local.ip.is_ipv4();
        let usable = |addr: &SocketAddr| {
            addr.port() != 0
                && addr.is_ipv4() == local_v4
                && IpAddress::from(addr.ip()).is_unicast()
                && !addr.ip().is_loopback()
        };
        let routed = |addr: &SocketAddr| {
            usable(addr) && self.runtime.table.lock().route_peer(addr.ip()).is_some()
        };
        match target {
            TargetAddr::Ip(addr) => Some(*addr).filter(routed),
            TargetAddr::Domain(host, port) => {
                let local = host
                    .parse()
                    .ok()
                    .or_else(|| self.runtime.table.lock().resolve_hostname(host));
                match local {
                    Some(ip) => Some(SocketAddr::new(ip, *port)).filter(routed),
                    None => crate::common::socket::resolve_destination(
                        host,
                        *port,
                        remaining(deadline)?,
                    )?
                    .into_iter()
                    .find(routed),
                }
            }
        }
        .ok_or_else(|| Error::network("EasyTier target has no compatible unicast route"))
    }

    fn check_family(&self, remote: SocketAddr) -> Result<()> {
        if remote.is_ipv4() != self.local.ip.is_ipv4() {
            return Err(Error::network(
                "EasyTier target address family does not match local-address",
            ));
        }
        Ok(())
    }

    fn tcp(
        &self,
        remote: SocketAddr,
        deadline: Instant,
        token: &CancellationToken,
        io_deadline: Option<Instant>,
    ) -> Result<stack::Channel> {
        self.check_family(remote)?;
        self.inner.tcp(remote, deadline, token, io_deadline)
    }

    fn exchange(&self, remote: SocketAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.check_family(remote)?;
        self.inner.exchange(remote, data)
    }

    fn submit(
        &self,
        target: &TargetAddr,
        data: &[u8],
        sink: &Arc<UdpReplySink>,
        remote: SocketAddr,
    ) -> Result<()> {
        self.check_family(remote)?;
        self.inner.submit(target, data, sink, || Ok(remote))
    }
}

fn worker_loop(config: SessionConfig, runtime: Arc<Runtime>, first_deadline: Instant) {
    let mut connected = false;
    let mut backoff = Duration::from_millis(250);
    while runtime.active() {
        let deadline = if connected {
            Instant::now() + SETUP
        } else {
            first_deadline
        };
        match connect_and_run(&config, &runtime, deadline) {
            Ok(()) if !runtime.active() => break,
            Ok(()) => backoff = Duration::from_millis(250),
            Err(error) => {
                tracing::debug!(%error, "EasyTier session ended");
                let ready = connected || runtime.table.lock().seed_ready();
                if !ready {
                    *runtime.error.lock() = Some(error);
                    runtime.stop();
                    break;
                }
                connected = true;
            }
        }
        connected = connected || runtime.table.lock().seed_ready();
        let end = Instant::now() + backoff.min(Duration::from_secs(5));
        while Instant::now() < end && runtime.active() {
            std::thread::sleep(Duration::from_millis(25));
        }
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

fn write_wire_frame(
    stream: &mut TcpStream,
    mut header: PeerHeader,
    payload: &[u8],
    declared_len: u32,
) -> Result<()> {
    header.len = declared_len;
    let body_len = proto::PEER_MANAGER_HEADER_SIZE + payload.len();
    if body_len > 65535 {
        return Err(Error::protocol("EasyTier frame too large"));
    }
    let mut frame = Vec::with_capacity(4 + body_len);
    frame.extend_from_slice(&(body_len as u32).to_le_bytes());
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .map_err(|e| Error::network(format!("EasyTier write: {e}")))
}

fn write_frame(
    stream: &mut TcpStream,
    mut header: PeerHeader,
    payload: &[u8],
    cipher: Option<&PacketCipher>,
    encrypt: bool,
) -> Result<()> {
    if payload.len() > u32::MAX as usize {
        return Err(Error::protocol("EasyTier payload length overflows header"));
    }
    let mut payload = payload.to_vec();
    let plain_len = payload.len();
    if encrypt {
        let Some(cipher) = cipher else {
            return Err(Error::protocol("EasyTier encryption key unavailable"));
        };
        let mut flags = header.flags & !FLAG_ENCRYPTED;
        cipher
            .encrypt(&mut flags, &mut payload)
            .map_err(|e| Error::protocol(format!("EasyTier encrypt: {e}")))?;
        header.flags = flags;
    }
    write_wire_frame(stream, header, &payload, plain_len as u32)
}

fn write_packet_frame(
    config: &SessionConfig,
    state: &mut SessionState,
    stream: &mut TcpStream,
    mut header: PeerHeader,
    payload: &[u8],
    encrypted: bool,
) -> Result<()> {
    if payload.len() > u32::MAX as usize {
        return Err(Error::protocol("EasyTier payload length overflows header"));
    }
    if !encrypted {
        return write_wire_frame(stream, header, payload, payload.len() as u32);
    }
    if config.secure_mode {
        let session = state
            .secure
            .as_mut()
            .ok_or_else(|| Error::protocol("EasyTier secure session not ready"))?;
        let mut flags = header.flags & !FLAG_ENCRYPTED;
        let mut body = payload.to_vec();
        session
            .encrypt_payload(
                header.from_peer_id,
                header.to_peer_id,
                &mut flags,
                &mut body,
            )
            .map_err(|e| Error::protocol(format!("EasyTier secure encrypt: {e}")))?;
        header.flags = flags;
        write_wire_frame(stream, header, &body, payload.len() as u32)
    } else {
        write_frame(stream, header, payload, Some(&config.cipher), true)
    }
}

fn send_rpc_pieces(
    stream: &mut TcpStream,
    config: &SessionConfig,
    state: &mut SessionState,
    my_peer_id: u32,
    to_peer_id: u32,
    packet: RpcPacket,
) -> Result<()> {
    if packet.body.len() > MAX_RPC_BYTES {
        return Err(Error::protocol("EasyTier RPC body too large"));
    }
    let descriptor = packet.descriptor.clone();
    let chunks: Vec<&[u8]> = if packet.body.is_empty() {
        vec![&[][..]]
    } else {
        packet.body.chunks(RPC_CHUNK).collect()
    };
    let total = chunks.len() as u32;
    for (index, chunk) in chunks.into_iter().enumerate() {
        let piece_idx = index as u32;
        let piece = RpcPacket {
            from_peer: my_peer_id,
            to_peer: to_peer_id,
            transaction_id: packet.transaction_id,
            descriptor: if piece_idx == 0 {
                descriptor.clone()
            } else {
                None
            },
            body: chunk.to_vec(),
            is_request: packet.is_request,
            total_pieces: total,
            piece_idx,
            trace_id: packet.trace_id,
            compression_info: if piece_idx == 0 {
                packet.compression_info.clone()
            } else {
                None
            },
        };
        let body = piece.encode();
        let header = PeerHeader {
            from_peer_id: my_peer_id,
            to_peer_id,
            packet_type: if piece.is_request {
                PacketType::RpcReq as u8
            } else {
                PacketType::RpcResp as u8
            },
            flags: 0,
            forward_counter: 1,
            reserved: 0,
            len: body.len() as u32,
        };
        write_packet_frame(config, state, stream, header, &body, true)?;
    }
    Ok(())
}

struct PartialRpc {
    first: Option<RpcPacket>,
    pieces: HashMap<u32, Vec<u8>>,
    total: u32,
    bytes: usize,
    last_seen: Instant,
}

impl Default for PartialRpc {
    fn default() -> Self {
        Self {
            first: None,
            pieces: HashMap::new(),
            total: 0,
            bytes: 0,
            last_seen: Instant::now(),
        }
    }
}

#[derive(Default)]
struct RpcAssembler {
    entries: HashMap<(u32, i64, bool), PartialRpc>,
    bytes: usize,
}

impl RpcAssembler {
    fn remove(&mut self, key: &(u32, i64, bool)) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
    }

    fn feed(&mut self, mut packet: RpcPacket) -> Option<RpcPacket> {
        let now = Instant::now();
        let expired: Vec<_> = self
            .entries
            .iter()
            .filter(|(_, entry)| now.duration_since(entry.last_seen) >= RPC_ENTRY_TTL)
            .map(|(key, _)| *key)
            .collect();
        for key in expired {
            self.remove(&key);
        }
        let total = packet.total_pieces;
        if total == 1 && packet.piece_idx == 0 {
            return Some(packet);
        }
        if total > 4096 || packet.piece_idx >= total {
            return None;
        }
        if packet.body.len() > MAX_RPC_BYTES {
            return None;
        }
        let key = (packet.from_peer, packet.transaction_id, packet.is_request);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_RPC_ENTRIES {
            let oldest = self.entries.keys().next().copied()?;
            self.remove(&oldest);
        }
        if self
            .entries
            .get(&key)
            .is_some_and(|entry| entry.total != total)
        {
            self.remove(&key);
        }
        let entry = self.entries.entry(key).or_default();
        entry.last_seen = now;
        if entry.total == 0 {
            entry.total = total;
        }
        let piece_idx = packet.piece_idx;
        let piece_body = std::mem::take(&mut packet.body);
        let old_bytes = entry.pieces.get(&piece_idx).map_or(0, Vec::len);
        let new_bytes = entry
            .bytes
            .saturating_sub(old_bytes)
            .saturating_add(piece_body.len());
        let retained_bytes = self
            .bytes
            .saturating_sub(old_bytes)
            .saturating_add(piece_body.len());
        if new_bytes > MAX_RPC_BYTES || retained_bytes > MAX_RPC_BYTES {
            self.remove(&key);
            return None;
        }
        if piece_idx == 0 && entry.first.is_none() {
            entry.first = Some(packet);
        }
        entry.bytes = new_bytes;
        self.bytes = retained_bytes;
        entry.pieces.insert(piece_idx, piece_body);
        if entry.pieces.len() != entry.total as usize {
            return None;
        }
        let entry = self.entries.remove(&key)?;
        self.bytes = self.bytes.saturating_sub(entry.bytes);
        let mut merged = entry.first?;
        let mut body = Vec::new();
        for piece_idx in 0..entry.total {
            let piece = entry.pieces.get(&piece_idx)?;
            body.extend_from_slice(piece);
        }
        merged.body = body;
        merged.total_pieces = 1;
        merged.piece_idx = 0;
        Some(merged)
    }
}

struct SessionState {
    seed_peer_id: u32,
    my_session_id: u64,
    handshake_done: bool,
    handshake_started: Instant,
    last_handshake: Instant,
    next_sync: Instant,
    next_transaction: i64,
    assembler: RpcAssembler,
    rx_raw: Vec<u8>,
    incoming: Vec<Vec<u8>>,
    incoming_bytes: usize,
    own_info: RoutePeerInfo,
    secure: Option<SecureSession>,
}

fn secret_proof(secret: &str, challenge: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new(secret.as_bytes());
    mac.update(b"easytier secret proof");
    mac.update(challenge);
    let mut out = [0u8; 32];
    mac.finalize_into(&mut out);
    out.to_vec()
}

fn read_exact_deadline(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    while !buf.is_empty() {
        if Instant::now() >= deadline {
            return Err(Error::network("EasyTier secure handshake timed out"));
        }
        match stream.read(buf) {
            Ok(0) => {
                return Err(Error::network(
                    "EasyTier peer closed during secure handshake",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(error) if transient(&error) => {}
            Err(error) => {
                return Err(Error::network(format!(
                    "EasyTier secure handshake read failed: {error}"
                )));
            }
        }
    }
    Ok(())
}

fn read_frame_deadline(stream: &mut TcpStream, deadline: Instant) -> Result<(PeerHeader, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline)?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if !(proto::PEER_MANAGER_HEADER_SIZE..=MAX_FRAME_BODY).contains(&body_len) {
        return Err(Error::protocol(format!(
            "EasyTier secure handshake frame length {body_len} out of range"
        )));
    }
    let mut body = vec![0u8; body_len];
    read_exact_deadline(stream, &mut body, deadline)?;
    let header = PeerHeader::decode(&body)
        .ok_or_else(|| Error::protocol("EasyTier secure handshake short header"))?;
    let payload = body[proto::PEER_MANAGER_HEADER_SIZE..].to_vec();
    if header.len as usize != payload.len() {
        return Err(Error::protocol(
            "EasyTier secure handshake payload length mismatch",
        ));
    }
    Ok((header, payload))
}

fn secure_handshake(
    stream: &mut TcpStream,
    config: &SessionConfig,
    deadline: Instant,
) -> Result<(SecureSession, u32)> {
    let secret = config
        .secret
        .as_deref()
        .ok_or_else(|| Error::config("EasyTier secure mode requires network-secret"))?;
    let mut static_private = [0u8; 32];
    let mut conn_id = [0u8; 16];
    getrandom::fill(&mut static_private)
        .and_then(|()| getrandom::fill(&mut conn_id))
        .map_err(|_| Error::protocol("EasyTier secure handshake RNG failed"))?;
    let mut noise = NoiseXxInitiator::new(static_private, b"easytier-peerconn-noise");
    let msg1 = PeerConnNoiseMsg1Pb {
        version: proto::VERSION,
        a_network_name: config.network_name.clone(),
        a_session_generation: None,
        a_conn_id: conn_id,
        client_encryption_algorithm: CLIENT_ENCRYPTION_ALGORITHM.to_string(),
    };
    let noise_msg1 = noise
        .write_message1(&msg1.encode())
        .map_err(|e| Error::protocol(format!("EasyTier Noise msg1: {e}")))?;
    let hash_after_msg1 = noise.handshake_hash();
    write_frame(
        stream,
        PeerHeader {
            from_peer_id: config.my_peer_id,
            to_peer_id: 0,
            packet_type: PacketType::NoiseHandshakeMsg1 as u8,
            flags: 0,
            forward_counter: 1,
            reserved: 0,
            len: noise_msg1.len() as u32,
        },
        &noise_msg1,
        None,
        false,
    )?;
    let (header2, payload2) = read_frame_deadline(stream, deadline)?;
    if header2.packet_type != PacketType::NoiseHandshakeMsg2 as u8 {
        return Err(Error::protocol(format!(
            "EasyTier expected NoiseHandshakeMsg2, got {}",
            header2.packet_type
        )));
    }
    let remote_peer_id = header2.from_peer_id;
    if remote_peer_id == 0 || remote_peer_id == config.my_peer_id {
        return Err(Error::protocol("EasyTier Noise responder peer id invalid"));
    }
    let plain2 = noise
        .read_message2(&payload2)
        .map_err(|e| Error::protocol(format!("EasyTier Noise msg2: {e}")))?;
    let msg2 = PeerConnNoiseMsg2Pb::decode(&plain2)
        .map_err(|e| Error::protocol(format!("EasyTier Noise msg2 protobuf: {e}")))?;
    if msg2.b_network_name != config.network_name {
        return Err(Error::protocol("EasyTier Noise network name mismatch"));
    }
    if msg2.role_hint != 1 {
        return Err(Error::protocol("EasyTier Noise unexpected role hint"));
    }
    if msg2.a_conn_id_echo != Some(conn_id) {
        return Err(Error::protocol("EasyTier Noise conn id echo mismatch"));
    }
    let Some(b_conn_id) = msg2.b_conn_id else {
        return Err(Error::protocol("EasyTier Noise msg2 lacks conn id"));
    };
    let Some(server_proof) = msg2.secret_proof_32.as_deref() else {
        return Err(Error::protocol(
            "EasyTier Noise responder omitted secret proof",
        ));
    };
    let expected_server_proof = secret_proof(secret, &hash_after_msg1);
    if !ct_eq(&expected_server_proof, server_proof) {
        return Err(Error::protocol(
            "EasyTier secure-mode responder proof mismatch",
        ));
    }
    let client_proof = secret_proof(secret, &noise.handshake_hash());
    let msg3 = PeerConnNoiseMsg3Pb {
        a_conn_id_echo: Some(conn_id),
        b_conn_id_echo: Some(b_conn_id),
        secret_proof_32: Some(client_proof),
        secret_digest: config.digest.to_vec(),
    };
    let noise_msg3 = noise
        .write_message3(&msg3.encode())
        .map_err(|e| Error::protocol(format!("EasyTier Noise msg3: {e}")))?;
    write_frame(
        stream,
        PeerHeader {
            from_peer_id: config.my_peer_id,
            to_peer_id: remote_peer_id,
            packet_type: PacketType::NoiseHandshakeMsg3 as u8,
            flags: 0,
            forward_counter: 1,
            reserved: 0,
            len: noise_msg3.len() as u32,
        },
        &noise_msg3,
        None,
        false,
    )?;
    // Join (0) requires a pre-existing local session, which a fresh outbound
    // never has; Create (2) and Sync (1) carry the root key.
    if msg2.action != 1 && msg2.action != 2 {
        return Err(Error::protocol(
            "EasyTier Noise session action cannot be applied without local state",
        ));
    }
    let root = msg2
        .root_key_32
        .as_deref()
        .filter(|key| key.len() == 32)
        .ok_or_else(|| Error::protocol("EasyTier Noise msg2 lacks root key"))?;
    let mut root_key = [0u8; 32];
    root_key.copy_from_slice(root);
    let session = SecureSession::new(
        root_key,
        msg2.b_session_generation,
        msg2.initial_epoch,
        CLIENT_ENCRYPTION_ALGORITHM,
        &msg2.server_encryption_algorithm,
    )
    .map_err(|e| Error::protocol(format!("EasyTier secure session: {e}")))?;
    Ok((session, remote_peer_id))
}

fn connect_and_run(config: &SessionConfig, runtime: &Runtime, deadline: Instant) -> Result<()> {
    let tcp = crate::common::socket::connect_host(
        &config.server,
        config.port,
        remaining(deadline)?.min(Duration::from_secs(8)),
    )
    .map_err(|e| Error::network(format!("EasyTier connect: {e}")))?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(POLL))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    {
        let mut socket = runtime.socket.lock();
        if !runtime.active() {
            return Ok(());
        }
        *socket = Some(tcp.try_clone()?);
    }
    let mut stream = tcp;
    let own_info = RoutePeerInfo {
        peer_id: config.my_peer_id,
        inst_id: config.instance_id,
        ipv4_addr: match config.local.ip {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        },
        network_length: config.local.prefix as u32,
        proxy_cidrs: Vec::new(),
        hostname: Some(config.hostname.clone()),
        version: 1,
        easytier_version: format!("2.7.1-corduit.{}", env!("CARGO_PKG_VERSION")),
        peer_route_id: config.peer_route_id,
        ipv6_addr: match config.local.ip {
            IpAddr::V6(ip) => Some(ip),
            IpAddr::V4(_) => None,
        },
        ipv6_network_length: if config.local.ip.is_ipv6() {
            config.local.prefix as u32
        } else {
            0
        },
        udp_nat_type: 0,
    };
    let handshake = HandshakeMessage {
        magic: proto::MAGIC,
        my_peer_id: config.my_peer_id,
        version: proto::VERSION,
        features: vec!["liveness-echo-v1".to_string()],
        network_name: config.network_name.clone(),
        network_secret_digest: config.digest.to_vec(),
    };
    let handshake_bytes = handshake.encode();
    let send_handshake = |stream: &mut TcpStream| -> Result<()> {
        let header = PeerHeader {
            from_peer_id: config.my_peer_id,
            to_peer_id: 0,
            packet_type: PacketType::HandShake as u8,
            flags: 0,
            forward_counter: 1,
            reserved: 0,
            len: handshake_bytes.len() as u32,
        };
        write_frame(stream, header, &handshake_bytes, None, false)
    };
    if !config.secure_mode {
        send_handshake(&mut stream)?;
    }
    let now = Instant::now();
    let mut state = SessionState {
        seed_peer_id: 0,
        my_session_id: random_u64()?.max(1),
        handshake_done: false,
        handshake_started: now,
        last_handshake: now,
        next_sync: now,
        next_transaction: 1,
        assembler: RpcAssembler::default(),
        rx_raw: Vec::new(),
        incoming: Vec::new(),
        incoming_bytes: 0,
        own_info,
        secure: None,
    };
    if config.secure_mode {
        let (session, remote_peer_id) = secure_handshake(
            &mut stream,
            config,
            deadline.min(Instant::now() + SECURE_HANDSHAKE_TIMEOUT),
        )?;
        state.secure = Some(session);
        state.seed_peer_id = remote_peer_id;
        state.handshake_done = true;
        state.next_sync = Instant::now();
        {
            let mut table = runtime.table.lock();
            table.seed_peer_id = Some(remote_peer_id);
        }
        runtime.changed.notify_all();
    }
    let mut buf = vec![0u8; 8192];
    while runtime.active() {
        // Data plane: poll the inner stack and send outgoing IP packets.
        poll_outgoing(config, runtime, &mut state, &mut stream)?;
        let now = Instant::now();
        if !state.handshake_done {
            if now.duration_since(state.handshake_started) > HANDSHAKE_TIMEOUT {
                return Err(Error::network("EasyTier handshake timed out"));
            }
            if now.duration_since(state.last_handshake) >= HANDSHAKE_RETRY {
                send_handshake(&mut stream)?;
                state.last_handshake = now;
            }
        } else {
            if now >= state.next_sync {
                send_sync_request(config, &mut state, &mut stream, &runtime.table)?;
                state.next_sync = now + SYNC_INTERVAL;
            }
        }
        // Read available bytes and dispatch complete frames.
        match std::io::Read::read(&mut stream, &mut buf) {
            Ok(0) => return Err(Error::network("EasyTier peer closed the connection")),
            Ok(n) => {
                if state.rx_raw.len().saturating_add(n) > MAX_FRAME_BODY + 4 + buf.len() {
                    return Err(Error::protocol("EasyTier receive buffer exceeds limit"));
                }
                state.rx_raw.extend_from_slice(&buf[..n]);
            }
            Err(e) if transient(&e) => {}
            Err(e) => return Err(Error::network(format!("EasyTier read: {e}"))),
        }
        loop {
            if state.rx_raw.len() < 4 {
                break;
            }
            let body_len = u32::from_le_bytes([
                state.rx_raw[0],
                state.rx_raw[1],
                state.rx_raw[2],
                state.rx_raw[3],
            ]) as usize;
            if !(proto::PEER_MANAGER_HEADER_SIZE..=MAX_FRAME_BODY).contains(&body_len) {
                return Err(Error::protocol(format!(
                    "EasyTier frame length {body_len} out of range"
                )));
            }
            if state.rx_raw.len() < 4 + body_len {
                break;
            }
            let frame: Vec<u8> = state.rx_raw[4..4 + body_len].to_vec();
            state.rx_raw.drain(..4 + body_len);
            if let Err(err) = handle_frame(config, runtime, &mut state, &mut stream, &frame) {
                tracing::debug!(%err, "EasyTier frame dropped");
            }
        }
    }
    Ok(())
}

fn send_sync_request(
    config: &SessionConfig,
    state: &mut SessionState,
    stream: &mut TcpStream,
    table: &Mutex<RouteTable>,
) -> Result<()> {
    if state.seed_peer_id == 0 {
        return Ok(());
    }
    let seed = state.seed_peer_id;
    let _ = table;
    let request = SyncRouteInfoRequest {
        my_peer_id: config.my_peer_id,
        my_session_id: state.my_session_id,
        is_initiator: true,
        peer_infos: vec![state.own_info.clone()],
        conn_peer_infos: vec![PeerConnInfo {
            peer_id: config.my_peer_id,
            version: 1,
            connected_peer_ids: vec![seed],
        }],
        has_peer_infos: true,
        has_conn_info: true,
    };
    let request_bytes = proto::encode_rpc_request(&request.encode(), 3000);
    let transaction = state.next_transaction;
    state.next_transaction += 1;
    let packet = RpcPacket {
        from_peer: config.my_peer_id,
        to_peer: seed,
        transaction_id: transaction,
        descriptor: Some(proto::ospf_descriptor(&config.network_name)),
        body: request_bytes,
        is_request: true,
        total_pieces: 1,
        piece_idx: 0,
        trace_id: 0,
        compression_info: Some(RpcCompressionInfo {
            algo: RPC_COMPRESSION_NONE,
            accepted_algo: RPC_COMPRESSION_NONE,
        }),
    };
    send_rpc_pieces(stream, config, state, config.my_peer_id, seed, packet)
}

fn poll_outgoing(
    config: &SessionConfig,
    runtime: &Runtime,
    state: &mut SessionState,
    stream: &mut TcpStream,
) -> Result<()> {
    let (packets, deliveries) = {
        let mut stack = runtime.link.stack.lock();
        let incoming = std::mem::take(&mut state.incoming);
        state.incoming_bytes = 0;
        let (packets, deliveries, changed) = stack.poll(incoming);
        if changed {
            runtime.link.changed.notify_all();
        }
        (packets, deliveries)
    };
    for reply in deliveries {
        reply.deliver();
    }
    for packet in packets {
        if packet.len() > config.mtu {
            continue;
        }
        let Some(dst) = destination_ip(&packet) else {
            continue;
        };
        let Some(peer_id) = runtime.table.lock().route_peer(dst) else {
            continue;
        };
        let header = PeerHeader {
            from_peer_id: config.my_peer_id,
            to_peer_id: peer_id,
            packet_type: PacketType::Data as u8,
            flags: 0,
            forward_counter: 1,
            reserved: 0,
            len: packet.len() as u32,
        };
        write_packet_frame(config, state, stream, header, &packet, true)?;
    }
    Ok(())
}

fn handle_frame(
    config: &SessionConfig,
    runtime: &Runtime,
    state: &mut SessionState,
    stream: &mut TcpStream,
    frame: &[u8],
) -> Result<()> {
    let header =
        PeerHeader::decode(frame).ok_or_else(|| Error::protocol("EasyTier short peer header"))?;
    if header.from_peer_id == 0 || header.len as usize > MAX_FRAME_BODY {
        return Err(Error::protocol("EasyTier peer header has invalid fields"));
    }
    if header.reserved != 0 && header.flags & (FLAG_LIVENESS_PROBE | FLAG_LIVENESS_ECHO) == 0 {
        return Err(Error::protocol("EasyTier peer header has an invalid token"));
    }
    let wire_payload_len = frame.len() - proto::PEER_MANAGER_HEADER_SIZE;
    if header.len as usize > wire_payload_len {
        return Err(Error::protocol("EasyTier payload length exceeds frame"));
    }
    let mut payload = frame[proto::PEER_MANAGER_HEADER_SIZE..].to_vec();
    let packet_type = header.packet_type;
    let skip_encryption = matches!(
        packet_type,
        x if x == PacketType::HandShake as u8
            || x == PacketType::Ping as u8
            || x == PacketType::Pong as u8
            || x == PacketType::NoiseHandshakeMsg1 as u8
            || x == PacketType::NoiseHandshakeMsg2 as u8
            || x == PacketType::NoiseHandshakeMsg3 as u8
    );
    let mut flags = header.flags;
    if skip_encryption && header.flags & FLAG_ENCRYPTED != 0 {
        return Err(Error::protocol(
            "EasyTier control frame must be unencrypted",
        ));
    }
    if !skip_encryption {
        if config.secure_mode {
            let session = state
                .secure
                .as_mut()
                .ok_or_else(|| Error::protocol("EasyTier secure session not established"))?;
            session
                .decrypt_payload(
                    header.from_peer_id,
                    header.to_peer_id,
                    &mut flags,
                    &mut payload,
                )
                .map_err(|e| Error::protocol(format!("EasyTier secure decrypt: {e}")))?;
        } else {
            config
                .cipher
                .decrypt(&mut flags, &mut payload)
                .map_err(|e| Error::protocol(format!("EasyTier decrypt: {e}")))?;
        }
    }
    if header.len as usize != payload.len() {
        return Err(Error::protocol("EasyTier payload length mismatch"));
    }
    match packet_type {
        x if x == PacketType::HandShake as u8 => {
            if state.handshake_done {
                return Ok(());
            }
            let response = HandshakeMessage::decode(&payload)
                .map_err(|e| Error::protocol(format!("EasyTier handshake: {e}")))?;
            if response.magic != proto::MAGIC
                || response.my_peer_id == 0
                || response.my_peer_id == config.my_peer_id
                || response.version != proto::VERSION
                || response.network_name != config.network_name
                || response.network_secret_digest.as_slice() != config.digest
            {
                return Err(Error::protocol("EasyTier handshake rejected"));
            }
            state.seed_peer_id = response.my_peer_id;
            state.handshake_done = true;
            state.next_sync = Instant::now();
            {
                let mut table = runtime.table.lock();
                table.seed_peer_id = Some(state.seed_peer_id);
            }
            runtime.changed.notify_all();
        }
        x if x == PacketType::Ping as u8 => {
            let header = PeerHeader {
                from_peer_id: header.from_peer_id,
                to_peer_id: header.to_peer_id,
                packet_type: PacketType::Pong as u8,
                flags: header.flags,
                forward_counter: header.forward_counter,
                reserved: header.reserved,
                len: payload.len() as u32,
            };
            write_frame(stream, header, &payload, None, false)?;
        }
        x if x == PacketType::Pong as u8 => {}
        x if x == PacketType::Data as u8 => {
            if header.to_peer_id != 0 && header.to_peer_id != config.my_peer_id {
                return Ok(());
            }
            if !payload.is_empty()
                && payload.len() <= config.mtu
                && state.incoming.len() < MAX_INCOMING_PACKETS
                && state.incoming_bytes.saturating_add(payload.len()) <= MAX_INCOMING_BYTES
            {
                state.incoming_bytes += payload.len();
                state.incoming.push(payload);
            }
        }
        x if x == PacketType::RpcReq as u8 => {
            let packet = RpcPacket::decode(&payload)
                .map_err(|e| Error::protocol(format!("EasyTier RpcReq: {e}")))?;
            let Some(packet) = state.assembler.feed(packet) else {
                return Ok(());
            };
            let Some(descriptor) = packet.descriptor.clone() else {
                return Ok(());
            };
            if descriptor.service_name != "OspfRouteRpc" || descriptor.method_index != 1 {
                return Ok(());
            }
            let request_bytes = proto::decode_rpc_request(&packet.body)
                .map_err(|e| Error::protocol(format!("EasyTier RpcRequest: {e}")))?;
            let request = SyncRouteInfoRequest::decode(&request_bytes)
                .map_err(|e| Error::protocol(format!("EasyTier SyncRouteInfo: {e}")))?;
            let from_peer = packet.from_peer;
            if from_peer == state.seed_peer_id || state.seed_peer_id == 0 {
                let mut table = runtime.table.lock();
                let mut changed = false;
                for info in request.peer_infos {
                    if info.peer_id == config.my_peer_id {
                        continue;
                    }
                    if info.peer_id == state.seed_peer_id {
                        table.seed_peer_id = Some(info.peer_id);
                    }
                    changed |= table.update_peer(info);
                }
                table.seed_session_id = request.my_session_id;
                drop(table);
                if changed {
                    runtime.changed.notify_all();
                }
                runtime.changed.notify_all();
            }
            let response = SyncRouteInfoResponse {
                is_initiator: true,
                session_id: state.my_session_id,
                error: None,
                missing_peer_ids: Vec::new(),
                missing_conn_peer_ids: Vec::new(),
            };
            let response_packet = RpcPacket {
                from_peer: config.my_peer_id,
                to_peer: from_peer,
                transaction_id: packet.transaction_id,
                descriptor: Some(descriptor),
                body: proto::encode_rpc_response(&response.encode()),
                is_request: false,
                total_pieces: 1,
                piece_idx: 0,
                trace_id: packet.trace_id,
                compression_info: Some(RpcCompressionInfo {
                    algo: RPC_COMPRESSION_NONE,
                    accepted_algo: RPC_COMPRESSION_NONE,
                }),
            };
            send_rpc_pieces(
                stream,
                config,
                state,
                config.my_peer_id,
                from_peer,
                response_packet,
            )?;
        }
        x if x == PacketType::RpcResp as u8 => {
            let packet = RpcPacket::decode(&payload)
                .map_err(|e| Error::protocol(format!("EasyTier RpcResp: {e}")))?;
            let Some(packet) = state.assembler.feed(packet) else {
                return Ok(());
            };
            let Some(descriptor) = &packet.descriptor else {
                return Ok(());
            };
            if descriptor.service_name != "OspfRouteRpc" || descriptor.method_index != 1 {
                return Ok(());
            }
            let response_bytes = proto::decode_rpc_response(&packet.body)
                .map_err(|e| Error::protocol(format!("EasyTier RpcResponse: {e}")))?;
            let response = SyncRouteInfoResponse::decode(&response_bytes)
                .map_err(|e| Error::protocol(format!("EasyTier route response: {e}")))?;
            if let Some(error) = response.error {
                if error == 1 {
                    return Err(Error::protocol("EasyTier route session stopped"));
                }
                return Ok(());
            }
            if packet.from_peer == state.seed_peer_id && state.seed_peer_id != 0 {
                let mut table = runtime.table.lock();
                table.seed_session_id = response.session_id;
                let ready = table.seed_ready();
                drop(table);
                if ready {
                    runtime.changed.notify_all();
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn destination_ip(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ))),
        6 if packet.len() >= 40 => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[24..40]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

impl Drop for EasytierOutbound {
    fn drop(&mut self) {
        if let Some(link) = self.link.get_mut().take() {
            link.stop();
        }
    }
}

impl OutboundProxy for EasytierOutbound {
    fn connect(&self) -> Result<()> {
        self.connected(Instant::now() + SETUP, &CancellationToken::new())
            .map(drop)
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(link) = self.link.lock().take() {
            link.stop();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        true
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        let remote = link.destination(target, deadline)?;
        link.exchange(remote, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let deadline = Instant::now() + SETUP;
        let link = self.connected(deadline, &CancellationToken::new())?;
        let remote = link.destination(target, deadline)?;
        link.submit(target, data, sink, remote)
    }

    fn test_http_latency(&self, url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(url, timeout)?;
        let deadline = Instant::now() + probe.remaining()?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let token = CancellationToken::new();
        let link = self.connected(deadline, &token)?;
        let remote = link.destination(&target, deadline)?;
        let stream = link.tcp(remote, deadline, &token, Some(deadline))?;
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
        let deadline = Instant::now() + SETUP;
        let token = cancellation_for(connection.as_ref());
        let link = self.connected(deadline, &token)?;
        let peer = link.destination(&target, deadline)?;
        let stream = link.tcp(peer, deadline, &token, None)?;
        if let Some(tracked) = &connection {
            tracked.set_destination_ip(Some(peer.ip().to_string()));
        }
        relay_streams!(inbound, stream, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::easytier::proto::{
        PEER_MANAGER_HEADER_SIZE, decode_rpc_request, decode_rpc_response, encode_rpc_request,
        encode_rpc_response,
    };
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn peer_endpoint_parser_accepts_tcp_and_ipv6_forms() {
        assert_eq!(
            parse_peer_endpoint("tcp://127.0.0.1:11010", 1).unwrap(),
            ("127.0.0.1".to_string(), 11010)
        );
        assert_eq!(
            parse_peer_endpoint("[2001:db8::1]", 11010).unwrap(),
            ("2001:db8::1".to_string(), 11010)
        );
        assert!(parse_peer_endpoint("udp://127.0.0.1:11010", 1).is_err());
    }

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

    fn build_udp_packet(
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

    fn write_server_frame(
        stream: &mut TcpStream,
        header: PeerHeader,
        payload: &[u8],
        cipher: Option<&PacketCipher>,
        encrypt: bool,
    ) {
        let mut header = header;
        let mut payload = payload.to_vec();
        let plain_len = payload.len();
        if encrypt {
            let mut flags = 0u8;
            cipher.unwrap().encrypt(&mut flags, &mut payload).unwrap();
            header.flags = flags;
        }
        header.len = plain_len as u32;
        let body_len = PEER_MANAGER_HEADER_SIZE + payload.len();
        let mut frame = Vec::with_capacity(4 + body_len);
        frame.extend_from_slice(&(body_len as u32).to_le_bytes());
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(&payload);
        stream.write_all(&frame).unwrap();
        stream.flush().unwrap();
    }

    struct MockEasyTier {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for MockEasyTier {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn spawn_mock_easytier(secret: &str, network: &str, digest: [u8; 32]) -> MockEasyTier {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_thread = seen.clone();
        let cipher = PacketCipher::new(secret, EncryptionAlgorithm::AesGcm, true);
        let network = network.to_string();
        let handle = std::thread::spawn(move || {
            let mut stream: Option<TcpStream> = None;
            while !stop_thread.load(Ordering::Acquire) {
                if stream.is_none() {
                    match listener.accept() {
                        Ok((s, _)) => {
                            let _ = s.set_nonblocking(false);
                            s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
                            s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                            stream = Some(s);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                let s = stream.as_mut().unwrap();
                let mut buf = [0u8; 8192];
                let n = match std::io::Read::read(s, &mut buf) {
                    Ok(0) => {
                        stream = None;
                        continue;
                    }
                    Ok(n) => n,
                    Err(e) if transient(&e) => continue,
                    Err(_) => {
                        stream = None;
                        continue;
                    }
                };
                // Process one or more frames from this read.
                let mut raw = buf[..n].to_vec();
                loop {
                    if raw.len() < 4 {
                        break;
                    }
                    let body_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
                    if raw.len() < 4 + body_len {
                        break;
                    }
                    let body = raw[4..4 + body_len].to_vec();
                    raw.drain(..4 + body_len);
                    let header = PeerHeader::decode(&body).unwrap();
                    let mut payload = body[PEER_MANAGER_HEADER_SIZE..].to_vec();
                    let packet_type = header.packet_type;
                    if packet_type == PacketType::HandShake as u8 {
                        let msg = HandshakeMessage::decode(&payload).unwrap();
                        seen_thread
                            .lock()
                            .push(format!("handshake:{}", msg.my_peer_id));
                        assert_eq!(msg.magic, proto::MAGIC);
                        assert_eq!(msg.network_name, network);
                        assert_eq!(msg.network_secret_digest, digest);
                        let reply = HandshakeMessage {
                            magic: proto::MAGIC,
                            my_peer_id: 0x2222,
                            version: proto::VERSION,
                            features: msg.features.clone(),
                            network_name: network.clone(),
                            network_secret_digest: digest.to_vec(),
                        };
                        write_server_frame(
                            s,
                            PeerHeader {
                                from_peer_id: 0x2222,
                                to_peer_id: 0,
                                packet_type: PacketType::HandShake as u8,
                                flags: 0,
                                forward_counter: 1,
                                reserved: 0,
                                len: 0,
                            },
                            &reply.encode(),
                            None,
                            false,
                        );
                    } else if packet_type == PacketType::RpcReq as u8 {
                        let mut flags = header.flags;
                        cipher.decrypt(&mut flags, &mut payload).unwrap();
                        let packet = RpcPacket::decode(&payload).unwrap();
                        let request_bytes = decode_rpc_request(&packet.body).unwrap();
                        let req = SyncRouteInfoRequest::decode(&request_bytes).unwrap();
                        seen_thread
                            .lock()
                            .push(format!("rpc_req:{}:{}", req.my_peer_id, req.is_initiator));
                        let seed_info = RoutePeerInfo {
                            peer_id: 0x2222,
                            inst_id: [1u8; 16],
                            ipv4_addr: Some(Ipv4Addr::new(10, 126, 126, 2)),
                            network_length: 24,
                            hostname: Some("seed".into()),
                            version: 1,
                            easytier_version: "2.7.1".into(),
                            peer_route_id: 1,
                            ..Default::default()
                        };
                        let target_info = RoutePeerInfo {
                            peer_id: 0x3333,
                            inst_id: [2u8; 16],
                            ipv4_addr: Some(Ipv4Addr::new(10, 126, 126, 3)),
                            network_length: 24,
                            hostname: Some("target".into()),
                            version: 1,
                            easytier_version: "2.7.1".into(),
                            peer_route_id: 2,
                            ..Default::default()
                        };
                        let response = SyncRouteInfoResponse {
                            is_initiator: false,
                            session_id: 0x7777,
                            error: None,
                            missing_peer_ids: Vec::new(),
                            missing_conn_peer_ids: Vec::new(),
                        };
                        let response_packet = RpcPacket {
                            from_peer: 0x2222,
                            to_peer: req.my_peer_id,
                            transaction_id: packet.transaction_id,
                            descriptor: packet.descriptor.clone(),
                            body: encode_rpc_response(&response.encode()),
                            is_request: false,
                            total_pieces: 1,
                            piece_idx: 0,
                            trace_id: 0,
                            compression_info: Some(RpcCompressionInfo {
                                algo: RPC_COMPRESSION_NONE,
                                accepted_algo: RPC_COMPRESSION_NONE,
                            }),
                        };
                        write_server_frame(
                            s,
                            PeerHeader {
                                from_peer_id: 0x2222,
                                to_peer_id: req.my_peer_id,
                                packet_type: PacketType::RpcResp as u8,
                                flags: 0,
                                forward_counter: 1,
                                reserved: 0,
                                len: 0,
                            },
                            &response_packet.encode(),
                            Some(&cipher),
                            true,
                        );
                        let server_request = SyncRouteInfoRequest {
                            my_peer_id: 0x2222,
                            my_session_id: 0x7777,
                            is_initiator: false,
                            peer_infos: vec![seed_info, target_info],
                            conn_peer_infos: vec![PeerConnInfo {
                                peer_id: 0x2222,
                                version: 1,
                                connected_peer_ids: vec![req.my_peer_id],
                            }],
                            has_peer_infos: true,
                            has_conn_info: true,
                        };
                        let request_packet = RpcPacket {
                            from_peer: 0x2222,
                            to_peer: req.my_peer_id,
                            transaction_id: 100,
                            descriptor: Some(proto::ospf_descriptor(&network)),
                            body: encode_rpc_request(&server_request.encode(), 3000),
                            is_request: true,
                            total_pieces: 1,
                            piece_idx: 0,
                            trace_id: 0,
                            compression_info: Some(RpcCompressionInfo {
                                algo: RPC_COMPRESSION_NONE,
                                accepted_algo: RPC_COMPRESSION_NONE,
                            }),
                        };
                        write_server_frame(
                            s,
                            PeerHeader {
                                from_peer_id: 0x2222,
                                to_peer_id: req.my_peer_id,
                                packet_type: PacketType::RpcReq as u8,
                                flags: 0,
                                forward_counter: 1,
                                reserved: 0,
                                len: 0,
                            },
                            &request_packet.encode(),
                            Some(&cipher),
                            true,
                        );
                    } else if packet_type == PacketType::Data as u8 {
                        let mut flags = header.flags;
                        cipher.decrypt(&mut flags, &mut payload).unwrap();
                        let Some((src_ip, dst_ip, src_port, dst_port, data)) = parse_udp(&payload)
                        else {
                            continue;
                        };
                        assert_eq!(dst_ip, [10, 126, 126, 3]);
                        seen_thread
                            .lock()
                            .push(format!("data:{}", String::from_utf8_lossy(&data)));
                        let reply = build_udp_packet(
                            [10, 126, 126, 3],
                            src_ip,
                            dst_port,
                            src_port,
                            b"pong",
                        );
                        write_server_frame(
                            s,
                            PeerHeader {
                                from_peer_id: 0x3333,
                                to_peer_id: header.from_peer_id,
                                packet_type: PacketType::Data as u8,
                                flags: 0,
                                forward_counter: 1,
                                reserved: 0,
                                len: 0,
                            },
                            &reply,
                            Some(&cipher),
                            true,
                        );
                    } else if packet_type == PacketType::RpcResp as u8 {
                        let mut flags = header.flags;
                        cipher.decrypt(&mut flags, &mut payload).unwrap();
                        let packet = RpcPacket::decode(&payload).unwrap();
                        let response_bytes = decode_rpc_response(&packet.body).unwrap();
                        let response = SyncRouteInfoResponse::decode(&response_bytes).unwrap();
                        seen_thread.lock().push(format!(
                            "rpc_resp:{}:{}",
                            response.is_initiator, response.session_id
                        ));
                    }
                }
            }
        });
        MockEasyTier {
            addr,
            seen,
            stop,
            handle: Some(handle),
        }
    }

    #[test]
    fn easytier_handshake_route_sync_and_data_path() {
        let network = "mesh";
        let secret = "secret";
        let digest = network_secret_digest(network, secret);
        let server = spawn_mock_easytier(secret, network, digest);
        let mut options = HashMap::new();
        options.insert("network-name".to_string(), Value::from(network));
        options.insert("network-secret".to_string(), Value::from(secret));
        options.insert("local-address".to_string(), Value::from("10.126.126.9/24"));
        options.insert("hostname".to_string(), Value::from("corduit-test"));
        let config = OutboundConfig {
            outbound_type: crate::engine::config::OutboundType::Easytier,
            tag: "ET".to_string(),
            server: Some(server.addr.ip().to_string()),
            port: Some(server.addr.port()),
            options,
        };
        let outbound = EasytierOutbound::new(config).unwrap();
        let reply = outbound
            .relay_udp_packet(
                &TargetAddr::Ip(SocketAddr::new("10.126.126.3".parse().unwrap(), 9999)),
                b"ping",
            )
            .unwrap();
        assert_eq!(reply, b"pong");
        let seen = server.seen.lock().clone();
        assert!(
            seen.iter()
                .any(|s| s == "handshake:1" || s.starts_with("handshake:"))
        );
        assert!(seen.iter().any(|s| s.starts_with("rpc_req:")));
        assert!(seen.iter().any(|s| s == "data:ping"));
        assert!(seen.iter().any(|s| s.starts_with("rpc_resp:true:")));
        outbound.disconnect().unwrap();
    }

    #[test]
    #[ignore = "requires CORDUIT_EASYTIER_CORE pointing to an easytier-core binary"]
    fn easytier_interop_with_reference_node() {
        let exe = std::env::var_os("CORDUIT_EASYTIER_CORE")
            .expect("set CORDUIT_EASYTIER_CORE to the easytier-core binary");
        let port = {
            let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            probe.local_addr().unwrap().port()
        };
        let mut child = std::process::Command::new(exe)
            .args([
                "--network-name",
                "corduit-interop",
                "--network-secret",
                "interop-secret",
                "--no-tun",
                "true",
                "-i",
                "10.126.126.1",
                "--listeners",
                &format!("tcp://127.0.0.1:{port}"),
                "--console-log-level",
                "info",
                "--rpc-portal",
                "0",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn easytier-core");
        let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(200),
                ) {
                    Ok(_) => break,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    Err(error) => panic!("reference node did not listen: {error}"),
                }
            }
            let mut options = HashMap::new();
            options.insert("network-name".to_string(), Value::from("corduit-interop"));
            options.insert("network-secret".to_string(), Value::from("interop-secret"));
            options.insert("local-address".to_string(), Value::from("10.126.126.2/24"));
            options.insert("hostname".to_string(), Value::from("corduit-interop"));
            let config = OutboundConfig {
                outbound_type: crate::engine::config::OutboundType::Easytier,
                tag: "ET-REF".to_string(),
                server: Some("127.0.0.1".to_string()),
                port: Some(port),
                options,
            };
            let outbound = EasytierOutbound::new(config).unwrap();
            outbound.connect().unwrap();
            let link = outbound.link.lock().clone().expect("connected link");
            let table = link.runtime.table.lock();
            assert!(
                table.route_peer("10.126.126.1".parse().unwrap()).is_some(),
                "reference node route missing: {:?}",
                table.peers
            );
            drop(table);
            outbound.disconnect().unwrap();
        }));
        let _ = child.kill();
        let _ = child.wait();
        if let Err(panic) = cleanup {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    #[ignore = "requires CORDUIT_EASYTIER_CORE pointing to an easytier-core binary"]
    fn easytier_secure_mode_interop_with_reference_node() {
        let exe = std::env::var_os("CORDUIT_EASYTIER_CORE")
            .expect("set CORDUIT_EASYTIER_CORE to the easytier-core binary");
        let port = {
            let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            probe.local_addr().unwrap().port()
        };
        let mut child = std::process::Command::new(exe)
            .args([
                "--network-name",
                "corduit-secure",
                "--network-secret",
                "secure-interop-secret",
                "--secure-mode",
                "true",
                "--no-tun",
                "true",
                "-i",
                "10.126.127.1",
                "--listeners",
                &format!("tcp://127.0.0.1:{port}"),
                "--console-log-level",
                "info",
                "--rpc-portal",
                "0",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn easytier-core secure mode");
        let cleanup = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(200),
                ) {
                    Ok(_) => break,
                    Err(_) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(50))
                    }
                    Err(error) => panic!("reference node did not listen: {error}"),
                }
            }
            let mut options = HashMap::new();
            options.insert("network-name".to_string(), Value::from("corduit-secure"));
            options.insert(
                "network-secret".to_string(),
                Value::from("secure-interop-secret"),
            );
            options.insert("secure-mode".to_string(), Value::from(true));
            options.insert("local-address".to_string(), Value::from("10.126.127.2/24"));
            options.insert("hostname".to_string(), Value::from("corduit-secure"));
            let config = OutboundConfig {
                outbound_type: crate::engine::config::OutboundType::Easytier,
                tag: "ET-SECURE-REF".to_string(),
                server: Some("127.0.0.1".to_string()),
                port: Some(port),
                options,
            };
            let outbound = EasytierOutbound::new(config).unwrap();
            outbound.connect().unwrap();
            let link = outbound.link.lock().clone().expect("connected link");
            let table = link.runtime.table.lock();
            assert!(
                table.route_peer("10.126.127.1".parse().unwrap()).is_some(),
                "reference node route missing: {:?}",
                table.peers
            );
            drop(table);
            outbound.disconnect().unwrap();
        }));
        let _ = child.kill();
        let _ = child.wait();
        if let Err(panic) = cleanup {
            std::panic::resume_unwind(panic);
        }
    }
}
