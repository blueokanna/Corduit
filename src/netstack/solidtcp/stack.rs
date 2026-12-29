//! Main TCP/IP stack coordinator

mod relay;
mod tcp_dns;
mod tcp_open;
mod tcp_relay;

use crate::common::LogThrottle;
use crate::flow::sniff::{self, Probe};
use crate::flow::tun_bridge::{Flow, Registration, TcpRejection, UdpBridge};
use crate::netstack::packet_queue::PacketSender;
use crate::netstack::solidtcp::device::DeviceConfig;
use crate::netstack::solidtcp::dns::{
    ClientDnsMode, ClientDnsSettings, DnsHandler, DnsLookup, DnsVerdict, DnsWork, FakeIpPool,
    Transport,
};
use crate::netstack::solidtcp::error::{Result, SolidTcpError};
use crate::netstack::solidtcp::fragment::{Fragment, Reassembly};
use crate::netstack::solidtcp::nat::{NatConfig, NatKey, NatTable};
use crate::netstack::solidtcp::packet::{
    ParsedPacket, TcpFlags, TcpInfo, TransportInfo, build_tcp, build_udp, parse_packet,
};
use crate::netstack::solidtcp::stats::StackStats;
use crate::netstack::solidtcp::tcp::{
    MAX_RECV_WINDOW, TcpAction, TcpConfig, TcpConnection, TcpManager,
};
use crate::netstack::solidtcp::udp::{UdpConfig, UdpManager, UdpSession};
use crate::tun_config::{PreRejection, REJECT_ADDRESS};
#[cfg(test)]
use bytes::BytesMut;
use parking_lot::{Mutex, RwLock};
use smoltcp::wire::IpProtocol;
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, UdpSocket as StdUdpSocket,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(test)]
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// Includes both pending SOCKS negotiations and established streams.
const MAX_TUN_PROXY_CONNECTIONS: usize = 2048;
static TUN_PROXY_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// One slot in the tunnel's connection budget, returned on drop.
struct ProxySlot;

impl ProxySlot {
    fn acquire() -> Option<Self> {
        let mut current = TUN_PROXY_CONNECTIONS.load(Ordering::Acquire);
        loop {
            if current >= MAX_TUN_PROXY_CONNECTIONS {
                return None;
            }
            match TUN_PROXY_CONNECTIONS.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ProxySlot {
    fn drop(&mut self) {
        TUN_PROXY_CONNECTIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How long a UDP association may sit idle before it closes.
///
/// A flow that resumes after this pays one local handshake; leaving the
/// association open forever would hold a server-side socket and thread for a
/// flow that is already gone.
const UDP_ASSOCIATION_IDLE: Duration = Duration::from_secs(120);

struct UdpAssociation {
    socket: StdUdpSocket,
    control: TcpStream,
    feedback: Option<Arc<UdpFeedback>>,
    bridge: std::sync::Weak<UdpBridge>,
}

#[derive(Default)]
struct UdpFeedback {
    session: std::sync::OnceLock<std::sync::Weak<RwLock<UdpSession>>>,
    last: Mutex<Option<Instant>>,
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        let _ = self.control.shutdown(Shutdown::Both);
    }
}

impl UdpAssociation {
    fn frame(
        dst_addr: SocketAddr,
        domain: Option<&str>,
        payload: &[u8],
        original: &[u8],
    ) -> crate::common::datagram::Frame {
        let domain = domain.filter(|name| name.len() <= u8::MAX as usize);
        let header = domain.map_or(if dst_addr.is_ipv4() { 10 } else { 22 }, |name| {
            7 + name.len()
        });
        let mut framed =
            crate::common::datagram::Frame::with_capacity(payload.len() + header + original.len());
        framed.extend_from_slice(&[0x00, 0x00, 0x00]);

        match domain {
            Some(domain) => {
                framed.push(0x03);
                framed.push(domain.len() as u8);
                framed.extend_from_slice(domain.as_bytes());
            }
            None => match dst_addr.ip() {
                IpAddr::V4(ip) => {
                    framed.push(0x01);
                    framed.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    framed.push(0x04);
                    framed.extend_from_slice(&ip.octets());
                }
            },
        }
        framed.extend_from_slice(&dst_addr.port().to_be_bytes());
        framed.extend_from_slice(payload);
        // Private metadata after the wire range, never sent to the SOCKS server.
        framed.extend_from_slice(original);

        framed
    }

    fn send(&self, frame: crate::common::datagram::Frame, original_len: usize) -> Result<()> {
        let wire_len = frame.len() - original_len;
        if let Some(bridge) = self.bridge.upgrade() {
            bridge.send(frame, wire_len, || (&self.control).write_all(&[1]))?;
        } else if self.socket.send(&frame[..wire_len])? != wire_len {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "Partial UDP datagram write").into(),
            );
        }
        Ok(())
    }
}

/// Length of the SOCKS5 UDP request header at the front of `datagram`.
///
/// `None` when the datagram is too short or carries an address type the relay
/// cannot have produced.
fn socks5_udp_header_len(datagram: &[u8]) -> Option<usize> {
    if datagram.get(..3)? != [0, 0, 0] {
        return None;
    }
    let header = match *datagram.get(3)? {
        0x01 => 10,
        0x03 => 7 + usize::from(std::num::NonZeroU8::new(*datagram.get(4)?)?.get()),
        0x04 => 22,
        _ => return None,
    };
    (datagram.len() >= header).then_some(header)
}

const PROXY_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(60);
const FAKE_IP_MISS_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Whether a socket error just means "nothing happened yet".
///
/// A socket read/write timeout surfaces as `EAGAIN` on Unix (Android, Linux,
/// macOS — decoded as [`io::ErrorKind::WouldBlock`], textually "Try again")
/// and as `WSAETIMEDOUT` ([`io::ErrorKind::TimedOut`]) on Windows, so a relay
/// that only tolerates one of the two drops healthy connections the moment they
/// go quiet. `Interrupted` belongs here as well: `EINTR` is a signal artefact,
/// not a failure.
fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

#[cfg(any(target_os = "android", target_env = "ohos"))]
pub use crate::platform::{
    clear_protect_callback, has_protect_callback, protect_socket, set_protect_callback,
};

#[derive(Debug, Clone)]
pub struct StackConfig {
    pub device: DeviceConfig,
    pub tcp: TcpConfig,
    pub udp: UdpConfig,
    pub nat: NatConfig,
    pub dns: ClientDnsSettings,
    pub proxy_addr: SocketAddr,
    /// Credentials for the engine's own SOCKS5 inbound, when the profile
    /// configures `general.authentication` (RFC 1929).
    pub proxy_credentials: Option<(String, String)>,
    pub dns_intercept: bool,
    pub cleanup_interval: Duration,
}

impl Default for StackConfig {
    fn default() -> Self {
        Self {
            device: DeviceConfig::default(),
            tcp: TcpConfig::default(),
            udp: UdpConfig::default(),
            nat: NatConfig::default(),
            dns: ClientDnsSettings::default(),
            proxy_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7890),
            proxy_credentials: None,
            dns_intercept: true,
            cleanup_interval: Duration::from_secs(5),
        }
    }
}

pub struct StackBuilder {
    config: StackConfig,
    dns_rule_filter: Option<crate::tun_config::FakeIpMatcher>,
    adapter_broadcast: Option<Ipv4Addr>,
}

impl StackBuilder {
    pub fn new() -> Self {
        Self {
            config: StackConfig::default(),
            dns_rule_filter: None,
            adapter_broadcast: None,
        }
    }

    pub fn proxy_port(mut self, port: u16) -> Self {
        self.config.proxy_addr.set_port(port);
        self
    }

    pub fn proxy_addr(mut self, addr: SocketAddr) -> Self {
        self.config.proxy_addr = addr;
        self
    }

    /// Credentials for the local SOCKS5 inbound, when the profile requires
    /// authentication; without them a TUN build cannot even complete the
    /// method negotiation and every flow fails.
    pub fn proxy_auth(mut self, username: String, password: String) -> Self {
        self.config.proxy_credentials = Some((username, password));
        self
    }

    pub fn mtu(mut self, mtu: usize) -> Self {
        self.config.device.mtu = mtu;
        self
    }

    /// Exclude the adapter's directed broadcast even with a different Fake-IP prefix.
    pub fn adapter_broadcast(mut self, broadcast: Option<Ipv4Addr>) -> Self {
        self.adapter_broadcast = broadcast;
        self
    }

    pub fn dns_intercept(mut self, enable: bool) -> Self {
        self.config.dns_intercept = enable;
        self
    }

    /// How the intercepted DNS is answered.
    ///
    /// Replaces the old `fake_ip_range(start, size)` setter: the range, the mode
    /// and the filter are one decision, and splitting them across two setters is
    /// how a stack ends up in `normal` mode while still holding a fake pool.
    pub fn client_dns(mut self, settings: ClientDnsSettings) -> Self {
        self.config.dns = settings;
        self
    }

    pub(crate) fn dns_rule_filter(
        mut self,
        filter: Option<crate::tun_config::FakeIpMatcher>,
    ) -> Self {
        self.dns_rule_filter = filter;
        self
    }

    pub fn tcp_timeout(mut self, timeout: Duration) -> Self {
        self.config.tcp.idle_timeout = timeout;
        self
    }

    pub fn udp_timeout(mut self, timeout: Duration) -> Self {
        self.config.udp.session_timeout = timeout;
        self
    }

    pub fn try_build(self) -> Result<SolidStack> {
        SolidStack::try_new_with_dns_filter(
            self.config,
            self.dns_rule_filter,
            self.adapter_broadcast,
        )
    }

    pub fn build(self) -> SolidStack {
        self.try_build()
            .expect("invalid SolidTCP stack configuration")
    }
}

impl Default for StackBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Main TCP/IP stack
pub struct SolidStack {
    config: StackConfig,
    tcp_manager: Arc<TcpManager>,
    udp_manager: Arc<UdpManager>,
    nat_table: Arc<NatTable>,
    fake_ip_pool: Arc<FakeIpPool>,
    dns_handler: Arc<DnsHandler>,
    stats: Arc<StackStats>,
    running: Arc<AtomicBool>,
    tun_tx: Option<PacketSender>,
    fake_ip_miss_log: Arc<LogThrottle>,
    budget_log: LogThrottle,
    // The synthetic rejection address never opens a UDP association. Bound
    // its feedback separately, including when it falls outside the Fake-IP pool.
    reject_udp: Mutex<crate::common::lru::LruCache<NatKey, Instant>>,
    udp_relays: relay::Relays,
    tcp_dns: tcp_dns::Workers,
    tcp_dialers: tcp_open::Dialers,
    tcp_relays: Arc<tcp_relay::Pool>,
    fragments: Mutex<Reassembly>,
    lifecycle: Mutex<()>,
}

pub(crate) enum PacketInput {
    Original(ParsedPacket),
    Buffered,
    Reassembled(Vec<u8>, ParsedPacket),
}

pub(crate) struct UdpDnsLookup {
    src: SocketAddr,
    dst: SocketAddr,
    lookup: DnsLookup,
}

impl UdpDnsLookup {
    pub(crate) fn budget(&self) -> Duration {
        self.lookup.budget()
    }

    pub(crate) fn resolve(&self, stack: &SolidStack, deadline: Instant) -> Result<DnsVerdict> {
        self.lookup.resolve(&stack.dns_handler, Some(deadline))
    }

    pub(crate) fn fail(&self, stack: &SolidStack) -> Result<()> {
        self.reply(stack, self.lookup.failure()?)
    }

    pub(crate) fn reply(&self, stack: &SolidStack, verdict: DnsVerdict) -> Result<()> {
        stack.reply_udp_dns(self.src, self.dst, verdict)
    }
}

struct UdpInput<'a> {
    src: SocketAddr,
    dst: SocketAddr,
    payload: &'a [u8],
    headers: &'a [u8],
    dscp: u8,
}

impl<'a> UdpInput<'a> {
    fn new(parsed: &ParsedPacket, raw: &'a [u8]) -> Result<Self> {
        let invalid = || SolidTcpError::InvalidPacket("Invalid UDP packet".into());
        let TransportInfo::Udp(info) = &parsed.transport else {
            return Err(invalid());
        };
        let (headers, body) = raw
            .split_at_checked(parsed.payload_offset + 8)
            .ok_or_else(invalid)?;
        Ok(Self {
            src: parsed.src_socket().ok_or_else(invalid)?,
            dst: parsed.dst_socket().ok_or_else(invalid)?,
            payload: body.get(..info.payload_len).ok_or_else(invalid)?,
            headers,
            dscp: parsed.dscp,
        })
    }
}

impl Drop for SolidStack {
    fn drop(&mut self) {
        if self.is_running() {
            self.stop();
        }
    }
}

impl SolidStack {
    pub fn new(config: StackConfig) -> Self {
        Self::try_new(config).expect("invalid SolidTCP stack configuration")
    }

    pub fn try_new(config: StackConfig) -> Result<Self> {
        Self::try_new_with_dns_filter(config, None, None)
    }

    fn try_new_with_dns_filter(
        mut config: StackConfig,
        filter: Option<crate::tun_config::FakeIpMatcher>,
        adapter_broadcast: Option<Ipv4Addr>,
    ) -> Result<Self> {
        config.nat.validate()?;
        let mtu_mss = config
            .device
            .mtu
            .saturating_sub(60)
            .clamp(1, usize::from(u16::MAX));
        config.tcp.mss = config.tcp.mss.min(mtu_mss as u16);
        let fake_ip_pool = Arc::new(FakeIpPool::for_tun(
            config.dns.fake_ip.clone(),
            adapter_broadcast,
        )?);
        let dns_handler = Arc::new(DnsHandler::from_owned(
            Arc::clone(&fake_ip_pool),
            std::mem::take(&mut config.dns),
            filter,
        ));

        let stats = Arc::new(StackStats::new());
        Ok(Self {
            tcp_manager: Arc::new(TcpManager::with_stats(
                config.tcp.clone(),
                Arc::clone(&stats),
            )),
            udp_manager: Arc::new(UdpManager::with_stats(
                config.udp.clone(),
                Arc::clone(&stats),
            )),
            nat_table: Arc::new(NatTable::try_with_config(config.nat.clone())?),
            fake_ip_pool,
            dns_handler,
            stats,
            running: Arc::new(AtomicBool::new(false)),
            tun_tx: None,
            fake_ip_miss_log: Arc::new(LogThrottle::new(FAKE_IP_MISS_LOG_INTERVAL)),
            budget_log: LogThrottle::new(Duration::from_secs(5)),
            reject_udp: Mutex::new(crate::common::lru::LruCache::new(
                std::num::NonZeroUsize::new(1024).unwrap(),
            )),
            udp_relays: relay::Relays::default(),
            tcp_dns: tcp_dns::Workers::default(),
            tcp_dialers: tcp_open::Dialers::default(),
            tcp_relays: Arc::default(),
            fragments: Mutex::default(),
            lifecycle: Mutex::new(()),
            config,
        })
    }

    pub fn with_defaults() -> Self {
        Self::new(StackConfig::default())
    }
    pub fn builder() -> StackBuilder {
        StackBuilder::new()
    }

    pub fn set_tun_tx(&mut self, tx: impl Into<PacketSender>) {
        self.tun_tx = Some(tx.into());
    }
    pub fn tun_tx(&self) -> Option<&PacketSender> {
        self.tun_tx.as_ref()
    }

    pub fn start(&self) {
        let _guard = self.lifecycle.lock();
        self.running.store(true, Ordering::Release);
        info!("SolidStack started");
    }

    pub fn stop(&self) {
        let _guard = self.lifecycle.lock();
        self.running.store(false, Ordering::Release);
        self.clear_fragments();
        self.tcp_manager.abort_all();
        self.tcp_dialers.stop();
        self.tcp_relays.stop();
        self.udp_relays.stop();
        self.reject_udp.lock().clear();
        self.udp_manager.close_all();
        self.nat_table.clear();
        info!("SolidStack stopped");
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    pub fn stats(&self) -> &Arc<StackStats> {
        &self.stats
    }
    pub fn tcp_manager(&self) -> &Arc<TcpManager> {
        &self.tcp_manager
    }
    pub fn udp_manager(&self) -> &Arc<UdpManager> {
        &self.udp_manager
    }
    pub fn nat_table(&self) -> &Arc<NatTable> {
        &self.nat_table
    }
    pub fn fake_ip_pool(&self) -> &Arc<FakeIpPool> {
        &self.fake_ip_pool
    }
    pub fn dns_handler(&self) -> &Arc<DnsHandler> {
        &self.dns_handler
    }
    pub fn proxy_port(&self) -> u16 {
        self.config.proxy_addr.port()
    }
    pub fn proxy_addr(&self) -> SocketAddr {
        self.config.proxy_addr
    }

    pub fn connection_count(&self) -> usize {
        self.tcp_manager.connection_count() + self.udp_manager.session_count()
    }

    pub fn process_packet(&self, packet: &[u8]) -> Result<()> {
        match self.decode_ingress(packet) {
            Ok(PacketInput::Original(parsed)) => self.process_decoded(packet, Ok(parsed)),
            Ok(PacketInput::Reassembled(bytes, parsed)) => self.process_decoded(&bytes, Ok(parsed)),
            Ok(PacketInput::Buffered) => Ok(()),
            Err(error) => self.process_decoded(packet, Err(error)),
        }
    }

    pub(crate) fn decode_ingress(&self, packet: &[u8]) -> Result<PacketInput> {
        if !self.is_running() {
            return Ok(PacketInput::Buffered);
        }
        self.stats.record_received(packet.len());
        let error = match parse_packet(packet) {
            Ok(parsed) => return Ok(PacketInput::Original(parsed)),
            Err(error) => error,
        };
        let Some(fragment) = Fragment::parse(packet) else {
            return Err(error);
        };
        let bytes = {
            let mut pending = self.fragments.lock();
            if !self.is_running() {
                return Ok(PacketInput::Buffered);
            }
            pending.insert(fragment, Instant::now())?
        };
        let Some(bytes) = bytes else {
            return Ok(PacketInput::Buffered);
        };
        let parsed = parse_packet(&bytes)?;
        Ok(PacketInput::Reassembled(bytes, parsed))
    }

    pub(crate) fn clear_fragments(&self) {
        *self.fragments.lock() = Reassembly::default();
    }

    pub(crate) fn process_decoded(
        &self,
        packet: &[u8],
        parsed: Result<ParsedPacket>,
    ) -> Result<()> {
        if !self.is_running() {
            return Ok(());
        }
        let parsed = match parsed {
            Ok(p) => p,
            Err(e) => {
                self.stats.record_parse_error();
                debug!("Packet parse error: {}", e);
                return Ok(());
            }
        };

        debug!(
            "Packet: {:?} {} -> {} proto={:?}",
            parsed.version, parsed.src_addr, parsed.dst_addr, parsed.protocol
        );

        match parsed.protocol {
            IpProtocol::Tcp => {
                self.stats.record_tcp();
                self.handle_tcp_packet(&parsed, packet)
            }
            IpProtocol::Udp => self.handle_udp_packet(&parsed, packet),
            IpProtocol::Icmp => {
                self.stats.record_icmp();
                Ok(())
            }
            _ => {
                self.stats.record_other();
                Ok(())
            }
        }
    }

    fn handle_tcp_packet(&self, parsed: &ParsedPacket, raw: &[u8]) -> Result<()> {
        let tcp_info = match &parsed.transport {
            TransportInfo::Tcp(info) => info,
            _ => return Ok(()),
        };

        let src_addr = parsed
            .src_socket()
            .ok_or_else(|| SolidTcpError::InvalidPacket("Missing source address".to_string()))?;
        let dst_addr = parsed.dst_socket().ok_or_else(|| {
            SolidTcpError::InvalidPacket("Missing destination address".to_string())
        })?;

        let end = parsed.payload_offset + parsed.payload_len;
        let payload = raw
            .get(end - tcp_info.payload_len..end)
            .ok_or_else(|| SolidTcpError::InvalidPacket("Truncated TCP payload".into()))?;

        debug!(
            "TCP: {} -> {} flags={:?} seq={} ack={} payload_len={}",
            src_addr,
            dst_addr,
            tcp_info.flags,
            tcp_info.seq,
            tcp_info.ack,
            payload.len()
        );

        if tcp_info.flags.syn && !tcp_info.flags.ack {
            return self.handle_tcp_syn(src_addr, dst_addr, tcp_info, parsed);
        }

        if let Some(conn) = self.tcp_manager.get_connection(src_addr, dst_addr) {
            self.process_tcp_segment(&conn, tcp_info, payload)?;
        } else if !tcp_info.flags.rst
            && !self
                .tcp_manager
                .suppress_reset(NatKey::new(src_addr, dst_addr))
        {
            debug!(
                "No connection for packet, sending RST: {} -> {}",
                src_addr, dst_addr
            );
            self.send_tcp_packet(
                dst_addr,
                src_addr,
                tcp_info.ack,
                tcp_info.seq.wrapping_add(1),
                TcpFlags::rst_ack(),
                MAX_RECV_WINDOW,
                &[],
                None,
            )?;
        }

        Ok(())
    }

    fn handle_tcp_syn(
        &self,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        tcp_info: &TcpInfo,
        parsed: &ParsedPacket,
    ) -> Result<()> {
        if let Some(conn) = self.tcp_manager.get_connection(src_addr, dst_addr) {
            let (our_seq, their_seq, mss, window) = {
                let conn = conn.read();
                (
                    conn.snd_nxt().wrapping_sub(1),
                    conn.rcv_nxt(),
                    conn.mss(),
                    conn.recv_window() as u16,
                )
            };
            self.send_tcp_packet(
                dst_addr,
                src_addr,
                our_seq,
                their_seq,
                TcpFlags::syn_ack(),
                window,
                &[],
                Some(mss),
            )?;
            return Ok(());
        }

        // The configured DNS endpoint may itself be a reserved address in the pool.
        let local_dns =
            self.config.dns_intercept && self.dns_handler.intercepts(Transport::Tcp, dst_addr);
        let fake_ip = match dst_addr.ip() {
            IpAddr::V4(ip) if !local_dns && self.fake_ip_pool.is_fake_ip(ip) => Some(ip),
            _ => None,
        };
        let domain = fake_ip.and_then(|ip| self.fake_ip_pool.lookup(ip));
        let observed_domain = if !local_dns && fake_ip.is_none() {
            self.dns_handler.observed_domain(dst_addr.ip())
        } else {
            None
        };

        if !local_dns
            && let Some(rules) = self.dns_handler.pre_matcher()
            && let Some(policy) = rules.reject_syn(
                src_addr,
                domain.as_deref().or(observed_domain.as_deref()),
                (fake_ip.is_none() || fake_ip == Some(REJECT_ADDRESS)).then_some(dst_addr.ip()),
                dst_addr.port(),
            )
        {
            if policy == PreRejection::Drop {
                self.stats.record_dropped();
                return Ok(());
            }
            return self.send_tcp_packet(
                dst_addr,
                src_addr,
                0,
                tcp_info.seq.wrapping_add(1),
                TcpFlags::rst_ack(),
                0,
                &[],
                None,
            );
        }

        debug!(
            "TCP SYN: {} -> {} (domain: {:?}, is_fake_ip: {})",
            src_addr,
            dst_addr,
            domain,
            fake_ip.is_some()
        );

        let recover_fake_ip = fake_ip.is_some_and(|ip| self.fake_ip_pool.is_allocatable(ip))
            && domain.is_none()
            && self.dns_handler.mode() == ClientDnsMode::FakeIp
            && self
                .dns_handler
                .pre_matcher()
                .is_none_or(|m| m.allows_recovery_flow(src_addr.ip(), dst_addr, None));
        if let (Some(ip), None, false) = (fake_ip, &domain, recover_fake_ip) {
            if !self.fake_ip_pool.is_allocatable(ip) {
                debug!(address = %dst_addr, "Resetting TCP to a reserved TUN address outside DNS interception");
            } else if let Some(suppressed) = self.fake_ip_miss_log.admit() {
                warn!(
                    address = %dst_addr,
                    mode = ?self.dns_handler.mode(),
                    suppressed,
                    "No active Fake-IP lease and TCP hostname recovery is disabled for this flow"
                );
            }
            self.send_tcp_packet(
                dst_addr,
                src_addr,
                0,
                tcp_info.seq.wrapping_add(1),
                TcpFlags::rst_ack(),
                MAX_RECV_WINDOW,
                &[],
                None,
            )?;
            return Ok(());
        }

        let Some(slot) = ProxySlot::acquire() else {
            self.stats.record_proxy_error();
            if let Some(suppressed) = self.budget_log.admit() {
                warn!(limit = MAX_TUN_PROXY_CONNECTIONS, stack_tcp = self.tcp_manager.connection_count(),
                    mapped = domain.is_some(), suppressed, src = %src_addr, dst = %dst_addr,
                    "TUN connection budget exhausted, resetting TCP flow");
            }
            self.send_tcp_packet(
                dst_addr,
                src_addr,
                0,
                tcp_info.seq.wrapping_add(1),
                TcpFlags::rst_ack(),
                MAX_RECV_WINDOW,
                &[],
                None,
            )?;
            return Ok(());
        };

        let _lifecycle = self.lifecycle.lock();
        if !self.is_running() {
            return Err(SolidTcpError::DeviceNotReady);
        }
        let (conn, created) = self.tcp_manager.open_on_syn(
            src_addr,
            dst_addr,
            tcp_info,
            domain.as_ref().or(observed_domain.as_ref()).cloned(),
        );
        let (our_seq, their_seq, mss, window) = {
            let conn = conn.read();
            (
                conn.snd_nxt().wrapping_sub(1),
                conn.rcv_nxt(),
                conn.mss(),
                conn.recv_window() as u16,
            )
        };

        debug!(
            "Sending SYN-ACK to {} for connection to {:?}",
            src_addr,
            domain.as_ref().unwrap_or(&dst_addr.to_string())
        );

        let started = Instant::now();
        if let Err(error) = self.send_tcp_packet(
            dst_addr,
            src_addr,
            our_seq,
            their_seq,
            TcpFlags::syn_ack(),
            window,
            &[],
            Some(mss),
        ) {
            if created {
                self.tcp_manager
                    .remove_if_current(NatKey::new(src_addr, dst_addr), &conn);
            }
            return Err(error);
        }
        if !created {
            return Ok(());
        }

        let submitted = if local_dns {
            self.tcp_dns.start(self, Arc::clone(&conn), slot)
        } else {
            self.tcp_dialers.submit(
                self,
                tcp_open::Job {
                    conn: Arc::clone(&conn),
                    domain,
                    observed: observed_domain,
                    dscp: parsed.dscp,
                    recover: recover_fake_ip,
                    started,
                    slot,
                },
            )
        };
        if let Err(error) = submitted {
            self.clone_for_proxy().reset_tcp_flow(&conn);
            self.stats.record_dropped();
            debug!(%error, "TUN TCP handshake admission failed");
        }

        Ok(())
    }

    fn clone_for_proxy(&self) -> StackProxy {
        StackProxy {
            dns_handler: self.dns_handler.clone(),
            proxy_addr: self.config.proxy_addr,
            proxy_credentials: self.config.proxy_credentials.clone(),
            tun_tx: self.tun_tx.clone(),
            tcp_manager: self.tcp_manager.clone(),
            stats: self.stats.clone(),
            running: self.running.clone(),
        }
    }

    fn process_tcp_segment(
        &self,
        conn: &Arc<RwLock<TcpConnection>>,
        segment: &TcpInfo,
        payload: &[u8],
    ) -> Result<()> {
        let mut flow = conn.write();
        let (src_addr, dst_addr) = (flow.key.src, flow.key.dst);
        // Serialize nonblocking ACK enqueue with the relay's window updates.
        // Release the flow before taking any connection table lock.
        match flow.process(segment, payload)? {
            action @ (TcpAction::SendAck | TcpAction::SendFinAck | TcpAction::SendFin) => {
                let flags = if action == TcpAction::SendAck {
                    TcpFlags::ack_only()
                } else {
                    TcpFlags::fin_ack()
                };
                self.send_tcp_packet(
                    dst_addr,
                    src_addr,
                    flow.snd_nxt(),
                    flow.rcv_nxt(),
                    flags,
                    flow.recv_window() as u16,
                    &[],
                    None,
                )?;
                if action == TcpAction::SendFinAck {
                    flow.close();
                }
            }
            TcpAction::SendRst => {
                let seq = flow.snd_nxt();
                drop(flow);
                if !self
                    .tcp_manager
                    .discard_if_current(NatKey::new(src_addr, dst_addr), conn)
                {
                    return Ok(());
                }
                self.send_tcp_packet(
                    dst_addr,
                    src_addr,
                    seq,
                    0,
                    TcpFlags::rst_only(),
                    MAX_RECV_WINDOW,
                    &[],
                    None,
                )?;
            }
            TcpAction::Established => {
                debug!("TCP connection established: {} -> {}", src_addr, dst_addr);
            }
            TcpAction::Close => {
                drop(flow);
                if self
                    .tcp_manager
                    .discard_if_current(NatKey::new(src_addr, dst_addr), conn)
                {
                    debug!("TCP connection closed: {} -> {}", src_addr, dst_addr);
                }
            }
            TcpAction::SendData(data) => {
                let seq = flow.snd_nxt();
                let ack = flow.rcv_nxt();
                let window = flow.recv_window() as u16;
                flow.advance_snd_nxt(data.len() as u32);
                self.send_tcp_packet(
                    dst_addr,
                    src_addr,
                    seq,
                    ack,
                    TcpFlags::psh_ack(),
                    window,
                    &data,
                    None,
                )?;
            }
            TcpAction::None => {}
        }
        Ok(())
    }

    /// Only UDP datagrams may be sent to independent VPN DNS workers. TCP needs
    /// the connection's ordered receive buffer before any DNS parsing can occur.
    pub(crate) fn intercepts_udp_dns(&self, parsed: &ParsedPacket) -> bool {
        self.config.dns_intercept
            && matches!(parsed.transport, TransportInfo::Udp(_))
            && parsed
                .dst_socket()
                .is_some_and(|dst| self.dns_handler.intercepts(Transport::Udp, dst))
    }

    fn udp_input<'a>(&self, parsed: &ParsedPacket, raw: &'a [u8]) -> Result<Option<UdpInput<'a>>> {
        self.stats.record_udp();
        // A SOCKS association has no ingress interface or multicast scope.
        // Re-emitting discovery traffic can return it to this TUN with a new
        // source port and recursively create an association for every copy.
        if [parsed.src_addr, parsed.dst_addr].into_iter().any(|addr| {
            let ip = addr.to_canonical();
            ip.is_multicast()
                || ip.is_unspecified()
                || matches!(ip, IpAddr::V4(ip) if self.fake_ip_pool.is_broadcast(ip))
        }) {
            self.stats
                .udp_non_unicast_drops
                .fetch_add(1, Ordering::Relaxed);
            self.stats.record_dropped();
            return Ok(None);
        }
        UdpInput::new(parsed, raw).map(Some)
    }

    fn handle_udp_packet(&self, parsed: &ParsedPacket, raw: &[u8]) -> Result<()> {
        let Some(udp) = self.udp_input(parsed, raw)? else {
            return Ok(());
        };
        if self.intercepts_udp_dns(parsed) {
            if let Some(pending) = self.prepare_udp_dns(udp)? {
                let verdict = pending.lookup.resolve(&self.dns_handler, None)?;
                pending.reply(self, verdict)?;
            }
            return Ok(());
        }
        self.forward_udp(udp)
    }

    pub(crate) fn classify_udp_dns(
        &self,
        parsed: &ParsedPacket,
        raw: &[u8],
    ) -> Result<Option<UdpDnsLookup>> {
        if !self.is_running() {
            return Ok(None);
        }
        let Some(udp) = self.udp_input(parsed, raw)? else {
            return Ok(None);
        };
        self.prepare_udp_dns(udp)
    }

    fn prepare_udp_dns(&self, udp: UdpInput<'_>) -> Result<Option<UdpDnsLookup>> {
        self.stats.record_dns_query();
        if self
            .dns_handler
            .simple_local(udp.payload, |bytes, name| {
                self.send_dns_answer(udp.dst, udp.src, bytes, name.is_some())
            })?
            .is_some()
        {
            return Ok(None);
        }
        match self.dns_handler.prepare_full(udp.payload, Transport::Udp)? {
            DnsWork::Local(DnsVerdict::Forward) => self.forward_udp(udp)?,
            DnsWork::Local(verdict) => self.reply_udp_dns(udp.src, udp.dst, verdict)?,
            DnsWork::Upstream(lookup) => {
                return Ok(Some(UdpDnsLookup {
                    src: udp.src,
                    dst: udp.dst,
                    lookup,
                }));
            }
        }
        Ok(None)
    }

    fn reply_udp_dns(&self, src: SocketAddr, dst: SocketAddr, verdict: DnsVerdict) -> Result<()> {
        if !self.is_running() {
            return Ok(());
        }
        match verdict {
            DnsVerdict::Drop => self.stats.record_dropped(),
            DnsVerdict::Answer {
                bytes,
                faked_domain,
            } => self.send_dns_answer(dst, src, &bytes, faked_domain.is_some())?,
            DnsVerdict::Forward => {
                return Err(SolidTcpError::DnsError(
                    "unexpected upstream forward verdict".into(),
                ));
            }
        }
        Ok(())
    }

    fn forward_udp(&self, udp: UdpInput<'_>) -> Result<()> {
        self.handle_udp_data(udp.src, udp.dst, udp.payload, udp.dscp, udp.headers)
    }

    fn handle_udp_data(
        &self,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        payload: &[u8],
        dscp: u8,
        headers: &[u8],
    ) -> Result<()> {
        let key = NatKey::new(src_addr, dst_addr);
        if dst_addr.ip() == IpAddr::V4(REJECT_ADDRESS)
            && self
                .dns_handler
                .pre_matcher()
                .is_some_and(|m| m.reserves_reject_address())
        {
            let mut sent = self.reject_udp.lock();
            if !self.is_running()
                || sent
                    .peek(&key)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
            {
                self.stats.record_dropped();
                return Ok(());
            }
            sent.put(key, Instant::now());
            drop(sent);
            if let Some(tx) = &self.tun_tx
                && let Some(packet) =
                    super::packet::udp_unreachable(src_addr, dst_addr, headers, payload)
            {
                let len = packet.len();
                tx.send_owned(packet)
                    .map_err(|_| SolidTcpError::ChannelClosed)?;
                self.stats.record_sent(len);
            }
            return Ok(());
        }
        let domain = match dst_addr.ip() {
            IpAddr::V4(ip) if self.fake_ip_pool.is_fake_ip(ip) => {
                self.fake_ip_pool.lookup_shared(ip)
            }
            _ => self.dns_handler.observed_shared(dst_addr.ip()),
        };

        debug!(
            "UDP data: {} -> {} ({} bytes, domain: {:?})",
            src_addr,
            dst_addr,
            payload.len(),
            domain
        );

        if let Err(error) = self
            .udp_relays
            .submit(self, key, domain, payload, dscp, headers)
        {
            self.stats.record_dropped();
            debug!(%error, %src_addr, %dst_addr, "UDP forwarding failed");
        }
        Ok(())
    }

    /// Send a TCP segment back to the tunnel, for either address family.
    #[allow(clippy::too_many_arguments)]
    fn send_tcp_packet(
        &self,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        window: u16,
        payload: &[u8],
        mss: Option<u16>,
    ) -> Result<()> {
        let tun_tx = self.tun_tx.as_ref().ok_or(SolidTcpError::DeviceNotReady)?;

        let packet = build_tcp(
            src_addr.ip(),
            dst_addr.ip(),
            src_addr.port(),
            dst_addr.port(),
            seq,
            ack,
            flags,
            window,
            payload,
            mss,
        )?;

        self.stats.record_sent(packet.len());
        tun_tx
            .send_owned(packet)
            .map_err(|_| SolidTcpError::ChannelClosed)?;

        Ok(())
    }

    fn send_dns_answer(
        &self,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        payload: &[u8],
        fake: bool,
    ) -> Result<()> {
        if !self.is_running() {
            return Ok(());
        }
        if fake {
            self.stats.record_fake_ip();
        }
        self.stats.record_dns_response();
        let tun_tx = self.tun_tx.as_ref().ok_or_else(|| {
            warn!("TUN TX channel not available!");
            SolidTcpError::DeviceNotReady
        })?;

        debug!(
            "Building UDP packet: {}:{} -> {}:{} ({} bytes payload)",
            src_addr.ip(),
            src_addr.port(),
            dst_addr.ip(),
            dst_addr.port(),
            payload.len()
        );

        let packet = build_udp(
            src_addr.ip(),
            dst_addr.ip(),
            src_addr.port(),
            dst_addr.port(),
            payload,
        )?;

        self.stats.record_sent(packet.len());

        match tun_tx.send_owned(packet) {
            Ok(()) => Ok(()),
            Err(e) => {
                warn!("Failed to send UDP packet to TUN: {}", e);
                Err(SolidTcpError::ChannelClosed)
            }
        }
    }

    pub fn run_cleanup(&self) {
        let interval = self.config.cleanup_interval;

        while self.is_running() {
            std::thread::park_timeout(interval);
            if !self.is_running() {
                break;
            }
            self.tcp_manager.cleanup();
            self.udp_manager.cleanup();
            self.nat_table.cleanup();
            self.fake_ip_pool.cleanup_expired();
            self.fragments.lock().expire(Instant::now());
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    windows,
    test
))]
pub(crate) fn verify_socks_inbound(
    addr: SocketAddr,
    credentials: Option<&(String, String)>,
) -> Result<()> {
    let timeout = Duration::from_secs(2);
    let stream = TcpStream::connect_timeout(&addr, timeout)?;
    let active = AtomicBool::new(true);
    let mut socket = Handshake::new(&stream, &active, timeout)?;
    StackProxy::socks5_negotiate_auth(&mut socket, credentials)
}

/// Keep partial replies across socket timeouts and enforce one deadline for the handshake.
struct Handshake<'a> {
    socket: &'a TcpStream,
    running: &'a AtomicBool,
    deadline: Instant,
}

impl<'a> Handshake<'a> {
    fn new(socket: &'a TcpStream, running: &'a AtomicBool, timeout: Duration) -> io::Result<Self> {
        socket.set_read_timeout(Some(PROXY_POLL_TIMEOUT))?;
        socket.set_write_timeout(Some(PROXY_POLL_TIMEOUT.min(timeout)))?;
        Ok(Self {
            socket,
            running,
            deadline: Instant::now() + timeout,
        })
    }
    fn check(&self) -> io::Result<()> {
        if !self.running.load(Ordering::Acquire) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

impl Read for Handshake<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            match self.socket.read(buf) {
                Err(error) if is_transient(&error) => continue,
                result => return result,
            }
        }
    }
}

impl Write for Handshake<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            match self.socket.write(buf) {
                Err(error) if is_transient(&error) => continue,
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

#[derive(Clone)]
struct StackProxy {
    dns_handler: Arc<DnsHandler>,
    proxy_addr: SocketAddr,
    proxy_credentials: Option<(String, String)>,
    tun_tx: Option<PacketSender>,
    tcp_manager: Arc<TcpManager>,
    stats: Arc<StackStats>,
    running: Arc<AtomicBool>,
}

impl StackProxy {
    /// Offer exactly the configured method so preflight cannot accept an
    /// unauthenticated listener when the profile requires RFC 1929.
    fn socks5_negotiate_auth(
        stream: &mut Handshake<'_>,
        credentials: Option<&(String, String)>,
    ) -> Result<()> {
        let greeting: &[u8] = if credentials.is_some() {
            &[0x05, 0x01, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        stream
            .write_all(greeting)
            .map_err(|e| SolidTcpError::ProxyError(format!("Greeting failed: {e}")))?;

        let mut response = [0u8; 2];
        stream
            .read_exact(&mut response)
            .map_err(|e| SolidTcpError::ProxyError(format!("Response failed: {e}")))?;
        if response[0] != 0x05 {
            return Err(SolidTcpError::ProxyAuthFailed);
        }
        match response[1] {
            0x00 if credentials.is_none() => Ok(()),
            0x02 => {
                let (user, pass) = credentials.ok_or(SolidTcpError::ProxyAuthFailed)?;
                if user.len() > 255 || pass.len() > 255 {
                    return Err(SolidTcpError::ProxyAuthFailed);
                }
                let mut request = vec![0x01, user.len() as u8];
                request.extend_from_slice(user.as_bytes());
                request.push(pass.len() as u8);
                request.extend_from_slice(pass.as_bytes());
                stream
                    .write_all(&request)
                    .map_err(|e| SolidTcpError::ProxyError(format!("Auth request failed: {e}")))?;
                let mut auth = [0u8; 2];
                stream
                    .read_exact(&mut auth)
                    .map_err(|e| SolidTcpError::ProxyError(format!("Auth response failed: {e}")))?;
                if auth[0] != 0x01 || auth[1] != 0x00 {
                    return Err(SolidTcpError::ProxyAuthFailed);
                }
                Ok(())
            }
            _ => Err(SolidTcpError::ProxyAuthFailed),
        }
    }

    fn open_udp_association(
        &self,
        control: TcpStream,
        flow: Flow,
        active: &AtomicBool,
        timeout: Duration,
    ) -> Result<UdpAssociation> {
        let mut tcp_stream = Handshake::new(&control, active, timeout)?;
        Self::socks5_negotiate_auth(&mut tcp_stream, self.proxy_credentials.as_ref())?;

        let local = control.local_addr()?;
        let mut feedback = None;
        let mut bridge = std::sync::Weak::new();
        let pending = if local.ip().to_canonical().is_loopback() {
            let socket = crate::common::socket::udp_bind(
                SocketAddr::new(local.ip(), 0),
                UDP_ASSOCIATION_IDLE,
            )?;
            let reject = self.tun_tx.as_ref().map(|tx| {
                let tx = tx.clone();
                let running = self.running.clone();
                let stats = self.stats.clone();
                let state = Arc::new(UdpFeedback::default());
                let live = Arc::downgrade(&state);
                feedback = Some(state);
                Arc::new(move |headers: &[u8], payload: &[u8]| {
                    let Some(live) = live.upgrade() else { return };
                    // The receive loop may still have a snapshot of a retired transport.
                    // Serialize delivery with remove_if_current, including tuple reuse.
                    let Some(session) = live.session.get().and_then(std::sync::Weak::upgrade)
                    else {
                        return;
                    };
                    let session = session.read();
                    let mut last = live.last.lock();
                    if !running.load(Ordering::Acquire)
                        || !session.is_active()
                        || last.is_some_and(|t| t.elapsed() < Duration::from_secs(1))
                    {
                        return;
                    }
                    *last = Some(Instant::now());
                    if let Some(packet) =
                        super::packet::udp_unreachable(flow.src, flow.dst, headers, payload)
                    {
                        let len = packet.len();
                        if tx.send_owned(packet).is_ok() {
                            stats.record_sent(len);
                        } else {
                            stats.record_dropped();
                        }
                    }
                }) as crate::flow::tun_bridge::UdpReject
            });
            let channel = reject.map(|reject| Arc::new(UdpBridge::new(reject)));
            if let Some(channel) = &channel {
                bridge = Arc::downgrade(channel);
            }
            let guard = Registration::udp(&control, flow, socket.local_addr()?, channel);
            Some((socket, guard))
        } else {
            None
        };
        let request = [0x05, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        tcp_stream.write_all(&request).map_err(|e| {
            SolidTcpError::ProxyError(format!("UDP associate request failed: {}", e))
        })?;

        let mut assoc_head = [0u8; 4];
        tcp_stream.read_exact(&mut assoc_head).map_err(|e| {
            SolidTcpError::ProxyError(format!("UDP associate response failed: {}", e))
        })?;

        if assoc_head[0] != 5 || assoc_head[2] != 0 || assoc_head[1] != 0x00 {
            return Err(SolidTcpError::ProxyError(format!(
                "UDP ASSOCIATE failed: {}",
                assoc_head[1]
            )));
        }

        let relay_addr = match assoc_head[3] {
            0x01 => {
                let mut tail = [0u8; 6];
                tcp_stream.read_exact(&mut tail).map_err(|e| {
                    SolidTcpError::ProxyError(format!("UDP associate response failed: {}", e))
                })?;
                let ip = Ipv4Addr::new(tail[0], tail[1], tail[2], tail[3]);
                let port = u16::from_be_bytes([tail[4], tail[5]]);
                let ip = if ip.is_unspecified() {
                    Ipv4Addr::LOCALHOST
                } else {
                    ip
                };
                SocketAddr::new(IpAddr::V4(ip), port)
            }
            0x04 => {
                let mut tail = [0u8; 18];
                tcp_stream.read_exact(&mut tail).map_err(|e| {
                    SolidTcpError::ProxyError(format!("UDP associate response failed: {}", e))
                })?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&tail[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([tail[16], tail[17]]);
                let ip = if ip.is_unspecified() {
                    Ipv6Addr::LOCALHOST
                } else {
                    ip
                };
                SocketAddr::new(IpAddr::V6(ip), port)
            }
            other => {
                return Err(SolidTcpError::ProxyError(format!(
                    "Unsupported relay address type: {}",
                    other
                )));
            }
        };

        debug!("UDP relay address: {}", relay_addr);

        let bind_addr = if relay_addr.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let udp_socket = match pending {
            Some((socket, _))
                if relay_addr.ip().is_loopback() && local.is_ipv4() == relay_addr.is_ipv4() =>
            {
                socket
            }
            _ => crate::common::socket::udp_bind_for(
                bind_addr,
                UDP_ASSOCIATION_IDLE,
                Some(relay_addr.ip()),
            )?,
        };
        udp_socket
            .connect(relay_addr)
            .map_err(|e| SolidTcpError::ProxyError(format!("UDP relay connect failed: {e}")))?;
        udp_socket.set_nonblocking(true)?;
        if bridge.strong_count() != 0 {
            control.set_nodelay(true)?;
        }
        control.set_nonblocking(true)?;
        Ok(UdpAssociation {
            socket: udp_socket,
            control,
            feedback,
            bridge,
        })
    }

    fn recover_fake_ip_name(
        &self,
        conn: &RwLock<TcpConnection>,
        deadline: Instant,
    ) -> std::result::Result<String, tcp_open::RecoveryError> {
        use tcp_open::RecoveryError;
        // TCP processing already wakes the reader when new in-order bytes arrive.
        // The shared relay replaces this registration after CONNECT succeeds.
        conn.write().register_reader();
        let mut prefix = Vec::new();
        while self.running.load(Ordering::Relaxed) && Instant::now() < deadline {
            let (updated, fin) = {
                let mut connection = conn.write();
                if connection.is_closed() {
                    return Err(RecoveryError::Closed);
                }
                let (pending, fin) = connection.pending_client_data();
                let end = pending.len().min(sniff::MAX_PREFIX);
                let updated = end > prefix.len();
                if updated {
                    prefix.extend_from_slice(&pending[prefix.len()..end]);
                }
                (updated, fin)
            };
            if updated && let Probe::Done(name) = sniff::probe(&prefix) {
                let name = name.ok_or(RecoveryError::NoHostname)?;
                let key = conn.read().key;
                let port = key.dst.port();
                if let Some(m) = self.dns_handler.pre_matcher() {
                    if !m.allows_recovery_flow(
                        key.src.ip(),
                        key.dst,
                        Some((&name, prefix[0] == 22)),
                    ) {
                        return Err(RecoveryError::Excluded);
                    }
                    match m.reject_syn(key.src, Some(&name), None, port) {
                        Some(PreRejection::Drop) => return Err(RecoveryError::Drop),
                        Some(_) => return Err(RecoveryError::Rejected),
                        None => (),
                    }
                }
                let mut connection = conn.write();
                if connection.is_closed() || !self.running.load(Ordering::Relaxed) {
                    return Err(RecoveryError::Closed);
                }
                connection.domain = Some(name.clone());
                return Ok(name);
            }
            if fin {
                return Err(RecoveryError::NoHostname);
            }
            std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
        }
        Err(RecoveryError::Timeout)
    }

    fn reset_tcp_flow(&self, conn: &Arc<RwLock<TcpConnection>>) -> bool {
        Self::reset_flow(
            conn,
            &self.tcp_manager,
            &self.running,
            self.tun_tx.as_ref(),
            &self.stats,
        )
    }

    fn reset_flow(
        conn: &Arc<RwLock<TcpConnection>>,
        manager: &TcpManager,
        running: &AtomicBool,
        tx: Option<&PacketSender>,
        stats: &StackStats,
    ) -> bool {
        let (key, seq, ack, closed) = {
            let connection = conn.read();
            (
                connection.key,
                connection.snd_nxt(),
                connection.rcv_nxt(),
                connection.is_closed(),
            )
        };
        if !manager.discard_if_current(key, conn) {
            return false;
        }
        if !closed
            && running.load(Ordering::Acquire)
            && let Some(tx) = tx
            && let Ok(packet) = build_tcp(
                key.dst.ip(),
                key.src.ip(),
                key.dst.port(),
                key.src.port(),
                seq,
                ack,
                TcpFlags::rst_ack(),
                0,
                &[],
                None,
            )
        {
            let len = packet.len();
            if tx.send_owned(packet).is_ok() {
                stats.record_sent(len);
            }
        }
        true
    }

    fn establish_proxy_connection(
        &self,
        key: NatKey,
        domain: Option<String>,
        observed_domain: Option<String>,
        dscp: u8,
        conn: &Arc<RwLock<TcpConnection>>,
        deadline: Instant,
    ) -> Result<(TcpStream, Duration, Duration)> {
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|t| !t.is_zero())
                .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
        };
        let dial = Instant::now();
        let stream = crate::common::socket::connect(
            &self.proxy_addr,
            remaining()?.min(Duration::from_secs(1)),
        )?;
        let connected = Instant::now();
        let _ = stream.set_nodelay(true);
        let mut handshake = Handshake::new(&stream, &self.running, remaining()?)?;

        if !conn.write().set_proxy_socket(stream.try_clone()?) {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted).into());
        }
        let flow = Flow {
            src: key.src,
            dst: key.dst,
            dscp,
        };
        let live = Arc::downgrade(conn);
        let manager = Arc::downgrade(&self.tcp_manager);
        let (running, tx, stats) = (
            self.running.clone(),
            self.tun_tx.clone(),
            self.stats.clone(),
        );
        let reject = Box::new(move |action| {
            if let (Some(manager), Some(conn)) = (manager.upgrade(), live.upgrade()) {
                match action {
                    TcpRejection::Silent => {
                        if manager.silent_discard(key, &conn) {
                            stats.record_dropped();
                        }
                    }
                    TcpRejection::Reset => {
                        Self::reset_flow(&conn, &manager, &running, tx.as_ref(), &stats);
                    }
                }
            }
        });
        let hint = Registration::tcp(
            &stream,
            flow,
            domain.as_deref(),
            observed_domain,
            Some(reject),
        );
        self.socks5_handshake(&mut handshake, key.dst, domain.as_deref())?;
        drop(hint);
        debug!(?key, "SOCKS5 handshake complete");

        Ok((stream, connected.duration_since(dial), connected.elapsed()))
    }

    fn socks5_handshake(
        &self,
        stream: &mut Handshake<'_>,
        target: SocketAddr,
        domain: Option<&str>,
    ) -> Result<()> {
        use bytes::BufMut;
        Self::socks5_negotiate_auth(stream, self.proxy_credentials.as_ref())?;

        let mut request = [0; 3 + 4 + u8::MAX as usize];
        let mut rest = request.as_mut_slice();
        rest.put_slice(&[5, 1, 0]);
        if let Some(domain) = domain {
            let len = u8::try_from(domain.len()).map_err(|_| {
                SolidTcpError::ProxyError("domain name longer than the SOCKS5 address field".into())
            })?;
            rest.put_slice(&[3, len]);
            rest.put_slice(domain.as_bytes());
        } else {
            match target.ip() {
                IpAddr::V4(ip) => {
                    rest.put_u8(1);
                    rest.put_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    rest.put_u8(4);
                    rest.put_slice(&ip.octets());
                }
            }
        }
        rest.put_u16(target.port());
        let remaining = rest.len();

        stream
            .write_all(&request[..request.len() - remaining])
            .map_err(|e| SolidTcpError::ProxyError(format!("Connect request failed: {}", e)))?;

        Self::read_connect_reply(stream)
    }

    fn read_connect_reply(stream: &mut impl Read) -> Result<()> {
        let mut connect_response = [0u8; 4];
        stream
            .read_exact(&mut connect_response)
            .map_err(|e| SolidTcpError::ProxyError(format!("Connect response failed: {}", e)))?;

        if connect_response[0] != 5 || connect_response[2] != 0 {
            return Err(SolidTcpError::ProxyError(
                "Invalid SOCKS5 reply header".into(),
            ));
        }
        if connect_response[1] != 0x00 {
            let error_msg = match connect_response[1] {
                0x01 => "General SOCKS server failure",
                0x02 => "Connection not allowed by ruleset",
                0x03 => "Network unreachable",
                0x04 => "Host unreachable",
                0x05 => "Connection refused",
                0x06 => "TTL expired",
                0x07 => "Command not supported",
                0x08 => "Address type not supported",
                _ => "Unknown error",
            };
            return Err(SolidTcpError::ProxyError(format!(
                "SOCKS5 connect failed: {} ({})",
                error_msg, connect_response[1]
            )));
        }

        let address_len = match connect_response[3] {
            0x01 => 4,
            0x03 => {
                let mut length = [0u8; 1];
                stream
                    .read_exact(&mut length)
                    .map_err(|e| SolidTcpError::ProxyError(format!("SOCKS5 domain length: {e}")))?;
                if length[0] == 0 {
                    return Err(SolidTcpError::ProxyError(
                        "Empty SOCKS5 bound domain".into(),
                    ));
                }
                usize::from(length[0])
            }
            0x04 => 16,
            _ => {
                return Err(SolidTcpError::ProxyError(
                    "Invalid SOCKS5 address type".into(),
                ));
            }
        };
        let mut bound = [0u8; 257];
        stream
            .read_exact(&mut bound[..address_len + 2])
            .map_err(|e| {
                SolidTcpError::ProxyError(format!("Truncated SOCKS5 bound address: {e}"))
            })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::solidtcp::packet::{build_ipv4_tcp, build_ipv4_udp};
    use std::net::TcpListener;

    #[test]
    fn tun_preflight_requires_a_valid_socks_handshake_and_authentication() {
        for (method, reply, accepted) in [
            (2, [1, 0], true),
            (2, [1, 1], false),
            (2, [5, 0], false),
            (0, [1, 0], false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                socket.write_all(&[5, method]).unwrap();
                if method == 0 {
                    return;
                }
                let mut auth = [0; 5];
                socket.read_exact(&mut auth).unwrap();
                assert_eq!(auth, [1, 1, b'u', 1, b'p']);
                socket.write_all(&reply).unwrap();
            });
            let result = verify_socks_inbound(addr, Some(&("u".into(), "p".into())));
            server.join().unwrap();
            assert_eq!(result.is_ok(), accepted);
        }
    }

    #[test]
    fn udp_envelopes_reject_fragmentation_and_truncation() {
        let mut frame = [0, 0, 0, 1, 127, 0, 0, 1, 0, 53];
        assert_eq!(socks5_udp_header_len(&frame), Some(10));
        assert_eq!(socks5_udp_header_len(&frame[..9]), None);
        frame[2] = 1;
        assert_eq!(socks5_udp_header_len(&frame), None);
        assert_eq!(socks5_udp_header_len(&[0, 0, 0, 3, 0, 0, 53]), None);
        assert_eq!(socks5_udp_header_len(&[0, 0, 0, 3, 5, b'x', 0, 53]), None);
    }

    #[test]
    fn socks_reply_reads_exact_bound_address_without_eating_payload() {
        for (kind, address) in [
            (1, vec![0; 4]),
            (4, vec![0; 16]),
            (3, vec![1, b'x']),
            (3, vec![4, b'h', b'o', b's', b't']),
        ] {
            let mut packet = vec![5, 0, 0, kind];
            packet.extend(address);
            packet.extend([0x01, 0xbb]);
            let reply_len = packet.len();
            packet.extend(b"server-first payload");
            let mut stream = std::io::Cursor::new(packet.clone());
            StackProxy::read_connect_reply(&mut stream).unwrap();
            assert_eq!(stream.position() as usize, reply_len);
            for length in 0..reply_len {
                assert!(StackProxy::read_connect_reply(&mut &packet[..length]).is_err());
            }
        }
        for reply in [[4, 0, 0, 1], [5, 0, 1, 1], [5, 0, 0, 8], [5, 5, 0, 1]] {
            assert!(StackProxy::read_connect_reply(&mut &reply[..]).is_err());
        }
    }

    #[test]
    fn transient_socket_errors_are_recognized() {
        // A stale timeout is not a broken connection: Unix reports `EAGAIN`
        // ("Try again", `WouldBlock`), Windows `WSAETIMEDOUT` (`TimedOut`).
        assert!(is_transient(&io::Error::from(io::ErrorKind::WouldBlock)));
        assert!(is_transient(&io::Error::from(io::ErrorKind::TimedOut)));
        assert!(is_transient(&io::Error::from(io::ErrorKind::Interrupted)));
        assert!(!is_transient(&io::Error::from(
            io::ErrorKind::ConnectionReset
        )));
        assert!(!is_transient(&io::Error::from(io::ErrorKind::BrokenPipe)));
    }

    #[test]
    fn stalled_tcp_dials_are_bounded_and_stop_discards_waiting_jobs() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let mut stalled = Vec::new();
        for i in 1..=16 {
            fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, i));
            let mut socket = accept_control(&listener);
            socket.read_exact(&mut [0; 3]).unwrap();
            stalled.push(socket);
        }
        for i in 17..=145 {
            fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, i));
        }
        let reset = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(parse_packet(&reset).unwrap().transport, TransportInfo::Tcp(t) if t.flags.rst)
        );
        assert_eq!(stack.connection_count(), 144);
        stack
            .process_packet(&build_ipv4_tcp(
                Ipv4Addr::new(198, 18, 0, 1),
                Ipv4Addr::new(203, 0, 113, 45),
                40000,
                8443,
                1001,
                0,
                TcpFlags::rst_only(),
                0,
                &[],
                None,
            ))
            .unwrap();
        assert_eq!(stack.connection_count(), 143);
        fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, 146));
        assert_eq!(stack.connection_count(), 144);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let start = Instant::now();
        stack.stop();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(stack.connection_count(), 0);
        for mut socket in stalled {
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
        stack.start();
        fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, 1));
        let mut socket = accept_control(&listener);
        socket.read_exact(&mut [0; 3]).unwrap();
        stack.stop();
    }

    #[test]
    fn shared_tcp_relays_preserve_uploads_after_remote_fin_and_join_on_stop() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let mut peers = Vec::new();
        for i in 1..=12 {
            let ip = Ipv4Addr::new(203, 0, 113, i);
            let base = fake_ip_test_syn(&stack, &rx, ip);
            let mut peer = accept_control(&listener);
            peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            peer.read_exact(&mut [0; 3]).unwrap();
            peer.write_all(&[5, 0]).unwrap();
            peer.read_exact(&mut [0; 10]).unwrap();
            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            fake_ip_test_payload(&stack, ip, 0, base, &[i]);
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut data = [0];
            peer.read_exact(&mut data).unwrap();
            assert_eq!(data, [i]);
            peers.push((peer, ip, base));
        }
        assert!(stack.tcp_relays.worker_count() < peers.len());
        for (peer, ip, base) in peers.iter_mut().rev() {
            peer.shutdown(Shutdown::Write).unwrap();
            let packet = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let parsed = parse_packet(&packet).unwrap();
            assert_eq!(parsed.src_addr, IpAddr::V4(*ip));
            assert!(
                matches!(parsed.transport, TransportInfo::Tcp(t) if t.flags.fin && t.seq == *base)
            );
            fake_ip_test_payload(&stack, *ip, 1, base.wrapping_add(1), b"final");
            rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut data = [0; 5];
            peer.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"final");
        }
        stack.stop();
        assert_eq!(stack.tcp_relays.worker_count(), 0);
        assert_eq!(stack.connection_count(), 0);
        for (mut peer, _, _) in peers {
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn download_survives_packet_loss_zero_window_and_client_half_close() {
        assert_download_recovers(256 * 1024, 16, false);
    }

    #[test]
    fn download_survives_tun_queue_overflow() {
        assert_download_recovers(16 * 1024, 2, true);
    }

    fn assert_download_recovers(payload_size: usize, queue_capacity: usize, force_overflow: bool) {
        use std::collections::BTreeMap;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..payload_size).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            stream.write_all(&[5, 0]).unwrap();
            let mut connect = [0; 10];
            stream.read_exact(&mut connect).unwrap();
            assert_eq!(&connect[..4], &[5, 1, 0, 1]);
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"request");
            stream.write_all(&payload).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        });
        let remote = Ipv4Addr::new(203, 0, 113, 10);
        let mut stack = SolidStack::new(StackConfig {
            proxy_addr,
            dns: ClientDnsSettings {
                hosts: vec![("service.example".into(), vec![remote.into()])],
                ..ClientDnsSettings::default()
            },
            ..StackConfig::default()
        });
        // Even with a real DNS observation, the SOCKS request carries the IP.
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07service\x07example\x00\x00\x01\x00\x01";
        assert!(matches!(
            stack.dns_handler().handle_query(query).unwrap(),
            DnsVerdict::Answer {
                faked_domain: None,
                ..
            }
        ));
        assert_eq!(
            stack
                .dns_handler()
                .observed_domain(remote.into())
                .as_deref(),
            Some("service.example")
        );
        let (tx, rx) = crate::netstack::packet_queue::channel(queue_capacity);
        let queue_stats = tx.clone();
        stack.set_tun_tx(tx);
        stack.start();
        let client = Ipv4Addr::new(198, 18, 0, 1);
        let send = |seq, ack, flags, window, data: &[u8]| {
            stack
                .process_packet(&build_ipv4_tcp(
                    client,
                    remote,
                    40123,
                    443,
                    seq,
                    ack,
                    flags,
                    window,
                    data,
                    Some(1000),
                ))
                .unwrap();
        };
        send(1000, 0, TcpFlags::syn_only(), 4096, &[]);
        let syn_ack = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let TransportInfo::Tcp(tcp) = parse_packet(&syn_ack).unwrap().transport else {
            panic!("TCP expected")
        };
        let base = tcp.seq.wrapping_add(1);
        send(1001, base, TcpFlags::ack_only(), 4096, &[]);
        send(1001, base, TcpFlags::psh_ack(), 4096, b"request");
        send(1008, base, TcpFlags::fin_ack(), 4096, &[]);
        if force_overflow {
            let deadline = Instant::now() + Duration::from_secs(2);
            while queue_stats.dropped_packets() == 0 {
                assert!(Instant::now() < deadline, "TUN queue did not overflow");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        let mut received = Vec::new();
        let mut reordered = BTreeMap::new();
        let mut dropped = false;
        let mut closed_at = None;
        let mut reopened = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                Instant::now() < deadline,
                "download did not recover: received={} reordered={:?}",
                received.len(),
                reordered.keys().collect::<Vec<_>>()
            );
            let packet = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let parsed = parse_packet(&packet).unwrap();
            let TransportInfo::Tcp(tcp) = parsed.transport else {
                continue;
            };
            assert!(!tcp.flags.rst, "flow reset before response completed");
            let offset = tcp.seq.wrapping_sub(base) as usize;
            let header_len = ((packet[parsed.payload_offset + 12] >> 4) as usize) * 4;
            let data = &packet
                [parsed.payload_offset + header_len..parsed.payload_offset + parsed.payload_len];
            if tcp.flags.fin {
                assert_eq!(received, expected, "FIN must follow the complete response");
                assert_eq!(offset, received.len());
                send(
                    1009,
                    tcp.seq.wrapping_add(1),
                    TcpFlags::ack_only(),
                    4096,
                    &[],
                );
                break;
            }
            if data.is_empty() {
                continue;
            }
            if closed_at.is_some_and(|time: Instant| time.elapsed() >= Duration::from_millis(250)) {
                reopened = true;
            }
            if closed_at.is_none() || reopened {
                if offset == received.len() && received.len() >= 1000 && !dropped {
                    dropped = true;
                } else if offset >= received.len() && offset + data.len() <= received.len() + 4096 {
                    reordered.entry(offset).or_insert_with(|| data.to_vec());
                    while let Some((&start, _)) = reordered.first_key_value() {
                        if start > received.len() {
                            break;
                        }
                        let bytes = reordered.remove(&start).unwrap();
                        let skip = received.len() - start;
                        if skip < bytes.len() {
                            received.extend_from_slice(&bytes[skip..]);
                        }
                    }
                }
                if closed_at.is_none() && !received.is_empty() {
                    closed_at = Some(Instant::now());
                }
            }
            let window = if reopened { 4096 } else { 0 };
            send(
                1009,
                base.wrapping_add(received.len() as u32),
                TcpFlags::ack_only(),
                window,
                &[],
            );
        }
        assert!(dropped && reopened);
        stack.stop();
        server.join().unwrap();
    }

    fn start_stack_with_tun() -> (SolidStack, mpsc::Receiver<BytesMut>) {
        let mut stack = SolidStack::with_defaults();
        let (tx, rx) = mpsc::channel();
        stack.set_tun_tx(tx);
        stack.start();
        (stack, rx)
    }

    #[test]
    fn stopping_stack_interrupts_a_pending_handshake_and_clears_live_sessions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, 5));
        let (mut control, _) = listener.accept().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut greeting = [0; 3];
        control.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        let session = stack
            .udp_manager()
            .get_or_create_session(
                "127.0.0.1:6000".parse().unwrap(),
                "127.0.0.1:6001".parse().unwrap(),
                None,
            )
            .unwrap();
        stack.stop();
        stack.stop();
        assert_eq!(control.read(&mut greeting).unwrap(), 0);
        assert_eq!(stack.tcp_manager().connection_count(), 0);
        assert_eq!(stack.udp_manager().session_count(), 0);
        assert!(!session.read().is_active());
        assert_eq!(stack.stats().snapshot().total_connections(), 0);
    }

    fn accept_control(listener: &TcpListener) -> TcpStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    return socket;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("SOCKS5 control did not connect: {e}"),
            }
        }
    }

    #[test]
    fn dns_disabled_and_unmatched_udp_53_reach_the_normal_socks_path() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let relay = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        let query = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x04node\x04test\0\0\x01\0\x01";
        for (mode, target) in [("disabled", "any:53"), ("hijack", "tcp://any:53")] {
            let dns = ClientDnsSettings::default()
                .with_interception(mode, &[target.into()])
                .unwrap();
            let stack = StackBuilder::new()
                .proxy_addr(listener.local_addr().unwrap())
                .client_dns(dns)
                .build();
            stack.start();
            stack
                .process_packet(&build_ipv4_udp(
                    Ipv4Addr::LOCALHOST,
                    Ipv4Addr::new(192, 0, 2, 7),
                    40000,
                    53,
                    query,
                ))
                .unwrap();
            let mut control = accept_control(&listener);
            control.read_exact(&mut [0; 3]).unwrap();
            control.write_all(&[5, 0]).unwrap();
            control.read_exact(&mut [0; 10]).unwrap();
            control.write_all(&bound).unwrap();
            let mut frame = [0; 128];
            let (n, _) = relay.recv_from(&mut frame).unwrap();
            assert_eq!(&frame[..10], &[0, 0, 0, 1, 192, 0, 2, 7, 0, 53]);
            assert_eq!(&frame[10..n], query);
            assert_eq!(stack.stats().snapshot().dns_queries, 0);
            stack.stop();
        }
    }

    #[test]
    fn stalled_udp_handshake_does_not_block_another_flow_or_a_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let relay = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        for generation in [1, 2] {
            stack.start();
            let open = |port| {
                stack
                    .process_packet(&build_ipv4_udp(
                        Ipv4Addr::LOCALHOST,
                        Ipv4Addr::new(203, 0, 113, 8),
                        port,
                        443,
                        &[generation],
                    ))
                    .unwrap();
                let mut control = accept_control(&listener);
                let mut greeting = [0; 3];
                control.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                control
            };
            let mut blocked = open(50301);
            let mut control = open(50302);
            control.write_all(&[5, 0]).unwrap();
            control.read_exact(&mut [0; 10]).unwrap();
            control.write_all(&bound).unwrap();
            let mut frame = [0; 12];
            let (len, peer) = relay.recv_from(&mut frame).unwrap();
            relay.send_to(&frame[..len], peer).unwrap();
            let packet = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(
                parse_packet(&packet).unwrap().dst_socket().unwrap().port(),
                50302
            );
            assert_eq!(packet.last(), Some(&generation));
            stack.stop();
            assert_eq!(stack.connection_count(), 0);
            assert_eq!(blocked.read(&mut [0]).unwrap(), 0);
            assert_eq!(control.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn udp_rejection_feedback_is_rate_limited_and_expires_with_the_association() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let packet = build_ipv4_udp(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(203, 0, 113, 5),
            50300,
            443,
            b"payload",
        );
        stack.process_packet(&packet).unwrap();
        let mut control = accept_control(&listener);
        control.read_exact(&mut [0; 3]).unwrap();
        control.write_all(&[5, 0]).unwrap();
        control.read_exact(&mut [0; 10]).unwrap();
        let hint = Registration::take_udp(&control).unwrap();
        let relay = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&bound).unwrap();
        control.read_exact(&mut [0]).unwrap();
        let bridge = hint.bridge.unwrap();
        let mut batch = std::collections::VecDeque::new();
        bridge.drain(&mut batch);
        let (original, end) = batch.pop_front().unwrap();
        assert_eq!(&original[10..end], b"payload");
        let reject = &bridge.reject;
        reject(&original[end..], &original[10..end]);
        reject(&original[end..], &original[10..end]);
        let error = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(&error[28..], packet);
        assert!(rx.try_recv().is_err());
        stack.stop();
        stack.start();
        reject(&original[end..], &original[10..end]);
        assert!(rx.try_recv().is_err());
        stack.stop();
    }

    #[test]
    fn udp_replies_keep_flow_identity_and_stop_closes_idle_controls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut controls = Vec::new();
            let mut replies = Vec::new();
            for _ in 0..2 {
                let mut control = accept_control(&listener);
                control.read_exact(&mut [0; 3]).unwrap();
                control.write_all(&[5, 0]).unwrap();
                let mut request = [0; 10];
                control.read_exact(&mut request).unwrap();
                assert_eq!(&request[..4], &[5, 3, 0, 1]);
                let relay = StdUdpSocket::bind("127.0.0.1:0").unwrap();
                relay
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&bound).unwrap();
                let mut frame = [0; 11];
                let (n, peer) = relay.recv_from(&mut frame).unwrap();
                assert_eq!(n, frame.len());
                replies.push((relay, frame, peer));
                controls.push(control);
            }
            for (relay, frame, peer) in replies.iter().rev() {
                relay.send_to(frame, peer).unwrap();
            }
            for mut control in controls {
                assert_eq!(control.read(&mut [0]).unwrap(), 0);
            }
        });
        let client = Ipv4Addr::new(192, 0, 2, 1);
        for id in [1u8, 2] {
            let remote = Ipv4Addr::new(203, 0, 113, id);
            stack
                .process_packet(&build_ipv4_udp(client, remote, 50300, 443, &[id]))
                .unwrap();
        }
        let mut ids = Vec::new();
        for _ in 0..2 {
            let packet = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let reply = parse_packet(&packet).unwrap();
            let id = *packet.last().unwrap();
            assert_eq!(reply.src_addr, IpAddr::V4(Ipv4Addr::new(203, 0, 113, id)));
            assert_eq!(reply.dst_addr, IpAddr::V4(client));
            ids.push(id);
        }
        ids.sort_unstable();
        assert_eq!(ids, [1, 2]);
        assert_eq!(stack.stats().snapshot().udp_sessions_active, 2);
        let start = Instant::now();
        stack.stop();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(stack.stats().snapshot().udp_sessions_active, 0);
        server.join().unwrap();
    }

    #[test]
    fn udp_open_preserves_queued_order_and_reopens_after_control_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, _rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let send = |id| {
            let packet = build_ipv4_udp(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(203, 0, 113, 8),
                50222,
                443,
                &[id],
            );
            stack.process_packet(&packet).unwrap();
        };
        let relay = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        for start in [1, 11] {
            if start == 11 {
                let deadline = Instant::now() + Duration::from_secs(6);
                while !stack.udp_relays.retired() {
                    assert!(Instant::now() < deadline, "idle UDP workers did not retire");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            send(start);
            let mut control = accept_control(&listener);
            control.read_exact(&mut [0; 3]).unwrap();
            for id in start + 1..=start + 8 {
                send(id);
            }
            control.write_all(&[5, 0]).unwrap();
            control.read_exact(&mut [0; 10]).unwrap();
            control.write_all(&bound).unwrap();
            for id in start..start + 8 {
                let mut frame = [0; 12];
                assert_eq!(relay.recv_from(&mut frame).unwrap().0, 11);
                assert_eq!(frame[10], id);
            }
            assert_eq!(stack.connection_count(), 1);
            drop(control);
            let deadline = Instant::now() + Duration::from_secs(2);
            while stack.stats().snapshot().udp_sessions_active != 0 {
                assert!(
                    Instant::now() < deadline,
                    "control EOF did not retire UDP session"
                );
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(stack.stats().snapshot().packets_dropped, 2);
        stack.stop();
    }

    #[test]
    fn fake_ip_udp_lease_is_pinned_only_while_the_original_flow_is_live() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut dns = ClientDnsSettings::default();
        dns.fake_ip.pool_size = 4; // one allocatable address forces immediate reuse
        let stack = StackBuilder::new()
            .proxy_addr(listener.local_addr().unwrap())
            .client_dns(dns)
            .build();
        stack.start();
        let client = Ipv4Addr::new(192, 0, 2, 2);
        let remote = stack.fake_ip_pool.allocate("a.example").unwrap();
        let send = |port, marker| {
            stack
                .process_packet(&build_ipv4_udp(client, remote, port, 443, &[marker]))
                .unwrap()
        };
        send(50001, 1);
        let mut control = accept_control(&listener);
        control.read_exact(&mut [0; 3]).unwrap();
        control.write_all(&[5, 0]).unwrap();
        control.read_exact(&mut [0; 10]).unwrap();
        let relay = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
        bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&bound).unwrap();
        let receive = |marker| {
            let mut buf = [0u8; 64];
            let (len, peer) = relay.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..len - 1], b"\0\0\0\x03\x09a.example\x01\xbb");
            assert_eq!(buf[len - 1], marker);
            peer
        };
        let peer = receive(1);
        stack.fake_ip_pool.clear();
        send(50002, 2);
        send(50001, 3);
        assert_eq!(receive(3), peer);
        assert_eq!(stack.fake_ip_pool.allocate("b.example").unwrap(), remote);
        send(50001, 4);
        let session = stack
            .udp_manager
            .get_session((client, 50001).into(), (remote, 443).into())
            .unwrap();
        assert_eq!(session.read().stats().0, 2);
        assert_eq!(stack.udp_manager.session_count(), 1);
        stack
            .udp_manager
            .remove_session((client, 50001).into(), (remote, 443).into());
        stack.fake_ip_pool.clear();
        send(50001, 5);
        assert_eq!(stack.udp_manager.session_count(), 0);
        stack.stop();
    }

    #[test]
    fn ending_a_udp_session_replaces_its_transport_without_reusing_old_replies() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let client = Ipv4Addr::new(192, 0, 2, 1);
        let remote = Ipv4Addr::new(203, 0, 113, 9);
        let key = NatKey::new((client, 50100).into(), (remote, 443).into());
        let relay = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        relay
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let open = |marker| {
            stack
                .process_packet(&build_ipv4_udp(client, remote, 50100, 443, &[marker]))
                .unwrap();
            let mut control = accept_control(&listener);
            control.read_exact(&mut [0; 3]).unwrap();
            control.write_all(&[5, 0]).unwrap();
            control.read_exact(&mut [0; 10]).unwrap();
            let hint = Registration::take_udp(&control).unwrap();
            let bridge = hint.bridge.unwrap();
            let mut bound = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
            bound[8..].copy_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
            control.write_all(&bound).unwrap();
            control.read_exact(&mut [0]).unwrap();
            let mut batch = std::collections::VecDeque::new();
            bridge.drain(&mut batch);
            let (original, end) = batch.pop_front().unwrap();
            let buf: [u8; 11] = original[..end].try_into().unwrap();
            assert_eq!(buf[10], marker);
            let reject = move || (bridge.reject)(&original[end..], &original[10..end]);
            (control, hint.peer, buf, reject)
        };
        let (old, old_peer, old_frame, reject_old) = open(1);
        let previous = stack.udp_manager.remove_session(key.src, key.dst).unwrap();
        reject_old();
        assert!(rx.try_recv().is_err());
        relay.send_to(&old_frame, old_peer).unwrap();
        let (_current, peer, buf, reject_current) = open(2);
        reject_old();
        reject_current();
        let error = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            &error[28..],
            build_ipv4_udp(client, remote, 50100, 443, &[2])
        );
        drop(old);
        stack.udp_manager.remove_if_current(key, &previous);
        relay.send_to(&buf, peer).unwrap();
        let reply = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(reply.last(), Some(&2));
        assert_eq!(
            stack
                .udp_manager
                .get_session(key.src, key.dst)
                .unwrap()
                .read()
                .stats(),
            (1, 1, 1, 1)
        );
        stack.stop();
        assert_eq!(stack.stats().snapshot().udp_sessions_active, 0);
    }

    #[test]
    fn stopping_interrupts_a_pending_udp_associate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, _rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let stack = Arc::new(stack);
        let sender = Arc::clone(&stack);
        let packet = build_ipv4_udp(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(203, 0, 113, 8),
            50000,
            443,
            b"payload",
        );
        let (done, submitted) = mpsc::channel();
        let task = std::thread::spawn(move || {
            let result = sender.process_packet(&packet);
            done.send(()).unwrap();
            result
        });
        submitted
            .recv_timeout(Duration::from_secs(2))
            .expect("packet thread waited for SOCKS5");
        let mut control = accept_control(&listener);
        control.read_exact(&mut [0; 3]).unwrap();
        let start = Instant::now();
        stack.stop();
        assert_eq!(control.read(&mut [0]).unwrap(), 0);
        task.join().unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(stack.connection_count(), 0);
    }

    #[test]
    fn failed_socks_handshake_resets_an_ordinary_ip_flow() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        fake_ip_test_syn(&stack, &rx, Ipv4Addr::new(203, 0, 113, 7));
        let (mut control, _) = listener.accept().unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        control.read_exact(&mut [0; 3]).unwrap();
        control.write_all(&[5, 0xff]).unwrap();
        let reset = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(parse_packet(&reset).unwrap().transport, TransportInfo::Tcp(tcp) if tcp.flags.rst && tcp.flags.ack)
        );
        assert_eq!(stack.tcp_manager().connection_count(), 0);
        assert_eq!(stack.stats().snapshot().tcp_connections_active, 0);
        stack.stop();
    }

    #[test]
    fn pre_matching_rejects_before_dns_allocation_and_syn_ack() {
        use crate::engine::{
            Config, Corduit,
            routing::{RouteRequest, proxy_mode},
        };
        let config = Config::import_yaml("mixed-port: 17890\nrules: ['MATCH,DIRECT', 'DOMAIN-SUFFIX,example.org,REJECT,pre-matching', 'IP-CIDR,192.0.2.0/24,REJECT,no-resolve,pre-matching']").unwrap().config;
        let engine = Corduit::new(config).unwrap();
        let router = engine.proxy_manager().router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        let weak = Arc::downgrade(&router);
        let settings = ClientDnsSettings {
            pre_match: Some(weak),
            ..Default::default()
        };
        let mut stack = StackBuilder::new().client_dns(settings).build();
        let (tx, rx) = mpsc::channel();
        stack.set_tun_tx(tx);
        stack.start();
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x03org\x00\x00\x01\x00\x01";
        let DnsVerdict::Answer {
            bytes,
            faked_domain,
        } = stack.dns_handler().handle_query(query).unwrap()
        else {
            panic!("expected a local reply");
        };
        assert_eq!(bytes[3] & 0xf, 0);
        assert_eq!(&bytes[6..8], &[0, 0]);
        assert!(faked_domain.is_none());
        assert_eq!(stack.fake_ip_pool().size(), 0);
        let mapped = stack.fake_ip_pool().allocate("ads.example.org").unwrap();
        for dst in [mapped, Ipv4Addr::new(192, 0, 2, 10)] {
            let syn = build_ipv4_tcp(
                Ipv4Addr::new(198, 18, 0, 1),
                dst,
                40000,
                443,
                1000,
                0,
                TcpFlags::syn_only(),
                64240,
                &[],
                None,
            );
            stack.process_packet(&syn).unwrap();
            let reply = rx.try_recv().unwrap();
            assert!(
                matches!(parse_packet(&reply).unwrap().transport, TransportInfo::Tcp(tcp) if tcp.flags.rst && tcp.flags.ack)
            );
        }
        assert_eq!(stack.tcp_manager().connection_count(), 0);
        let request = RouteRequest {
            domain: Some("ads.example.org"),
            ..Default::default()
        };
        assert_eq!(router.route(&request).outbound, "REJECT");
        assert_eq!(router.rule_hits(), [0, 3, 1]);
        router.set_runtime_proxy_mode(proxy_mode::DIRECT);
        assert!(matches!(
            stack.dns_handler().handle_query(query).unwrap(),
            DnsVerdict::Answer {
                faked_domain: Some(_),
                ..
            }
        ));
        stack.stop();
    }

    #[test]
    fn pre_matching_drop_and_no_drop_control_dns_syn_and_reset_pressure() {
        use crate::engine::{Config, Corduit, routing::proxy_mode};
        let config = Config::import_yaml("rules: ['DOMAIN,ads.example.org,REJECT-DROP,pre-matching', 'DOMAIN,rst.example.org,REJECT-NO-DROP,pre-matching', 'DOMAIN,lim.example.org,REJECT,pre-matching', 'IP-CIDR,192.0.2.0/24,REJECT-DROP,no-resolve,pre-matching', 'MATCH,DIRECT']").unwrap().config;
        let engine = Corduit::new(config).unwrap();
        let router = engine.proxy_manager().router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        let settings = ClientDnsSettings {
            pre_match: Some(Arc::downgrade(&router) as _),
            ..Default::default()
        };
        let mut stack = StackBuilder::new().client_dns(settings).build();
        let (tx, rx) = mpsc::channel();
        stack.set_tun_tx(tx);
        stack.start();
        let mut query = *b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x03org\x00\x00\x01\x00\x01";
        let client = Ipv4Addr::new(198, 18, 0, 1);
        stack
            .process_packet(&build_ipv4_udp(
                client,
                Ipv4Addr::new(198, 18, 0, 2),
                50000,
                53,
                &query,
            ))
            .unwrap();
        assert!(rx.try_recv().is_err());
        assert!(matches!(
            stack.dns_handler().handle_query(&query).unwrap(),
            DnsVerdict::Drop
        ));
        query[13..16].copy_from_slice(b"lim");
        for i in 0..51 {
            assert_eq!(
                matches!(
                    stack.dns_handler().handle_query(&query).unwrap(),
                    DnsVerdict::Drop
                ),
                i == 50
            );
        }
        query[13..16].copy_from_slice(b"rst");
        for _ in 0..55 {
            let DnsVerdict::Answer {
                bytes,
                faked_domain: None,
            } = stack.dns_handler().handle_query(&query).unwrap()
            else {
                panic!("missing rejection address")
            };
            assert!(bytes.ends_with(&REJECT_ADDRESS.octets()));
            assert_eq!(recurse_x::Message::parse(&bytes).unwrap().answers.len(), 1);
        }
        let qtype = query.len() - 3;
        query[qtype] = 28;
        let DnsVerdict::Answer { bytes, .. } = stack.dns_handler().handle_query(&query).unwrap()
        else {
            panic!("expected NODATA for AAAA")
        };
        assert_eq!(&bytes[6..8], &[0, 0]);
        assert_eq!(stack.fake_ip_pool().size(), 0);
        for i in 0..256 {
            assert_ne!(
                stack
                    .fake_ip_pool()
                    .allocate(&format!("node-{i}.test"))
                    .unwrap(),
                REJECT_ADDRESS
            );
        }
        let syn = |dst| {
            build_ipv4_tcp(
                client,
                dst,
                40000,
                443,
                1000,
                0,
                TcpFlags::syn_only(),
                64240,
                &[],
                None,
            )
        };
        stack
            .process_packet(&syn(Ipv4Addr::new(192, 0, 2, 1)))
            .unwrap();
        assert!(rx.try_recv().is_err());
        for _ in 0..100 {
            stack.process_packet(&syn(REJECT_ADDRESS)).unwrap();
            let reply = rx.try_recv().unwrap();
            assert!(
                matches!(parse_packet(&reply).unwrap().transport, TransportInfo::Tcp(t) if t.flags.rst && t.flags.ack)
            );
        }
        stack.process_packet(&syn(REJECT_ADDRESS)).unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(stack.tcp_manager().connection_count(), 0);
        stack.stop();
    }

    #[test]
    fn pre_matching_udp_rejection_is_local_with_default_and_custom_pools() {
        use crate::engine::{Config, Corduit, routing::proxy_mode};
        let config = Config::import_yaml(
            "rules: ['DOMAIN,ads.example.org,REJECT-NO-DROP,pre-matching', 'MATCH,DIRECT']",
        )
        .unwrap()
        .config;
        let engine = Corduit::new(config).unwrap();
        let router = engine.proxy_manager().router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        for custom in [false, true] {
            let mut settings = ClientDnsSettings {
                pre_match: Some(Arc::downgrade(&router) as _),
                ..Default::default()
            };
            if custom {
                settings.fake_ip.range_start = Ipv4Addr::new(10, 80, 0, 0);
            }
            let mut stack = StackBuilder::new().client_dns(settings).build();
            let (tx, rx) = mpsc::channel();
            stack.set_tun_tx(tx);
            stack.start();
            assert_eq!(stack.fake_ip_pool().is_fake_ip(REJECT_ADDRESS), !custom);
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ads\x07example\x03org\x00\x00\x01\x00\x01";
            let DnsVerdict::Answer { bytes, .. } = stack.dns_handler().handle_query(query).unwrap()
            else {
                panic!("expected synthetic A record")
            };
            assert!(bytes.ends_with(&REJECT_ADDRESS.octets()));
            for port in [443, 853] {
                let packet = build_ipv4_udp(
                    Ipv4Addr::new(192, 0, 2, 1),
                    REJECT_ADDRESS,
                    51234,
                    port,
                    b"probe",
                );
                stack.process_packet(&packet).unwrap();
                stack.process_packet(&packet).unwrap();
                let reply = rx.try_recv().unwrap();
                assert_eq!(&reply[20..22], &[3, 13]);
                assert_eq!(&reply[28..], packet);
                assert!(rx.try_recv().is_err());
            }
            assert_eq!(stack.connection_count(), 0);
            stack.stop();
            assert!(stack.reject_udp.lock().is_empty());
        }
    }

    #[test]
    fn failed_sniffed_fake_ip_dials_release_slots_without_client_fin() {
        use crate::common::listener::Accepted;
        use crate::engine::{Config, Corduit, inbound, routing::proxy_mode};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let config = Config::import_yaml(&format!(
            "proxies: [{{name: node, type: socks5, server: 127.0.0.1, port: {port}}}]\nrules: ['DOMAIN,fail.example,node,extended-matching','MATCH,REJECT']"
        )).unwrap().config;
        let engine = Corduit::new(config).unwrap();
        let manager = engine.proxy_manager();
        let router = manager.router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let ip = stack.fake_ip_pool().allocate("fail.example").unwrap();
        // Each failure is followed immediately by a new SYN on the same tuple.
        // No cleanup thread, idle timer, client RST or FIN can rescue this test.
        let attempts = MAX_TUN_PROXY_CONNECTIONS + 2;
        let peer = std::thread::spawn(move || {
            for _ in 0..attempts {
                let mut stream = accept_control(&upstream);
                stream.read_exact(&mut [0; 3]).unwrap();
                stream.write_all(&[5, 0]).unwrap();
                let mut request = [0; 19];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(&request, b"\x05\x01\x00\x03\x0cfail.example\x20\xfb");
                stream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            }
        });
        let inbound = std::thread::spawn(move || {
            for _ in 0..attempts {
                inbound::serve_test_socks(
                    Accepted::for_test(accept_control(&listener)),
                    router.clone(),
                    manager.outbound_manager_arc(),
                    Arc::default(),
                    "tun",
                    7890,
                )
                .unwrap();
            }
        });
        for _ in 0..attempts {
            let ack = fake_ip_test_syn(&stack, &rx, ip);
            fake_ip_test_payload(
                &stack,
                ip,
                0,
                ack,
                b"GET / HTTP/1.1\r\nHost: fail.example\r\n\r\n",
            );
            loop {
                let packet = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                if matches!(parse_packet(&packet).unwrap().transport, TransportInfo::Tcp(t) if t.flags.rst)
                {
                    break;
                }
            }
            assert_eq!(stack.connection_count(), 0);
        }
        inbound.join().unwrap();
        peer.join().unwrap();
        assert_eq!(
            stack.stats.snapshot().tcp_connections_total,
            attempts as u64
        );
        stack.stop();
    }

    #[test]
    fn late_tun_drop_discards_only_the_matching_connection_and_its_retransmissions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        let take = || {
            let ack = fake_ip_test_syn(&stack, &rx, ip);
            let mut control = accept_control(&listener);
            control.read_exact(&mut [0; 3]).unwrap();
            control.write_all(&[5, 0]).unwrap();
            control.read_exact(&mut [0; 10]).unwrap();
            let hint = Registration::take_tcp(&control, None, Some(ip.into()), 8443).unwrap();
            (ack, control, hint.reject.unwrap())
        };
        let (ack, first, discard) = take();
        discard(TcpRejection::Silent);
        drop(first);
        fake_ip_test_payload(&stack, ip, 0, ack, b"retry");
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        assert_eq!(stack.tcp_manager().connection_count(), 0);
        let (_, second, late) = take();
        stack.tcp_manager().remove_connection(
            (Ipv4Addr::new(198, 18, 0, 1), 40000).into(),
            (ip, 8443).into(),
        );
        drop(second);
        let (_, current, discard) = take();
        late(TcpRejection::Silent);
        assert_eq!(stack.tcp_manager().connection_count(), 1);
        discard(TcpRejection::Reset);
        let packet = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            matches!(parse_packet(&packet).unwrap().transport, TransportInfo::Tcp(t) if t.flags.rst && t.flags.ack)
        );
        assert!(!stack.tcp_manager().suppress_reset(NatKey::new(
            (Ipv4Addr::new(198, 18, 0, 1), 40000).into(),
            (ip, 8443).into()
        )));
        drop(current);
        stack.stop();
    }

    #[test]
    fn a_reserved_pool_ip_is_reset_at_syn() {
        let (stack, rx) = start_stack_with_tun();
        let client = Ipv4Addr::new(198, 18, 0, 1);
        let stale = Ipv4Addr::new(198, 18, 0, 2);
        let syn = build_ipv4_tcp(
            client,
            stale,
            40000,
            13861,
            1000,
            0,
            TcpFlags::syn_only(),
            64240,
            &[],
            Some(1460),
        );

        stack.process_packet(&syn).expect("the SYN is processed");

        let reply = rx.try_recv().expect("reserved address resets immediately");
        let parsed = parse_packet(&reply).expect("the reply parses");
        assert_eq!(parsed.src_addr, IpAddr::V4(stale));
        assert_eq!(parsed.dst_addr, IpAddr::V4(client));
        match parsed.transport {
            TransportInfo::Tcp(tcp) => {
                assert!(tcp.flags.rst, "a stale fake address must be reset");
                assert!(tcp.flags.ack);
                assert_eq!((tcp.src_port, tcp.dst_port), (13861, 40000));
            }
            other => panic!("expected a TCP answer, got {other:?}"),
        }
    }

    fn fake_ip_test_stack(proxy_addr: SocketAddr) -> (SolidStack, mpsc::Receiver<BytesMut>) {
        let (tx, rx) = mpsc::channel();
        let mut stack = StackBuilder::new().proxy_addr(proxy_addr).build();
        stack.set_tun_tx(tx);
        stack.start();
        (stack, rx)
    }

    fn fake_ip_test_syn(
        stack: &SolidStack,
        replies: &mpsc::Receiver<BytesMut>,
        ip: Ipv4Addr,
    ) -> u32 {
        stack
            .process_packet(&build_ipv4_tcp(
                Ipv4Addr::new(198, 18, 0, 1),
                ip,
                40000,
                8443,
                1000,
                0,
                TcpFlags::syn_only(),
                64240,
                &[],
                Some(1400),
            ))
            .unwrap();
        let packet = replies.recv_timeout(Duration::from_secs(2)).unwrap();
        let parsed = parse_packet(&packet).unwrap();
        let TransportInfo::Tcp(tcp) = parsed.transport else {
            panic!("TCP expected")
        };
        assert!(tcp.flags.syn && tcp.flags.ack && !tcp.flags.rst);
        assert_eq!(parsed.src_addr, IpAddr::V4(ip));
        tcp.seq.wrapping_add(1)
    }

    fn fake_ip_test_payload(
        stack: &SolidStack,
        ip: Ipv4Addr,
        offset: usize,
        ack: u32,
        payload: &[u8],
    ) {
        stack
            .process_packet(&build_ipv4_tcp(
                Ipv4Addr::new(198, 18, 0, 1),
                ip,
                40000,
                8443,
                1001 + offset as u32,
                ack,
                TcpFlags::psh_ack(),
                64240,
                payload,
                None,
            ))
            .unwrap();
    }

    #[test]
    fn tcp_dns_handles_split_and_pipelined_queries_at_a_reserved_endpoint() {
        use crate::engine::{Config, Corduit, routing::proxy_mode};
        let config = Config::import_yaml(
            "rules: ['DOMAIN,drop.test,REJECT-DROP,pre-matching','MATCH,DIRECT']",
        )
        .unwrap()
        .config;
        let engine = Corduit::new(config).unwrap();
        let router = engine.proxy_manager().router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut dns = ClientDnsSettings::default()
            .with_interception("hijack", &["tcp://198.18.0.2:8443".into()])
            .unwrap();
        dns.pre_match = Some(Arc::downgrade(&router) as _);
        let (tx, replies) = mpsc::channel::<BytesMut>();
        let mut stack = StackBuilder::new()
            .proxy_addr(listener.local_addr().unwrap())
            .client_dns(dns)
            .build();
        stack.set_tun_tx(tx);
        stack.start();
        let ip = Ipv4Addr::new(198, 18, 0, 2);
        let ack = fake_ip_test_syn(&stack, &replies, ip);
        let query = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\0\x04node\x04test\0\0\x01\0\x01";
        let mut frame = (query.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(query);
        let mut second = frame.clone();
        second[3] += 1;
        // A dropped query consumes exactly one frame, including its prefix.
        let mut silent = frame.clone();
        silent[3] += 2;
        silent[15..19].copy_from_slice(b"drop");
        frame.extend(silent);
        frame.extend(second);
        fake_ip_test_payload(&stack, ip, 0, ack, &frame[..1]);
        fake_ip_test_payload(&stack, ip, 9, ack, &frame[9..]);
        fake_ip_test_payload(&stack, ip, 1, ack, &frame[1..9]);
        fake_ip_test_payload(&stack, ip, 0, ack, &frame);

        let mut data = Vec::new();
        let mut ids = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while ids.len() < 2 {
            let raw = replies
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap();
            let packet = parse_packet(&raw).unwrap();
            let TransportInfo::Tcp(tcp) = packet.transport else {
                panic!("expected TCP")
            };
            assert!(!tcp.flags.rst);
            assert_eq!(tcp.src_port, 8443);
            data.extend_from_slice(&raw[raw.len() - tcp.payload_len..]);
            while data.len() >= 2 {
                let end = 2 + usize::from(u16::from_be_bytes([data[0], data[1]]));
                if data.len() < end {
                    break;
                }
                let reply = recurse_x::Message::parse(&data[2..end]).unwrap();
                assert!(!reply.flags.ad);
                assert_eq!(reply.answers.len(), 1);
                ids.push(reply.id);
                data.drain(..end);
            }
        }
        assert_eq!(ids, [0x1234, 0x1235]);
        assert_eq!(stack.stats().snapshot().dns_queries, 3);
        assert_eq!(router.rule_hits(), [1, 0]);
        assert_eq!(stack.fake_ip_pool().size(), 1);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        stack.stop();
        assert_eq!(stack.connection_count(), 0);
    }

    #[test]
    fn tcp_dns_invalid_length_resets_locally_and_udp_only_never_accepts_the_syn() {
        let ip = Ipv4Addr::new(198, 18, 0, 2);
        for (selector, enabled, matched) in [
            ("any:8443", true, true),
            ("udp://any:8443", true, false),
            ("tcp://any:8443", false, false),
        ] {
            let dns = ClientDnsSettings::default()
                .with_interception("hijack", &[selector.into()])
                .unwrap();
            let (tx, replies) = mpsc::channel::<BytesMut>();
            let mut stack = StackBuilder::new()
                .dns_intercept(enabled)
                .client_dns(dns)
                .build();
            stack.set_tun_tx(tx);
            stack.start();
            if matched {
                let ack = fake_ip_test_syn(&stack, &replies, ip);
                fake_ip_test_payload(&stack, ip, 0, ack, &[0xff, 0xff]);
            } else {
                stack
                    .process_packet(&build_ipv4_tcp(
                        Ipv4Addr::LOCALHOST,
                        ip,
                        40000,
                        8443,
                        1000,
                        0,
                        TcpFlags::syn_only(),
                        64240,
                        &[],
                        None,
                    ))
                    .unwrap();
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let packet = replies
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .unwrap();
                let TransportInfo::Tcp(tcp) = parse_packet(&packet).unwrap().transport else {
                    panic!("expected TCP")
                };
                assert!(!tcp.flags.syn);
                if tcp.flags.rst {
                    break;
                }
            }
            assert_eq!(stack.connection_count(), 0);
            assert_eq!(stack.stats().snapshot().dns_queries, 0);
        }
    }

    #[test]
    fn fake_tcp_bridges_the_mapped_or_recovered_name_with_original_port_and_bytes() {
        use std::net::TcpListener;

        let first = b"POST / HTTP/1.1\r\nHost: recovered.ex";
        let second = b"ample:9999\r\nContent-Length: 7\r\n\r\npayload";
        for mapping in [None, Some("mapped.example")] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let (stack, replies) = fake_ip_test_stack(listener.local_addr().unwrap());
            let ip = mapping.map_or(Ipv4Addr::new(198, 18, 0, 29), |name| {
                stack.fake_ip_pool().allocate(name).unwrap()
            });
            let name = mapping.unwrap_or("recovered.example");
            let (done, result) = mpsc::channel();
            let proxy = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).unwrap();
                let mut request = [0; 5];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, [5, 1, 0, 3, name.len() as u8]);
                let mut destination = vec![0; name.len() + 2];
                stream.read_exact(&mut destination).unwrap();
                assert_eq!(&destination[..name.len()], name.as_bytes());
                assert_eq!(&destination[name.len()..], &8443u16.to_be_bytes());
                stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
                let mut data = vec![0; first.len() + second.len()];
                stream.read_exact(&mut data).unwrap();
                assert_eq!(data, [first.as_slice(), second].concat());
                done.send(()).unwrap();
            });
            let ack = fake_ip_test_syn(&stack, &replies, ip);
            fake_ip_test_payload(&stack, ip, first.len(), ack, second);
            fake_ip_test_payload(&stack, ip, 0, ack, first);
            result.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(stack.fake_ip_pool().lookup(ip).as_deref(), mapping);
            assert_eq!(stack.fake_ip_pool().size(), usize::from(mapping.is_some()));
            assert_eq!(stack.dns_handler().observed_domain(ip.into()), None);
            stack.stop();
            proxy.join().unwrap();
        }
    }

    fn stale_tcp_with_rules() -> (
        crate::engine::Corduit,
        SolidStack,
        TcpListener,
        mpsc::Receiver<BytesMut>,
    ) {
        use crate::engine::{Config, Corduit, routing::proxy_mode};
        let config = Config::import_yaml(
            r#"
sniffer: {enable: true, sniff: {HTTP: {ports: [8443]}}}
rules: ['DOMAIN,blocked.example,REJECT-DROP,pre-matching', 'MATCH,DIRECT']"#,
        )
        .unwrap()
        .config;
        let engine = Corduit::new(config).unwrap();
        let router = engine.proxy_manager().router();
        router.set_runtime_proxy_mode(proxy_mode::RULE);
        let settings = ClientDnsSettings {
            pre_match: Some(Arc::downgrade(&router) as _),
            ..Default::default()
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut stack = StackBuilder::new()
            .proxy_addr(listener.local_addr().unwrap())
            .client_dns(settings)
            .build();
        let (tx, replies) = mpsc::channel();
        stack.set_tun_tx(tx);
        stack.start();
        (engine, stack, listener, replies)
    }

    #[test]
    fn stale_fake_tcp_respects_address_exclusions_reloaded_after_syn() {
        let (mut engine, stack, listener, replies) = stale_tcp_with_rules();
        let ip = Ipv4Addr::new(198, 18, 0, 29);
        let ack = fake_ip_test_syn(&stack, &replies, ip);
        let updated = crate::engine::Config::import_yaml(
            r#"
sniffer: {enable: true, skip-dst-address: ['198.18.0.29'], sniff: {HTTP: {ports: [8443]}}}
rules: ['MATCH,DIRECT']"#,
        )
        .unwrap();
        engine.reload_profile(updated).unwrap();
        fake_ip_test_payload(
            &stack,
            ip,
            0,
            ack,
            b"GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
        );
        loop {
            let packet = replies.recv_timeout(Duration::from_secs(2)).unwrap();
            let TransportInfo::Tcp(tcp) = parse_packet(&packet).unwrap().transport else {
                panic!()
            };
            if tcp.flags.rst {
                assert_eq!(tcp.seq, ack);
                break;
            }
        }
        assert_eq!(stack.connection_count(), 0);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        stack.stop();
    }

    #[test]
    fn stale_fake_tcp_rechecks_recovered_names_against_pre_matching_rules() {
        let (_engine, stack, listener, replies) = stale_tcp_with_rules();
        let ip = Ipv4Addr::new(198, 18, 0, 29);
        let ack = fake_ip_test_syn(&stack, &replies, ip);
        fake_ip_test_payload(
            &stack,
            ip,
            0,
            ack,
            b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while stack.stats().snapshot().packets_dropped == 0 {
            assert!(
                Instant::now() < deadline,
                "recovered domain did not trigger a silent drop"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(stack.connection_count(), 0);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        for packet in replies.try_iter() {
            let TransportInfo::Tcp(tcp) = parse_packet(&packet).unwrap().transport else {
                panic!()
            };
            assert!(!tcp.flags.rst);
        }
        stack.stop();
    }

    #[test]
    fn stale_fake_tcp_resets_and_removes_flows_without_a_usable_name() {
        use std::net::TcpListener;

        for prefix in [
            None,
            Some(b"GET / HTTP/1.1\r\nHost: printer.lan\r\n\r\n".as_slice()),
            Some(b"GET / HTTP/1.1\r\nHost: 127.0.0.01\r\n\r\n".as_slice()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let (stack, replies) = fake_ip_test_stack(listener.local_addr().unwrap());
            let stale = Ipv4Addr::new(198, 18, 0, 29);
            let start = Instant::now();
            let ack = fake_ip_test_syn(&stack, &replies, stale);
            if let Some(prefix) = prefix {
                fake_ip_test_payload(&stack, stale, 0, ack, prefix);
            }
            loop {
                let packet = replies.recv_timeout(Duration::from_secs(2)).unwrap();
                let parsed = parse_packet(&packet).unwrap();
                let TransportInfo::Tcp(tcp) = parsed.transport else {
                    panic!("TCP expected")
                };
                if tcp.flags.rst {
                    assert_eq!(parsed.src_addr, IpAddr::V4(stale));
                    assert_eq!(tcp.seq, ack);
                    assert_eq!(tcp.src_port, 8443);
                    break;
                }
            }
            if prefix.is_none() {
                assert!(start.elapsed() >= sniff::TIMEOUT);
            }
            assert_eq!(stack.tcp_manager().connection_count(), 0);
            assert_eq!(stack.stats().snapshot().tcp_connections_active, 0);
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(stack.fake_ip_pool().size(), 0);
            stack.stop();
        }
    }

    /// The mapped path still handshakes: an address that *is* in the pool gets a
    /// SYN-ACK and a session keyed by the domain it stands for.
    #[test]
    fn a_mapped_fake_ip_is_answered_with_syn_ack() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let fake = stack
            .fake_ip_pool()
            .allocate("example.com")
            .expect("the pool has room");
        let client = Ipv4Addr::new(198, 18, 0, 1);
        let syn = build_ipv4_tcp(
            client,
            fake,
            40001,
            443,
            2000,
            0,
            TcpFlags::syn_only(),
            64240,
            &[],
            Some(1460),
        );

        stack.process_packet(&syn).expect("the SYN is processed");

        let reply = rx.try_recv().expect("a mapped fake address is answered");
        let parsed = parse_packet(&reply).expect("the reply parses");
        match parsed.transport {
            TransportInfo::Tcp(tcp) => assert!(
                tcp.flags.syn && tcp.flags.ack,
                "expected a SYN-ACK, got flags {:?}",
                tcp.flags
            ),
            other => panic!("expected a TCP answer, got {other:?}"),
        }
        assert_eq!(stack.tcp_manager().connection_count(), 1);
        stack.stop();
        assert_eq!(stack.tcp_manager().connection_count(), 0);
    }

    /// UDP to an unmapped fake address is dropped: the destination cannot be
    /// named, and forwarding it would ask a real proxy hop to dial a padding
    /// address from 198.18.0.0/16.
    #[test]
    fn udp_to_an_unmapped_fake_ip_is_dropped() {
        let (stack, rx) = start_stack_with_tun();
        let client = Ipv4Addr::new(198, 18, 0, 1);
        let stale = Ipv4Addr::new(198, 18, 0, 29);
        let datagram = build_ipv4_udp(client, stale, 50000, 443, &[0u8; 32]);

        stack
            .process_packet(&datagram)
            .expect("the datagram is processed");

        assert_eq!(
            stack.udp_manager().session_count(),
            0,
            "no UDP session is created for an unmapped fake address"
        );
        assert!(
            rx.try_recv().is_err(),
            "a dropped datagram emits nothing towards the TUN"
        );
    }

    /// IPv6 clients get the same treatment as v4 ones: the SYN is answered in
    /// its own family rather than being dropped, and the flow is tracked.
    #[test]
    fn an_ipv6_syn_is_answered_in_its_own_family() {
        use crate::netstack::solidtcp::packet::build_ipv6_tcp;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stack, rx) = fake_ip_test_stack(listener.local_addr().unwrap());
        let client: Ipv6Addr = "fd7a:115c:a1e0::1".parse().expect("client address");
        let target: Ipv6Addr = "2001:db8::10".parse().expect("target address");
        let syn = build_ipv6_tcp(
            client,
            target,
            41000,
            443,
            7000,
            0,
            TcpFlags::syn_only(),
            64240,
            &[],
            Some(1340),
        );

        stack.process_packet(&syn).expect("the SYN is processed");

        let reply = rx.try_recv().expect("a v6 SYN-ACK is emitted");
        let parsed = parse_packet(&reply).expect("the reply parses");
        assert_eq!(parsed.src_addr, IpAddr::V6(target));
        assert_eq!(parsed.dst_addr, IpAddr::V6(client));
        match parsed.transport {
            TransportInfo::Tcp(tcp) => {
                assert!(
                    tcp.flags.syn && tcp.flags.ack,
                    "expected a SYN-ACK, got flags {:?}",
                    tcp.flags
                );
                assert_eq!((tcp.src_port, tcp.dst_port), (443, 41000));
            }
            other => panic!("expected a TCP answer, got {other:?}"),
        }
        assert_eq!(stack.tcp_manager().connection_count(), 1);
        stack.stop();
        assert_eq!(stack.tcp_manager().connection_count(), 0);
    }
}
