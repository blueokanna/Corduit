//! TUIC on the in-repo QUIC transport. Wire references are `tuic-protocol/tuic`
//! tag 0.8.5 `protocol/README.md` (v4) and `SPEC.md` (v5).
//!
//! Both send one unacknowledged Authenticate command. V4 hashes the token with
//! BLAKE3 and waits for a Response to Connect. V5 uses the TLS exporter and
//! starts relaying immediately. The transport provides PING keep-alives.

mod udp;

use super::UdpReplySink;
use super::quic_relay::{Associations, ControlReader, Packet, UdpRelay, remaining, validate_udp};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::crypto::hash::Blake3;
use crate::crypto::uuid::Uuid;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
use crate::engine::tls::yaml_value_to_string;
use crate::protocol::quic::QuicStreamPair;
use crate::protocol::quic::{
    ClientConfig as QuicClientConfig, ClientConnection, QuicClient, QuicRecvStream, QuicSendStream,
};
use bytes::{Buf, BufMut, BytesMut};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info};

const V4: u8 = 4;
const V5: u8 = 5;
const TUIC_CMD_AUTHENTICATE: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_CMD_PACKET: u8 = 0x02;
const TUIC_CMD_DISSOCIATE: u8 = 0x03;

const TUIC_ADDR_TYPE_IPV4: u8 = 0x01;
const TUIC_ADDR_TYPE_DOMAIN: u8 = 0x00;
const TUIC_ADDR_TYPE_IPV6: u8 = 0x02;

/// Conservative native budget including headers. The transport enforces the
/// peer's frame limit too. Only v5 has fragmentation.
const MAX_TUIC_DATAGRAM: usize = 1080;

/// How UDP payloads are carried: native QUIC datagrams (RFC 9221, with
/// TUIC v5 fragmentation for oversized payloads) or one-shot uni-streams
/// (the `udp-relay-mode: quic` variant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UdpRelayMode {
    #[default]
    Native,
    Quic,
}

impl std::str::FromStr for UdpRelayMode {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "native" => Ok(Self::Native),
            "quic" => Ok(Self::Quic),
            _ => Err(Error::config(format!("Unknown UDP relay mode: {}", s))),
        }
    }
}

/// TUIC outbound settings (kept for `tuic_config()` introspection and tests).
#[derive(Debug, Clone)]
pub struct TuicConfig {
    pub version: u8,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub alpn: Vec<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub disable_sni: bool,
    pub congestion_control: crate::protocol::quic::CongestionControl,
    pub udp_relay_mode: UdpRelayMode,
    pub zero_rtt_handshake: bool,
    pub heartbeat: u64,
    pub reduce_rtt: bool,
}

impl Default for TuicConfig {
    fn default() -> Self {
        Self {
            version: V5,
            server: String::new(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            alpn: vec!["h3".to_string()],
            sni: None,
            skip_cert_verify: false,
            disable_sni: false,
            congestion_control: crate::protocol::quic::CongestionControl::default(),
            udp_relay_mode: UdpRelayMode::Native,
            zero_rtt_handshake: false,
            heartbeat: 10000,
            reduce_rtt: false,
        }
    }
}

enum Credentials {
    V4([u8; 32]),
    V5(Uuid, String),
}

impl Credentials {
    fn parse(config: &OutboundConfig) -> Result<Self> {
        let options = &config.options;
        let has_token = options.contains_key("token");
        let version = match options.get("version") {
            Some(value) => value.as_u64(),
            None => Some(if has_token { 4 } else { 5 }),
        };
        let text = |key: &str| {
            options
                .get(key)
                .and_then(nextjson::Value::as_str)
                .filter(|s| !s.is_empty() && !s.contains(char::is_control))
                .ok_or_else(|| Error::config(format!("Missing or invalid TUIC {key}")))
        };
        match version {
            Some(4) if !options.contains_key("uuid") && !options.contains_key("password") => {
                Ok(Self::V4(Blake3::digest(text("token")?.as_bytes())))
            }
            Some(5) if !has_token => {
                let uuid = Uuid::parse_str(text("uuid")?)
                    .map_err(|e| Error::config(format!("Invalid UUID: {e}")))?;
                Ok(Self::V5(uuid, text("password")?.to_owned()))
            }
            Some(4 | 5) => Err(Error::config("Conflicting TUIC version and credentials")),
            _ => Err(Error::config("TUIC version must be 4 or 5")),
        }
    }

    fn version(&self) -> u8 {
        match self {
            Self::V4(_) => V4,
            Self::V5(..) => V5,
        }
    }

    fn authentication(
        &self,
        exporter: impl FnOnce(&[u8; 16], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let mut buf = vec![self.version(), TUIC_CMD_AUTHENTICATE];
        match self {
            Self::V4(hash) => buf.extend_from_slice(hash),
            Self::V5(uuid, password) => {
                let token = exporter(uuid.as_bytes(), password.as_bytes())?;
                if token.len() != 32 {
                    return Err(Error::protocol("Invalid TUIC exporter length"));
                }
                buf.extend_from_slice(uuid.as_bytes());
                buf.extend_from_slice(&token);
            }
        }
        Ok(buf)
    }
}

struct TuicConnection {
    connection: Arc<ClientConnection>,
    version: u8,
    udp_relay_mode: UdpRelayMode,
    udp: Associations,
    next_packet: std::sync::atomic::AtomicU16,
    network: u64,
}

impl TuicConnection {
    fn authenticate_until(&self, credentials: &Credentials, end: Instant) -> Result<()> {
        let buf = credentials.authentication(|uuid, password| {
            self.connection
                .tuic_token(uuid, password)
                .map_err(|e| Error::network(format!("TUIC session exporter: {e}")))
        })?;
        self.connection
            .open_uni_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open auth stream: {e}")))?
            .send_final(&buf, end)
            .map_err(|e| Error::network(format!("Failed to send auth: {e}")))?;
        if self.is_closed() {
            return Err(Error::network(
                "TUIC connection closed during authentication",
            ));
        }
        Ok(())
    }

    fn open_tcp_until(
        &self,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        let mut buf = BytesMut::with_capacity(128);
        buf.put_u8(self.version);
        buf.put_u8(TUIC_CMD_CONNECT);
        encode_address(&mut buf, target)?;
        let (mut send, mut recv) = self
            .connection
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open bi stream: {e}")))?;
        send.send_control(&buf, end)
            .map_err(|e| Error::network(format!("Failed to send connect: {e}")))?;
        if self.version == V4 {
            read_v4_response(&mut ControlReader(&mut recv, end))?;
        }
        Ok((send, recv))
    }

    fn is_closed(&self) -> bool {
        self.network != courierust::courierust_net::outbound::generation()
            || self.connection.is_closed()
    }

    fn close(&self) {
        self.connection.close();
    }
}

fn read_v4_response(reader: &mut impl std::io::Read) -> Result<()> {
    let mut response = [0; 3];
    reader
        .read_exact(&mut response)
        .map_err(|e| Error::network_io("TUIC v4 connect response", e))?;
    match response {
        [V4, 0xff, 0] => Ok(()),
        [V4, 0xff, 0xff] => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "TUIC v4 server rejected TCP connect",
        )
        .into()),
        _ => Err(Error::protocol("Invalid TUIC v4 connect response")),
    }
}

fn encode_address(buf: &mut BytesMut, target: &TargetAddr) -> Result<()> {
    if target.port() == 0 {
        return Err(Error::protocol("Invalid TUIC port"));
    }
    match target {
        TargetAddr::Domain(domain, port) => {
            if domain.is_empty() || domain.len() > 255 {
                return Err(Error::protocol("Domain name too long"));
            }
            buf.put_u8(TUIC_ADDR_TYPE_DOMAIN);
            buf.put_u8(domain.len() as u8);
            buf.put_slice(domain.as_bytes());
            buf.put_u16(*port);
        }
        TargetAddr::Ip(addr) => match addr {
            SocketAddr::V4(v4) => {
                buf.put_u8(TUIC_ADDR_TYPE_IPV4);
                buf.put_slice(&v4.ip().octets());
                buf.put_u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                buf.put_u8(TUIC_ADDR_TYPE_IPV6);
                buf.put_slice(&v6.ip().octets());
                buf.put_u16(v6.port());
            }
        },
    }
    Ok(())
}

/// Encode the shared TUIC address discriminator and endpoint.
fn encode_address_bytes(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut buf = BytesMut::new();
    encode_address(&mut buf, target)?;
    Ok(buf.to_vec())
}

/// Build one TUIC v5 UDP packet message: `[VER][CMD=0x02][assoc_id u16]
/// [packet_id u16][frag_total u8][frag_id u8][len u16][addr][payload]`.
fn build_udp_message(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &[u8],
    data: &[u8],
) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(Error::protocol(format!(
            "UDP payload too large for TUIC ({} bytes, u16 length field)",
            data.len()
        )));
    }
    let mut buf = BytesMut::with_capacity(addr.len() + data.len() + 16);
    buf.put_u8(V5);
    buf.put_u8(TUIC_CMD_PACKET);
    buf.put_u16(assoc_id);
    buf.put_u16(packet_id);
    buf.put_u8(frag_total);
    buf.put_u8(frag_id);
    buf.put_u16(data.len() as u16);
    if frag_id == 0 {
        buf.put_slice(addr);
    } else {
        buf.put_u8(0xff);
    }
    buf.put_slice(data);
    Ok(buf.to_vec())
}

fn parse_udp_packet(data: &[u8]) -> Result<Packet> {
    if data.len() < 11 {
        return Err(Error::protocol("UDP packet too short"));
    }

    let mut buf = data;
    let version = buf.get_u8();
    if version != V5 {
        return Err(Error::protocol(format!("Invalid TUIC version: {version}")));
    }

    let cmd = buf.get_u8();
    if cmd != TUIC_CMD_PACKET {
        return Err(Error::protocol(format!("Invalid UDP command: {cmd}")));
    }

    let assoc_id = u32::from(buf.get_u16());
    let packet_id = buf.get_u16();
    let frag_total = buf.get_u8();
    let frag_id = buf.get_u8();
    let length = buf.get_u16() as usize;

    if frag_id >= frag_total {
        return Err(Error::protocol("invalid TUIC fragment index"));
    }
    let (target, remaining) = if frag_id == 0 {
        let (target, rest) = parse_address(buf)?;
        (Some(target), rest)
    } else {
        (
            None,
            buf.strip_prefix(&[0xff])
                .ok_or_else(|| Error::protocol("expected empty TUIC continuation address"))?,
        )
    };

    if remaining.len() != length {
        return Err(Error::protocol("UDP packet data truncated"));
    }

    let payload = remaining[..length].to_vec();
    Ok(Packet {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        target,
        payload,
    })
}

fn parse_address(data: &[u8]) -> Result<(TargetAddr, &[u8])> {
    if data.is_empty() {
        return Err(Error::protocol("Empty address data"));
    }

    let addr_type = data[0];
    let remaining = &data[1..];

    match addr_type {
        TUIC_ADDR_TYPE_IPV4 => {
            if remaining.len() < 6 {
                return Err(Error::protocol("IPv4 address too short"));
            }
            let ip =
                std::net::Ipv4Addr::new(remaining[0], remaining[1], remaining[2], remaining[3]);
            let port = u16::from_be_bytes([remaining[4], remaining[5]]);
            let addr = SocketAddr::V4(std::net::SocketAddrV4::new(ip, port));
            Ok((TargetAddr::Ip(addr), &remaining[6..]))
        }
        TUIC_ADDR_TYPE_DOMAIN => {
            if remaining.is_empty() {
                return Err(Error::protocol("Domain length missing"));
            }
            let len = remaining[0] as usize;
            if len == 0 || remaining.len() < 1 + len + 2 {
                return Err(Error::protocol("Domain data too short"));
            }
            let domain = String::from_utf8(remaining[1..1 + len].to_vec())
                .map_err(|_| Error::protocol("Invalid domain encoding"))?;
            let port = u16::from_be_bytes([remaining[1 + len], remaining[2 + len]]);
            Ok((TargetAddr::Domain(domain, port), &remaining[3 + len..]))
        }
        TUIC_ADDR_TYPE_IPV6 => {
            if remaining.len() < 18 {
                return Err(Error::protocol("IPv6 address too short"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&remaining[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([remaining[16], remaining[17]]);
            let addr = SocketAddr::V6(std::net::SocketAddrV6::new(ip, port, 0, 0));
            Ok((TargetAddr::Ip(addr), &remaining[18..]))
        }
        _ => Err(Error::protocol(format!(
            "Unknown address type: {addr_type}"
        ))),
    }
}

pub struct TuicOutbound {
    config: OutboundConfig,
    tuic_config: TuicConfig,
    credentials: Credentials,
    connection: Mutex<Option<Arc<TuicConnection>>>,
    #[cfg(test)]
    pub(super) fixture_root: Option<&'static [u8]>,
}

impl TuicOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::config("Missing server address for TUIC"))?
            .clone();

        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for TUIC"))?;

        let credentials = Credentials::parse(&config)?;
        let (uuid_str, password) = match &credentials {
            Credentials::V4(_) => (String::new(), String::new()),
            Credentials::V5(uuid, password) => (uuid.to_string(), password.clone()),
        };

        let alpn = config
            .options
            .get("alpn")
            .and_then(|v| v.as_array())
            .map(|seq| {
                seq.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_else(|| vec!["h3".to_string()]);

        let sni = config
            .options
            .get("sni")
            .map(yaml_value_to_string)
            .filter(|s| !s.is_empty());

        let skip_cert_verify = config
            .options
            .get("skip-cert-verify")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let disable_sni = config
            .options
            .get("disable-sni")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let congestion_control = config
            .options
            .get("congestion-controller")
            .or_else(|| config.options.get("congestion_control"))
            .map(yaml_value_to_string)
            .map(|s| {
                crate::protocol::quic::CongestionControl::parse_str(&s)
                    .filter(|v| *v == crate::protocol::quic::CongestionControl::NewReno)
                    .ok_or_else(|| Error::config("TUIC requires NewReno congestion control"))
            })
            .transpose()?
            .unwrap_or(crate::protocol::quic::CongestionControl::NewReno);

        let udp_relay_mode = config
            .options
            .get("udp-relay-mode")
            .map(yaml_value_to_string)
            .map(|s| s.parse::<UdpRelayMode>())
            .transpose()?
            .unwrap_or_default();

        let zero_rtt_handshake = config
            .options
            .get("reduce-rtt")
            .or_else(|| config.options.get("zero-rtt-handshake"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let heartbeat = config
            .options
            .get("heartbeat-interval")
            .and_then(|v| v.as_u64())
            .unwrap_or(10000);

        let reduce_rtt = config
            .options
            .get("reduce-rtt")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if zero_rtt_handshake
            || config.options.contains_key("reduce-rtt")
                && config.options.contains_key("zero-rtt-handshake")
        {
            return Err(Error::config("TUIC requires a 1-RTT handshake"));
        }
        if !(100..=86_400_000).contains(&heartbeat) {
            return Err(Error::config(
                "TUIC heartbeat interval must be 100..=86400000 ms",
            ));
        }

        let tuic_config = TuicConfig {
            server,
            port,
            version: credentials.version(),
            uuid: uuid_str,
            password,
            alpn,
            sni,
            skip_cert_verify,
            disable_sni,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            heartbeat,
            reduce_rtt,
        };

        debug!(
            "Creating TUIC outbound: server={}:{}, cc={:?}",
            tuic_config.server, tuic_config.port, tuic_config.congestion_control
        );

        Ok(Self {
            config,
            tuic_config,
            credentials,
            connection: Mutex::new(None),
            #[cfg(test)]
            fixture_root: None,
        })
    }

    pub fn tuic_config(&self) -> &TuicConfig {
        &self.tuic_config
    }

    fn build_quic_config(&self, socket_addr: SocketAddr) -> Result<QuicClientConfig> {
        let server_name = self
            .tuic_config
            .sni
            .clone()
            .unwrap_or_else(|| self.tuic_config.server.clone());

        let mut cfg = QuicClientConfig::new(socket_addr, server_name);
        cfg.disable_sni = self.tuic_config.disable_sni;
        #[cfg(test)]
        {
            cfg.fixture_root = self.fixture_root;
        }
        cfg.alpn.clone_from(&self.tuic_config.alpn);
        cfg.skip_cert_verify = self.tuic_config.skip_cert_verify;
        cfg.idle_timeout = Duration::from_secs(30);
        cfg.keep_alive_interval = Some(Duration::from_millis(self.tuic_config.heartbeat));
        cfg.max_concurrent_bidi_streams = 0;
        cfg.max_concurrent_uni_streams = 100;
        cfg.congestion_control = self.tuic_config.congestion_control;
        Ok(cfg)
    }

    fn get_or_create_connection(&self) -> Result<Arc<TuicConnection>> {
        self.connect_until(Instant::now() + Duration::from_secs(30))
    }

    fn connect_until(&self, end: Instant) -> Result<Arc<TuicConnection>> {
        let mut conn_guard = self
            .connection
            .try_lock_until(end)
            .ok_or_else(|| Error::network("TUIC connection lock timed out"))?;

        if let Some(conn) = conn_guard.as_ref() {
            if !conn.is_closed() {
                return Ok(conn.clone());
            }
            conn.close();
            *conn_guard = None;
        }

        let network = courierust::courierust_net::outbound::generation();
        let socket_addr: SocketAddr = crate::common::socket::resolve_host(
            &self.tuic_config.server,
            self.tuic_config.port,
            remaining(end)?,
        )
        .map_err(|e| {
            Error::network(format!(
                "Failed to resolve TUIC server {}:{}: {e}",
                self.tuic_config.server, self.tuic_config.port
            ))
        })?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::network(format!(
                "No addresses found for TUIC server {}:{}",
                self.tuic_config.server, self.tuic_config.port
            ))
        })?;

        let mut quic_config = self.build_quic_config(socket_addr)?;
        quic_config.handshake_timeout = quic_config.handshake_timeout.min(remaining(end)?);
        let client = QuicClient::new(quic_config);
        let connection = client.connect().map_err(super::tcp::quic_setup_error)?;

        debug!("TUIC QUIC connection established to {socket_addr}");

        let tuic_conn = Arc::new(TuicConnection {
            connection,
            version: self.credentials.version(),
            udp_relay_mode: self.tuic_config.udp_relay_mode,
            udp: Associations::default(),
            next_packet: std::sync::atomic::AtomicU16::new(crate::engine::random::u16()),
            network,
        });
        tuic_conn
            .authenticate_until(&self.credentials, end)
            .inspect_err(|_| tuic_conn.close())?;

        *conn_guard = Some(tuic_conn.clone());

        Ok(tuic_conn)
    }

    fn udp_connection(
        &self,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<Arc<TuicConnection>> {
        if !self.supports_udp() {
            return Err(Error::config("TUIC UDP disabled"));
        }
        validate_udp(target, data)?;
        if self.tuic_config.version == V4 && self.tuic_config.udp_relay_mode == UdpRelayMode::Native
        {
            udp::check_v4_native(encode_address_bytes(target)?.len(), data.len())?;
        }
        self.connect_until(end)
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(30);
        self.udp_connection(target, data, end)?
            .exchange(target, data, end)
    }
}

impl OutboundProxy for TuicOutbound {
    fn connect(&self) -> Result<()> {
        let _conn = self.get_or_create_connection()?;
        info!(
            "TUIC outbound '{}' sent authentication to {}:{}",
            self.config.tag, self.tuic_config.server, self.tuic_config.port
        );
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        let mut conn_guard = self.connection.lock();
        if let Some(conn) = conn_guard.take() {
            conn.close();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.tuic_config.server.clone(), self.tuic_config.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.config
            .options
            .get("udp")
            .and_then(nextjson::Value::as_bool)
            .unwrap_or(true)
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(30);
        self.udp_connection(target, data, end)?
            .submit(target, data, sink, end)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let conn = self.connect_until(end)?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let (send, recv) = conn.open_tcp_until(&target, end)?;
        probe.finish_stream(probe.bound_stream(Box::new(QuicStreamPair::new(send, recv))))
    }

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::RelayEntry for TuicOutbound {
    fn dial_entry(
        &self,
        cancel: &CancellationToken,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        let conn = self.connect_until(end)?;
        super::tcp::check_cancelled(cancel)?;
        let (send, recv) = conn.open_tcp_until(target, end)?;
        Ok(Box::new(QuicStreamPair::new(send, recv)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::quic_relay::Fragments;
    use super::*;

    fn profile(options: &str) -> OutboundConfig {
        OutboundConfig {
            tag: "wire".into(),
            outbound_type: crate::engine::config::OutboundType::Tuic,
            server: Some("127.0.0.1".into()),
            port: Some(443),
            options: nextjson::from_str::<nextjson::Value>(options)
                .unwrap()
                .into_object()
                .unwrap()
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn versioned_credentials_and_authentication_bytes() {
        let cfg = profile(r#"{"version":4,"token":"abc","udp":false}"#);
        let proxy = TuicOutbound::new(cfg).unwrap();
        assert_eq!(proxy.tuic_config().version, 4);
        let auth = proxy
            .credentials
            .authentication(|_, _| panic!("unexpected exporter"))
            .unwrap();
        assert_eq!(
            crate::crypto::codec::hex_encode(&auth),
            "04006437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert!(!proxy.supports_udp());
        let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        assert!(proxy.relay_udp_packet(&target, b"disabled").is_err());
        assert!(proxy.connection.lock().is_none());
        let implicit = TuicOutbound::new(profile(r#"{"token":"abc"}"#)).unwrap();
        assert_eq!(implicit.tuic_config().version, 4);
        assert!(implicit.supports_udp());
        assert!(
            implicit
                .relay_udp_packet(&target, &[1; 2000])
                .unwrap_err()
                .to_string()
                .contains("datagram limit")
        );
        assert!(implicit.connection.lock().is_none());
        let v5 = profile(r#"{"uuid":"01010101-0101-0101-0101-010101010101","password":"abc"}"#);
        let credentials = Credentials::parse(&v5).unwrap();
        let auth = credentials
            .authentication(|label, context| {
                assert_eq!(label, &[1; 16]);
                assert_eq!(context, b"abc");
                Ok(vec![2; 32])
            })
            .unwrap();
        assert_eq!(auth, [&[5, 0][..], &[1; 16], &[2; 32]].concat());
        assert!(credentials.authentication(|_, _| Ok(vec![0; 31])).is_err());
        for options in [
            r#"{"version":4}"#,
            r#"{"version":4,"token":""}"#,
            r#"{"version":4,"token":"x","password":"p"}"#,
            r#"{"version":5,"token":"x"}"#,
            r#"{"version":3,"token":"x"}"#,
            r#"{"version":"4","token":"x"}"#,
            r#"{"token":"x","uuid":"y"}"#,
        ] {
            assert!(Credentials::parse(&profile(options)).is_err(), "{options}");
        }
    }

    #[test]
    fn v4_connect_requires_exact_success_and_preserves_stream_data() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(&[4, 255, 0, 8, 9]).unwrap();
        let mut first = [0];
        client.read_exact(&mut first).unwrap();
        read_v4_response(&mut Read::chain(first.as_slice(), &mut client)).unwrap();
        let mut data = [0; 2];
        client.read_exact(&mut data).unwrap();
        assert_eq!(data, [8, 9]);
        let error = read_v4_response(&mut &[4, 255, 255][..]).unwrap_err();
        assert_eq!(
            error.io_cause().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        for mut response in [&[4, 255, 1][..], &[5, 255, 0], &[4, 1, 0], &[4, 255], &[]] {
            assert!(read_v4_response(&mut response).is_err());
        }
        struct Timeout;
        impl Read for Timeout {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::TimedOut.into())
            }
        }
        let error = read_v4_response(&mut Timeout).unwrap_err();
        assert_eq!(
            error.io_cause().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn test_udp_relay_mode_default() {
        assert_eq!(UdpRelayMode::default(), UdpRelayMode::Native);
        assert!("native".parse::<UdpRelayMode>().unwrap() == UdpRelayMode::Native);
        assert!("quic".parse::<UdpRelayMode>().unwrap() == UdpRelayMode::Quic);
        assert!("bogus".parse::<UdpRelayMode>().is_err());
    }

    #[test]
    fn test_tuic_config_default() {
        let config = TuicConfig::default();
        assert_eq!(config.port, 443);
        assert_eq!(config.alpn, vec!["h3".to_string()]);
        assert!(!config.skip_cert_verify);
        assert!(!config.disable_sni);
        assert_eq!(config.heartbeat, 10000);
    }

    #[test]
    fn continuation_wire_format_has_no_target() {
        let msg = build_udp_message(1, 2, 3, 2, &[1, 2], b"x").unwrap();
        assert_eq!(msg, [5, 2, 0, 1, 0, 2, 3, 2, 0, 1, 255, b'x']);
        assert!(parse_udp_packet(&msg).unwrap().target.is_none());
    }

    #[test]
    fn test_encode_address_domain() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut buf = BytesMut::new();
        encode_address(&mut buf, &target).unwrap();

        assert_eq!(buf[0], TUIC_ADDR_TYPE_DOMAIN);
        assert_eq!(buf[1], 11);
        assert_eq!(&buf[2..13], b"example.com");
        assert_eq!(u16::from_be_bytes([buf[13], buf[14]]), 443);
    }

    #[test]
    fn test_encode_address_ipv4() {
        let addr = SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 168, 1, 1),
            8080,
        ));
        let target = TargetAddr::Ip(addr);
        let mut buf = BytesMut::new();
        encode_address(&mut buf, &target).unwrap();

        assert_eq!(buf[0], TUIC_ADDR_TYPE_IPV4);
        assert_eq!(&buf[1..5], &[192, 168, 1, 1]);
        assert_eq!(u16::from_be_bytes([buf[5], buf[6]]), 8080);
    }

    #[test]
    fn test_encode_address_ipv6() {
        let addr = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            443,
            0,
            0,
        ));
        let target = TargetAddr::Ip(addr);
        let mut buf = BytesMut::new();
        encode_address(&mut buf, &target).unwrap();

        assert_eq!(buf[0], TUIC_ADDR_TYPE_IPV6);
        assert_eq!(
            &buf[1..17],
            std::net::Ipv6Addr::LOCALHOST.octets().as_slice()
        );
        assert_eq!(u16::from_be_bytes([buf[17], buf[18]]), 443);
    }

    #[test]
    fn test_parse_address_roundtrip() {
        let cases = [
            TargetAddr::Domain("example.com".to_string(), 8443),
            TargetAddr::Ip(SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                53,
            ))),
            TargetAddr::Ip(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::LOCALHOST,
                443,
                0,
                0,
            ))),
        ];
        for target in cases {
            let mut buf = BytesMut::new();
            encode_address(&mut buf, &target).unwrap();
            let (decoded, rest) = parse_address(&buf).unwrap();
            assert_eq!(decoded, target);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn test_parse_address_rejects_garbage() {
        assert!(parse_address(&[]).is_err());
        assert!(parse_address(&[TUIC_ADDR_TYPE_IPV4, 1, 2, 3]).is_err());
        assert!(parse_address(&[TUIC_ADDR_TYPE_DOMAIN, 5, b'a']).is_err());
        assert!(parse_address(&[0x99]).is_err());
    }

    #[test]
    fn test_parse_udp_packet_roundtrip() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let payload = b"hello udp";
        let addr = encode_address_bytes(&target).unwrap();
        let msg = build_udp_message(0x1234, 0x5678, 3, 0, &addr, payload).unwrap();

        let Packet {
            assoc_id,
            packet_id,
            frag_total,
            frag_id,
            target: decoded_target,
            payload: decoded_payload,
        } = parse_udp_packet(&msg).unwrap();
        assert_eq!(assoc_id, 0x1234);
        assert_eq!(frag_total, 3);
        assert_eq!(packet_id, 0x5678);
        assert_eq!(frag_id, 0);
        assert_eq!(decoded_target, Some(target));
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn test_parse_udp_packet_rejects_truncated() {
        assert!(parse_udp_packet(&[0u8; 7]).is_err());
        // Wrong version / command.
        let mut buf = BytesMut::new();
        buf.put_u8(0x01);
        buf.put_u8(TUIC_CMD_PACKET);
        buf.put_u16(0);
        buf.put_u8(1);
        buf.put_u8(0);
        buf.put_u16(0);
        assert!(parse_udp_packet(&buf).is_err());
    }

    #[test]
    fn test_udp_message_rejects_oversize() {
        let addr =
            encode_address_bytes(&TargetAddr::Domain("example.com".to_string(), 443)).unwrap();
        let big = vec![0u8; u16::MAX as usize + 1];
        assert!(build_udp_message(0, 0, 1, 0, &addr, &big).is_err());
    }

    #[test]
    fn test_fragment_assembler_reassembles() {
        let mut a = Fragments::default();
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        assert!(a.add((7, 1), 2, 3, None, b"ld".to_vec()).is_none());
        assert!(
            a.add((7, 1), 0, 3, Some(target.clone()), b"hel".to_vec())
                .is_none()
        );
        let (t, full) = a.add((7, 1), 1, 3, None, b"lo wor".to_vec()).unwrap();
        assert_eq!(t, target);
        assert_eq!(full, b"hello world");
    }

    #[test]
    fn test_fragment_assembler_keeps_associations_separate() {
        let mut a = Fragments::default();
        let t1 = TargetAddr::Domain("a.example".to_string(), 1);
        let t2 = TargetAddr::Domain("b.example".to_string(), 2);
        a.add((1, 0), 0, 2, Some(t1.clone()), b"aa".to_vec());
        let (t, full) = a
            .add((2, 0), 0, 1, Some(t2.clone()), b"b".to_vec())
            .unwrap();
        assert_eq!(t, t2);
        assert_eq!(full, b"b");
        // Association 1 is still incomplete.
        let (t, full) = a.add((1, 0), 1, 2, None, b"bb".to_vec()).unwrap();
        assert_eq!(t, t1);
        assert_eq!(full, b"aabb");
    }
}
