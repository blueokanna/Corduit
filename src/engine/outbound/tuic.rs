//! TUIC v5 outbound on the in-repo QUIC transport.
//!
//! Wire protocol (TUIC v5, as implemented by `tuic` servers):
//!
//! ```text
//! authenticate  uni-stream [VER=0x05][CMD=0x00][UUID 16][TOKEN 32]
//!   TOKEN       = TLS-Exporter(UUID bytes, password, 32)
//! connect       bi-stream  [VER=0x05][CMD=0x01][ADDR]
//! packet        datagram   [VER=0x05][CMD=0x02][assoc_id u16][packet_id u16][frag_total u8]
//!                           [frag_id u8][len u16][ADDR][payload]
//!   (or uni-stream in "quic" UDP relay mode)
//! dissociate    uni-stream [VER=0x05][CMD=0x03][assoc_id u16]
//! ADDR          = 0x00 domain | 0x01 IPv4 | 0x02 IPv6, BE u16 port, or 0xff on subsequent fragments
//! ```
//!
//! Keep-alive is the QUIC transport's own idle/PING path (the
//! `heartbeat-interval` option feeds the transport keep-alive), not a
//! separate heartbeat stream.
//!
//! All the codecs below are transport-independent; the only QUIC surface
//! used is [`crate::protocol::quic::ClientConnection`] (streams + RFC 9221
//! datagrams). The transport uses NewReno congestion control. Requests
//! for 0-RTT or a different congestion controller fail validation.

use super::quic_relay::{Fragments, Replies, remaining};
use crate::common::stream::BoxStream;
use crate::crypto::uuid::Uuid;
use crate::engine::config::OutboundConfig;
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr};
use crate::engine::tls::yaml_value_to_string;
use crate::protocol::quic::QuicStreamPair;
use crate::protocol::quic::{
    ClientConfig as QuicClientConfig, ClientConnection, QuicClient, QuicRecvStream, QuicSendStream,
};
use bytes::{Buf, BufMut, BytesMut};
use parking_lot::{Mutex, RwLock};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info};

const TUIC_VERSION: u8 = 0x05;
const TUIC_CMD_AUTHENTICATE: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_CMD_PACKET: u8 = 0x02;
const TUIC_CMD_DISSOCIATE: u8 = 0x03;

const TUIC_ADDR_TYPE_IPV4: u8 = 0x01;
const TUIC_ADDR_TYPE_DOMAIN: u8 = 0x00;
const TUIC_ADDR_TYPE_IPV6: u8 = 0x02;

/// Maximum size of one TUIC datagram (including its header). Conservative:
/// the QUIC transport fits a datagram into min(peer_max_udp_payload, 1200)
/// minus packet overhead, so 1080 always fits. Larger payloads are split
/// across fragments using the `frag_total` / `frag_id` fields.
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

/// A live, authenticated TUIC v5 session over one QUIC connection.
pub struct TuicConnection {
    connection: Arc<ClientConnection>,
    uuid: Uuid,
    password: String,
    authenticated: RwLock<bool>,
    udp_relay_mode: UdpRelayMode,
    /// Reassembly state for fragmented UDP relay packets.
    assembler: Mutex<Fragments>,
    replies: Replies,
}

impl TuicConnection {
    pub fn new(
        connection: Arc<ClientConnection>,
        uuid: Uuid,
        password: String,
        udp_relay_mode: UdpRelayMode,
    ) -> Self {
        Self {
            connection,
            uuid,
            password,
            authenticated: RwLock::new(false),
            udp_relay_mode,
            assembler: Mutex::new(Fragments::default()),
            replies: Replies::default(),
        }
    }

    fn authenticate_until(&self, end: Instant) -> Result<()> {
        let mut authenticated = self
            .authenticated
            .try_write_until(end)
            .ok_or_else(|| Error::network("TUIC authentication timed out"))?;
        if *authenticated {
            return Ok(());
        }

        let stream = self
            .connection
            .open_uni_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open auth stream: {e}")))?;

        let mut buf = BytesMut::with_capacity(64);
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(TUIC_CMD_AUTHENTICATE);
        buf.put_slice(self.uuid.as_bytes());

        let token = self
            .connection
            .tuic_token(self.uuid.as_bytes(), self.password.as_bytes())
            .map_err(|e| Error::network(format!("TUIC session exporter: {e}")))?;
        buf.put_slice(&token);

        stream
            .send_final(&buf, end)
            .map_err(|e| Error::network(format!("Failed to send auth: {e}")))?;

        *authenticated = true;
        debug!("TUIC authentication command sent");
        Ok(())
    }

    fn open_tcp_until(
        &self,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        self.authenticate_until(end)?;

        let (mut send, recv) = self
            .connection
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open bi stream: {e}")))?;

        let mut buf = BytesMut::with_capacity(128);
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(TUIC_CMD_CONNECT);
        encode_address(&mut buf, target)?;

        send.send_control(&buf, end)
            .map_err(|e| Error::network(format!("Failed to send connect: {e}")))?;

        debug!("TUIC TCP stream opened for target: {target}");
        Ok((send, recv))
    }

    fn send_udp_until(
        &self,
        assoc_id: u16,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<()> {
        self.authenticate_until(end)?;
        if data.len() > 65535 {
            return Err(Error::protocol("TUIC UDP payload exceeds 65535 bytes"));
        }
        let packet_id = crate::engine::random::u16();
        match self.udp_relay_mode {
            UdpRelayMode::Native => {
                // Native relay: one TUIC packet per QUIC datagram. Payloads
                // that do not fit are split across fragments using the
                // `frag_total` / `frag_id` fields (TUIC v5 wire format).
                let addr = encode_address_bytes(target)?;
                let header_len = 10 + addr.len();
                let max_chunk = MAX_TUIC_DATAGRAM.saturating_sub(header_len);
                if max_chunk == 0 {
                    return Err(Error::protocol(
                        "target address too long for a TUIC datagram",
                    ));
                }
                if data.len() <= max_chunk {
                    let msg = build_udp_message(assoc_id, packet_id, 1, 0, &addr, data)?;
                    self.connection
                        .send_datagram(msg)
                        .map_err(|e| Error::network(format!("Failed to send UDP datagram: {e}")))?;
                } else {
                    let frag_count = data.len().div_ceil(max_chunk);
                    if frag_count > 255 {
                        return Err(Error::protocol(format!(
                            "UDP payload too large to fragment ({} fragments)",
                            frag_count
                        )));
                    }
                    for (i, chunk) in data.chunks(max_chunk).enumerate() {
                        let msg = build_udp_message(
                            assoc_id,
                            packet_id,
                            frag_count as u8,
                            i as u8,
                            &addr,
                            chunk,
                        )?;
                        self.connection.send_datagram(msg).map_err(|e| {
                            Error::network(format!("Failed to send UDP fragment: {e}"))
                        })?;
                    }
                }
            }
            UdpRelayMode::Quic => {
                let addr = encode_address_bytes(target)?;
                let msg = build_udp_message(assoc_id, packet_id, 1, 0, &addr, data)?;
                let stream = self
                    .connection
                    .open_uni_until(Some(end))
                    .map_err(|e| Error::network(format!("Failed to open UDP stream: {e}")))?;
                stream
                    .send_final(&msg, end)
                    .map_err(|e| Error::network(format!("Failed to send UDP packet: {e}")))?;
            }
        }

        debug!("TUIC UDP packet sent to {target} ({} bytes)", data.len());
        Ok(())
    }

    /// Receive the next complete UDP payload (reassembling fragments),
    /// within `timeout`.
    pub fn recv_udp_packet(&self, timeout: Duration) -> Result<(u16, TargetAddr, Vec<u8>)> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::network("TUIC timeout exceeds clock range"))?;
        loop {
            let data = match self.udp_relay_mode {
                UdpRelayMode::Native => self
                    .connection
                    .read_datagram_deadline(remaining(deadline)?)
                    .map_err(|e| Error::network(format!("Failed to receive UDP datagram: {e}")))?,
                UdpRelayMode::Quic => {
                    let mut stream = self
                        .connection
                        .accept_uni_deadline(remaining(deadline)?)
                        .map_err(|e| Error::network(format!("Failed to accept UDP stream: {e}")))?;
                    read_all_limited_deadline(&mut stream, 65536 + 270, deadline)?
                }
            };

            let Packet {
                assoc_id,
                packet_id,
                frag_total,
                frag_id,
                target,
                payload,
            } = parse_udp_packet(&data)?;
            if frag_total == 1 {
                return Ok((
                    assoc_id,
                    target.ok_or_else(|| Error::protocol("missing TUIC target"))?,
                    payload,
                ));
            }
            let mut assembler = self.assembler.lock();
            if let Some(full) = assembler.add(
                (assoc_id.into(), packet_id),
                frag_id,
                frag_total,
                target,
                payload,
            ) {
                return Ok((assoc_id, full.0, full.1));
            }
        }
    }

    fn dissociate_until(&self, assoc_id: u16, end: Instant) -> Result<()> {
        let stream = self
            .connection
            .open_uni_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open dissociate stream: {e}")))?;

        let mut buf = BytesMut::with_capacity(4);
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(TUIC_CMD_DISSOCIATE);
        buf.put_u16(assoc_id);

        stream
            .send_final(&buf, end)
            .map_err(|e| Error::network(format!("Failed to send dissociate: {e}")))
    }

    pub fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    pub fn close(&self) {
        self.connection.close();
    }
}

fn encode_address(buf: &mut BytesMut, target: &TargetAddr) -> Result<()> {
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

/// Encode the TUIC v5 address discriminator and endpoint.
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
    buf.put_u8(TUIC_VERSION);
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

struct Packet {
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<TargetAddr>,
    payload: Vec<u8>,
}

fn parse_udp_packet(data: &[u8]) -> Result<Packet> {
    if data.len() < 11 {
        return Err(Error::protocol("UDP packet too short"));
    }

    let mut buf = data;
    let version = buf.get_u8();
    if version != TUIC_VERSION {
        return Err(Error::protocol(format!("Invalid TUIC version: {version}")));
    }

    let cmd = buf.get_u8();
    if cmd != TUIC_CMD_PACKET {
        return Err(Error::protocol(format!("Invalid UDP command: {cmd}")));
    }

    let assoc_id = buf.get_u16();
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
    uuid: Uuid,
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

        let uuid_str = config
            .options
            .get("uuid")
            .map(yaml_value_to_string)
            .ok_or_else(|| Error::config("Missing UUID for TUIC"))?;

        let uuid =
            Uuid::parse_str(&uuid_str).map_err(|e| Error::config(format!("Invalid UUID: {e}")))?;

        let password = config
            .options
            .get("password")
            .and_then(nextjson::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::config("TUIC v5 requires a password"))?
            .to_owned();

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
            uuid,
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

        if let Some(ref conn) = *conn_guard
            && !conn.is_closed()
        {
            return Ok(conn.clone());
        }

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
        let connection = client
            .connect()
            .map_err(|e| Error::network(format!("QUIC connection failed: {e}")))?;

        debug!("TUIC QUIC connection established to {socket_addr}");

        let tuic_conn = Arc::new(TuicConnection::new(
            connection,
            self.uuid,
            self.tuic_config.password.clone(),
            self.tuic_config.udp_relay_mode,
        ));

        tuic_conn
            .authenticate_until(end)
            .inspect_err(|_| tuic_conn.close())?;

        *conn_guard = Some(tuic_conn.clone());

        Ok(tuic_conn)
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(30);
        let conn = self.connect_until(end)?;
        let assoc_id: u16 = crate::engine::random::u16();

        let mut sent = false;
        let response = conn.replies.request(
            assoc_id.into(),
            end,
            || {
                conn.send_udp_until(assoc_id, target, data, end)?;
                sent = true;
                Ok(())
            },
            |timeout| {
                conn.recv_udp_packet(timeout)
                    .map(|(id, _, payload)| (id.into(), payload))
            },
        );
        if sent {
            let _ =
                conn.dissociate_until(assoc_id, end.min(Instant::now() + Duration::from_secs(2)));
        }
        response
    }
}

impl OutboundProxy for TuicOutbound {
    fn connect(&self) -> Result<()> {
        let _conn = self.get_or_create_connection()?;
        info!(
            "TUIC outbound '{}' connected to {}:{}",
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

    fn supports_udp(&self) -> bool {
        true // TUIC always supports UDP
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.relay_udp(target, data)
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let end = Instant::now() + probe.remaining()?;
        let conn = self.connect_until(end)?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let (send, recv) = conn.open_tcp_until(&target, end)?;
        probe.finish_stream(probe.bound_stream(Box::new(QuicStreamPair::new(send, recv))))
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
        let end = Instant::now() + Duration::from_secs(30);
        let conn = self.connect_until(end)?;
        let (send, recv) = conn.open_tcp_until(&target, end)?;

        debug!(
            "TUIC: relaying TCP to {target} via {}:{}",
            self.tuic_config.server, self.tuic_config.port
        );

        let pair = QuicStreamPair::new(send, recv);
        relay_streams!(inbound, pair, connection)
    }
}

/// Read the whole stream, capping at `limit` bytes and bounded by a
/// wall-clock deadline: a peer that sends a fragment header and then nothing
/// must not park the caller, and one that never sends FIN must not grow the
/// buffer forever.
fn read_all_limited_deadline(
    stream: &mut QuicRecvStream,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream
            .read_with_deadline(&mut buf, deadline)
            .map_err(|e| Error::network(format!("Failed to read UDP stream: {e}")))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > limit {
            return Err(Error::protocol(format!(
                "TUIC UDP stream exceeded {limit} bytes"
            )));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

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
