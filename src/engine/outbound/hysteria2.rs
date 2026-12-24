//! Hysteria2 outbound on the in-repo QUIC transport, following the official
//! Hysteria 2 protocol specification (hysteria.network/docs/developers/Protocol).
//!
//! This is **not** the legacy Hysteria v1 handshake: authentication is an
//! HTTP/3 request (`POST /auth`) carried on a QUIC bidirectional stream:
//!
//! ```text
//! HEADERS frame (QPACK block):
//!   :method       POST
//!   :scheme       https
//!   :authority    hysteria
//!   :path         /auth
//!   hysteria-auth <password>
//!   hysteria-cc-rx <rx bytes/sec>
//!   hysteria-padding <random>
//! response: :status 233 on success (anything else = auth failure)
//! ```
//!
//! Then per-connection proxy requests:
//!
//! ```text
//! TCP  bi-stream  [varint 0x401][varint addr_len][addr "host:port"][varint pad_len][pad]
//!      response   [u8 status][varint msg_len][msg][varint pad_len][pad]
//! UDP  datagram   [u32 session_id][u16 packet_id][u8 frag_id][u8 frag_count]
//!                 [varint addr_len][addr][payload]
//! ```
//!
//! UDP packets larger than a QUIC datagram are fragmented (same packet id,
//! `frag_count > 1`) and reassembled on receive, per the spec. Optional
//! "Salamander" obfuscation wraps every QUIC datagram at the socket layer via
//! [`crate::protocol::quic::Salamander`].
//!
//! The client rejects fingerprint emulation and port hopping. `down` sets
//! the `hysteria-cc-rx` rate hint. `up` caps new application bytes across
//! streams and datagrams on the same connection. Congestion uses NewReno.

use super::h3;
#[cfg(test)]
use super::quic_relay::Fragments;
use super::quic_relay::{
    Associations, ControlReader, Packet, UdpRelay, remaining, skip_field, validate_udp,
};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::engine::tls::yaml_value_to_string;
use crate::protocol::quic::{
    ClientConfig as QuicClientConfig, ClientConnection, PacketObfs, QuicClient, QuicRecvStream,
    QuicSendStream, QuicStreamPair, Salamander,
};
use bytes::Buf;
use parking_lot::{Mutex, RwLock};
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info};

/// TCP request frame id (Hysteria 2 protocol spec).
const HY2_TCP_REQUEST_ID: u64 = 0x401;
/// HTTP/3 frame / stream type constants used by the auth exchange.
const H3_FRAME_HEADERS: u64 = 0x01;
/// Max UDP relay payload per QUIC datagram
const MAX_DATAGRAM_PAYLOAD: usize = 1100;
/// Cap for auth / TCP response strings.
const MAX_RESPONSE_STRING: usize = 4096;

/// Only the final authentication response can negotiate UDP support.
fn auth_response(block: &[u8]) -> Result<Option<bool>> {
    let fields = h3::decode_fields(block)?;
    match h3::response_status(&fields)? {
        100..=199 => Ok(None),
        233 => Ok(Some(fields.iter().any(|(name, value)| {
            name == "hysteria-udp" && value.eq_ignore_ascii_case(b"true")
        }))),
        _ => Err(Error::auth(
            "Hysteria2 authentication rejected (expected status 233)",
        )),
    }
}

/// Obfuscation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ObfsType {
    #[default]
    None,
    /// Salamander with a pre-shared string key (`obfs-password`).
    Salamander(String),
}

/// Hysteria2 outbound settings (kept for `hy2_config()` introspection and tests).
#[derive(Debug, Clone)]
pub struct Hysteria2Config {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub obfs: ObfsType,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub fingerprint: Option<String>,
    pub ports: Option<String>,
    pub hop_interval: Option<u32>,
    pub disable_mtu_discovery: bool,
}

impl Default for Hysteria2Config {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 443,
            password: String::new(),
            obfs: ObfsType::None,
            sni: None,
            skip_cert_verify: false,
            alpn: vec!["h3".to_string()],
            up_mbps: None,
            down_mbps: None,
            fingerprint: None,
            ports: None,
            hop_interval: None,
            disable_mtu_discovery: false,
        }
    }
}

/// A live, authenticated Hysteria2 session over one QUIC connection.
pub struct Hysteria2Connection {
    connection: Arc<ClientConnection>,
    network: u64,
    password: String,
    control_streams: Mutex<Option<Vec<QuicSendStream>>>,
    down_mbps: Option<u32>,
    associations: Associations,
    next_fragmented_packet: std::sync::atomic::AtomicU16,
    udp_enabled: RwLock<bool>,
}

impl Hysteria2Connection {
    fn new(
        connection: Arc<ClientConnection>,
        network: u64,
        password: String,
        down_mbps: Option<u32>,
    ) -> Self {
        Self {
            connection,
            network,
            password,
            control_streams: Mutex::new(None),
            down_mbps,
            associations: Associations::default(),
            next_fragmented_packet: crate::engine::random::u16().into(),
            udp_enabled: RwLock::new(false),
        }
    }

    /// Authenticate over HTTP/3 (`POST /auth`), waiting for `:status 233`.
    fn authenticate_until(&self, deadline: Instant) -> Result<()> {
        let mut control_streams = self
            .control_streams
            .try_lock_until(deadline)
            .ok_or_else(|| Error::network("Hysteria2 authentication timed out"))?;
        if control_streams.is_some() {
            return Ok(());
        }

        let streams = h3::setup(&self.connection, &[], deadline)?;

        let (send, mut recv) = self
            .connection
            .open_bi_until(Some(deadline))
            .map_err(|e| Error::network(format!("Failed to open auth stream: {e}")))?;

        let padding = random_padding();
        let rx_bps = self.down_mbps.map(|m| (m as u64) * 125_000).unwrap_or(0);

        let fields: Vec<(&str, Vec<u8>)> = vec![
            (":method", b"POST".to_vec()),
            (":scheme", b"https".to_vec()),
            (":authority", b"hysteria".to_vec()),
            (":path", b"/auth".to_vec()),
            ("hysteria-auth", self.password.as_bytes().to_vec()),
            ("hysteria-cc-rx", rx_bps.to_string().into_bytes()),
            ("hysteria-padding", padding),
        ];
        // QPACK field section with no dynamic references: the prefix is
        // Required Insert Count 0 / Base 0, then one field line per header
        // (courierust picks the static-table form when it applies).
        let qpack = h3::encode_fields(&fields);

        let mut msg = Vec::with_capacity(qpack.len() + 8);
        write_varint(&mut msg, H3_FRAME_HEADERS);
        write_varint(&mut msg, qpack.len() as u64);
        msg.extend_from_slice(&qpack);

        send.send_final(&msg, deadline)
            .map_err(|e| Error::network(format!("Failed to send auth request: {e}")))?;

        // All control streams and response frames share the same deadline.
        let mut reader = ControlReader(&mut recv, deadline);
        loop {
            let (frame_type, payload) = read_h3_frame(&mut reader, 16384)?;
            if frame_type == H3_FRAME_HEADERS {
                let Some(enabled) = auth_response(&payload)? else {
                    continue;
                };
                *self.udp_enabled.write() = enabled;
                break;
            }
            if matches!(frame_type, 0 | 3 | 4 | 5 | 7 | 13) {
                return Err(Error::protocol(
                    "unexpected HTTP/3 frame before authentication response",
                ));
            }
        }

        *control_streams = Some(streams);
        debug!("Hysteria2 authentication completed");
        Ok(())
    }

    /// Open a TCP relay: send the `0x401` request and read the status byte.
    fn open_tcp_until(
        &self,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<(QuicSendStream, QuicRecvStream)> {
        self.authenticate_until(end)?;

        let (mut send, mut recv) = self
            .connection
            .open_bi_until(Some(end))
            .map_err(|e| Error::network(format!("Failed to open bi stream: {e}")))?;

        let addr = encode_address(target);
        let mut msg = Vec::with_capacity(addr.len() + 8);
        write_varint(&mut msg, HY2_TCP_REQUEST_ID);
        write_varint(&mut msg, addr.len() as u64);
        msg.extend_from_slice(addr.as_bytes());
        write_varint(&mut msg, 0); // no padding

        send.send_control(&msg, end)
            .map_err(|e| Error::network(format!("Failed to send TCP request: {e}")))?;

        read_tcp_response(&mut ControlReader(&mut recv, end)).inspect_err(|_| {
            let _ = send.finish();
        })?;

        debug!("Hysteria2 TCP stream opened for target: {target}");
        Ok((send, recv))
    }

    pub fn is_closed(&self) -> bool {
        self.network != courierust::courierust_net::outbound::generation()
            || self.connection.is_closed()
    }

    pub fn close(&self) {
        self.connection.close();
    }
}

impl UdpRelay for Hysteria2Connection {
    type Reader = ();

    fn associations(&self) -> &Associations {
        &self.associations
    }

    fn wait_input(&self, timeout: Duration) {
        self.connection.input_ready().wait(timeout);
    }

    fn is_alive(&self) -> bool {
        !self.is_closed()
    }

    fn open_udp(
        &self,
        _: &TargetAddr,
        _: Instant,
    ) -> Result<(u32, Option<(QuicSendStream, QuicRecvStream)>)> {
        if !*self.udp_enabled.read() || !self.connection.supports_datagrams() {
            return Err(Error::protocol("Hysteria2 server did not negotiate UDP"));
        }
        Ok((self.associations.allocate_id(u32::MAX)?, None))
    }

    fn poll(&self, _: &mut ()) -> Result<Option<Vec<u8>>> {
        self.connection
            .try_datagram()
            .map_err(|e| Error::network(format!("Hysteria2 UDP receive: {e}")))
    }

    fn parse(&self, frame: &[u8]) -> Result<Packet> {
        let (assoc_id, packet_id, frag_id, frag_total, target, payload) = parse_udp_message(frame)?;
        Ok(Packet {
            assoc_id,
            packet_id,
            frag_id,
            frag_total,
            target: Some(target),
            payload,
        })
    }

    fn send_udp_until(
        &self,
        session_id: u32,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<()> {
        remaining(end)?;

        let addr = encode_address(target);
        let header_len = 4 + 2 + 1 + 1 + varint_len(addr.len() as u64) + addr.len();
        let max_chunk = MAX_DATAGRAM_PAYLOAD.saturating_sub(header_len);
        if max_chunk == 0 || data.len() > 65535 {
            return Err(Error::protocol("Hysteria2 UDP payload or target too large"));
        }
        if data.len() <= max_chunk {
            let msg = write_udp_message(session_id, 0, 0, 1, &addr, data);
            self.connection
                .send_datagram(msg)
                .map_err(|e| Error::network(format!("Failed to send UDP datagram: {e}")))?;
            debug!(
                "Hysteria2 UDP packet sent to {target} ({} bytes)",
                data.len()
            );
            return Ok(());
        }

        let frag_count = data.len().div_ceil(max_chunk);
        if frag_count > 255 {
            return Err(Error::protocol(format!(
                "UDP payload too large to fragment ({} fragments)",
                frag_count
            )));
        }
        let packet_id = self
            .next_fragmented_packet
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for (i, chunk) in data.chunks(max_chunk).enumerate() {
            remaining(end)?;
            let msg = write_udp_message(
                session_id,
                packet_id,
                i as u8,
                frag_count as u8,
                &addr,
                chunk,
            );
            self.connection
                .send_datagram(msg)
                .map_err(|e| Error::network(format!("Failed to send UDP fragment: {e}")))?;
        }
        debug!(
            "Hysteria2 UDP packet sent to {target} ({} bytes, {} fragments)",
            data.len(),
            frag_count
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Wire helpers
// ---------------------------------------------------------------------------

/// QUIC varint (RFC 9000 §16) — length is implied by the top two bits.
fn write_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16_383 => {
            out.push(0x40 | ((value >> 8) as u8));
            out.push((value & 0xff) as u8);
        }
        16_384..=1_073_741_823 => {
            out.push(0x80 | ((value >> 24) as u8));
            out.push(((value >> 16) & 0xff) as u8);
            out.push(((value >> 8) & 0xff) as u8);
            out.push((value & 0xff) as u8);
        }
        _ => {
            out.push(0xc0 | ((value >> 56) as u8));
            for i in (0..7).rev() {
                out.push(((value >> (i * 8)) & 0xff) as u8);
            }
        }
    }
}

fn varint_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

fn read_varint(r: &mut impl Read) -> Result<u64> {
    let mut bytes = [0; 8];
    r.read_exact(&mut bytes[..1])?;
    let len = 1usize << (bytes[0] >> 6);
    r.read_exact(&mut bytes[1..len])?;
    Ok(read_varint_slice(&bytes[..len])?.0)
}

/// Read one HTTP/3 frame: `[frame_type varint][length varint][payload]`.
fn read_h3_frame(r: &mut impl Read, max_len: usize) -> Result<(u64, Vec<u8>)> {
    let frame_type = read_varint(r)?;
    let len = read_varint(r)?;
    if len > max_len as u64 {
        return Err(Error::protocol(format!(
            "HTTP/3 frame too large ({len} bytes)"
        )));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    Ok((frame_type, payload))
}

/// A nonzero status rejects the stream even when the reason is truncated.
/// For success, skip both length-prefixed fields before reading target data.
fn read_tcp_response(r: &mut impl Read) -> Result<()> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    if b[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria2 server rejected TCP",
        )
        .into());
    }
    for _ in 0..2 {
        let len = read_varint(r)?;
        skip_field(r, len, MAX_RESPONSE_STRING)?;
    }
    Ok(())
}

/// `host:port` (bracketed IPv6), matching `net.JoinHostPort`.
fn encode_address(target: &TargetAddr) -> String {
    match target {
        TargetAddr::Domain(domain, port) => format!("{domain}:{port}"),
        TargetAddr::Ip(addr) => addr.to_string(),
    }
}

fn parse_address(s: &str) -> Result<TargetAddr> {
    if let Some(rest) = s.strip_prefix('[') {
        // [v6]:port
        let (ip, port_part) = rest
            .split_once(']')
            .ok_or_else(|| Error::protocol("Malformed bracketed address"))?;
        let port = port_part
            .strip_prefix(':')
            .ok_or_else(|| Error::protocol("Malformed bracketed address"))?;
        let ip: std::net::Ipv6Addr = ip
            .parse()
            .map_err(|_| Error::protocol("Invalid IPv6 address"))?;
        let port: u16 = port.parse().map_err(|_| Error::protocol("Invalid port"))?;
        Ok(TargetAddr::Ip(SocketAddr::V6(std::net::SocketAddrV6::new(
            ip, port, 0, 0,
        ))))
    } else {
        let (host, port) = s
            .rsplit_once(':')
            .ok_or_else(|| Error::protocol("Address has no port"))?;
        let port: u16 = port.parse().map_err(|_| Error::protocol("Invalid port"))?;
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            Ok(TargetAddr::Ip(SocketAddr::V4(std::net::SocketAddrV4::new(
                ip, port,
            ))))
        } else {
            Ok(TargetAddr::Domain(host.to_string(), port))
        }
    }
}

/// Encode one UDP relay message (Hysteria 2 spec).
fn write_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut full = Vec::with_capacity(addr.len() + payload.len() + 16);
    full.extend_from_slice(&session_id.to_be_bytes());
    full.extend_from_slice(&packet_id.to_be_bytes());
    full.push(frag_id);
    full.push(frag_count);
    write_varint(&mut full, addr.len() as u64);
    full.extend_from_slice(addr.as_bytes());
    full.extend_from_slice(payload);
    full
}

fn parse_udp_message(data: &[u8]) -> Result<(u32, u16, u8, u8, TargetAddr, Vec<u8>)> {
    if data.len() < 8 {
        return Err(Error::protocol("UDP message too short"));
    }
    let mut buf = data;
    let session_id = buf.get_u32();
    let packet_id = buf.get_u16();
    let frag_id = buf.get_u8();
    let frag_count = buf.get_u8();
    if frag_id >= frag_count {
        return Err(Error::protocol("invalid Hysteria2 fragment index"));
    }

    // Address length is a varint; parse by hand since `Buf` gives no varint.
    let (addr_len, addr_bytes) = read_varint_slice(buf)?;
    if addr_len > addr_bytes.len() as u64 {
        return Err(Error::protocol("UDP address truncated"));
    }
    let addr_str = std::str::from_utf8(&addr_bytes[..addr_len as usize])
        .map_err(|_| Error::protocol("UDP address not UTF-8"))?;
    let target = parse_address(addr_str)?;
    let payload = addr_bytes[addr_len as usize..].to_vec();
    Ok((session_id, packet_id, frag_id, frag_count, target, payload))
}

/// Parse a QUIC varint from a byte slice, returning `(value, rest)`.
fn read_varint_slice(data: &[u8]) -> Result<(u64, &[u8])> {
    let first = *data
        .first()
        .ok_or_else(|| Error::protocol("Empty varint"))?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return Err(Error::protocol("Truncated varint"));
    }
    let mut value = (first & 0x3f) as u64;
    for &b in &data[1..len] {
        value = (value << 8) | b as u64;
    }
    Ok((value, &data[len..]))
}

/// Random alphanumeric padding for the auth request.
fn random_padding() -> Vec<u8> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let len = 8 + (crate::engine::random::u8() as usize % 16);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(ALPHABET[crate::engine::random::u8() as usize % ALPHABET.len()]);
    }
    out
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct Hysteria2Outbound {
    config: OutboundConfig,
    hy2_config: Hysteria2Config,
    connection: Mutex<Option<Arc<Hysteria2Connection>>>,
    #[cfg(test)]
    pub(super) fixture_root: Option<&'static [u8]>,
}

impl Hysteria2Outbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::config("Missing server address for Hysteria2"))?
            .clone();

        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for Hysteria2"))?;

        let password = config
            .options
            .get("password")
            .or_else(|| config.options.get("auth"))
            .and_then(nextjson::Value::as_str)
            .filter(|s| !s.is_empty() && !s.contains(char::is_control))
            .map(str::to_owned)
            .ok_or_else(|| Error::config("Missing password for Hysteria2"))?;

        let obfs = if let Some(obfs_type) = config.options.get("obfs").map(yaml_value_to_string) {
            if obfs_type.eq_ignore_ascii_case("salamander") {
                let obfs_password = config
                    .options
                    .get("obfs-password")
                    .and_then(nextjson::Value::as_str)
                    .filter(|s| s.len() >= 4)
                    .ok_or_else(|| {
                        Error::config("Salamander requires a key of at least four bytes")
                    })?
                    .to_owned();
                ObfsType::Salamander(obfs_password)
            } else {
                return Err(Error::config("Unsupported Hysteria2 obfuscation"));
            }
        } else {
            ObfsType::None
        };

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

        let rate = |name: &str| {
            config
                .options
                .get(name)
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| Error::config(format!("Invalid Hysteria2 {name} Mbps")))
                })
                .transpose()
        };
        let up_mbps = rate("up")?;
        let down_mbps = rate("down")?;

        let fingerprint = config
            .options
            .get("fingerprint")
            .map(yaml_value_to_string)
            .filter(|s| !s.is_empty());

        let ports = config
            .options
            .get("ports")
            .map(yaml_value_to_string)
            .filter(|s| !s.is_empty());

        let hop_interval = config
            .options
            .get("hop-interval")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32);

        let disable_mtu_discovery = config
            .options
            .get("disable-mtu-discovery")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if fingerprint.is_some()
            || ports.is_some()
            || hop_interval.is_some()
            || disable_mtu_discovery
        {
            return Err(Error::config(
                "Unsupported Hysteria2 fingerprint, port hopping or MTU option",
            ));
        }
        if alpn.as_slice() != ["h3"]
            || config.options.contains_key("auth") && config.options.contains_key("password")
            || config.options.contains_key("obfs-password") && !config.options.contains_key("obfs")
        {
            return Err(Error::config(
                "Hysteria2 requires h3 and unambiguous credentials",
            ));
        }

        let hy2_config = Hysteria2Config {
            server,
            port,
            password,
            obfs,
            sni,
            skip_cert_verify,
            alpn,
            up_mbps,
            down_mbps,
            fingerprint,
            ports,
            hop_interval,
            disable_mtu_discovery,
        };

        debug!(
            "Creating Hysteria2 outbound: server={}:{}, obfs={:?}, up={:?}Mbps, down={:?}Mbps",
            hy2_config.server,
            hy2_config.port,
            matches!(hy2_config.obfs, ObfsType::Salamander(_)),
            hy2_config.up_mbps,
            hy2_config.down_mbps
        );

        Ok(Self {
            config,
            hy2_config,
            connection: Mutex::new(None),
            #[cfg(test)]
            fixture_root: None,
        })
    }

    pub fn hy2_config(&self) -> &Hysteria2Config {
        &self.hy2_config
    }

    fn build_quic_config(&self, socket_addr: SocketAddr) -> Result<QuicClientConfig> {
        let server_name = self
            .hy2_config
            .sni
            .clone()
            .unwrap_or_else(|| self.hy2_config.server.clone());

        let mut cfg = QuicClientConfig::new(socket_addr, server_name);
        #[cfg(test)]
        {
            cfg.fixture_root = self.fixture_root;
        }
        cfg.alpn.clone_from(&self.hy2_config.alpn);
        cfg.upload_mbps = self.hy2_config.up_mbps.unwrap_or(0);
        cfg.skip_cert_verify = self.hy2_config.skip_cert_verify;
        cfg.idle_timeout = Duration::from_secs(30);
        cfg.keep_alive_interval = Some(Duration::from_secs(10));
        cfg.max_concurrent_bidi_streams = 0;
        cfg.max_concurrent_uni_streams = 100;
        if let ObfsType::Salamander(pwd) = &self.hy2_config.obfs {
            cfg.obfs = Some(Arc::new(PacketObfs::Salamander(Salamander::new(
                pwd.as_bytes(),
            ))));
        }
        Ok(cfg)
    }

    fn get_or_create_connection(&self) -> Result<Arc<Hysteria2Connection>> {
        self.connect_until(Instant::now() + Duration::from_secs(30))
    }

    fn connect_until(&self, end: Instant) -> Result<Arc<Hysteria2Connection>> {
        let mut conn_guard = self
            .connection
            .try_lock_until(end)
            .ok_or_else(|| Error::network("Hysteria2 connection lock timed out"))?;

        if let Some(conn) = conn_guard.as_ref() {
            if !conn.is_closed() {
                return Ok(conn.clone());
            }
            conn.close();
            *conn_guard = None;
        }

        let network = courierust::courierust_net::outbound::generation();
        let socket_addr: SocketAddr = crate::common::socket::resolve_host(
            &self.hy2_config.server,
            self.hy2_config.port,
            remaining(end)?,
        )
        .map_err(|e| {
            Error::network(format!(
                "Failed to resolve Hysteria2 server {}:{}: {e}",
                self.hy2_config.server, self.hy2_config.port
            ))
        })?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::network(format!(
                "No addresses found for Hysteria2 server {}:{}",
                self.hy2_config.server, self.hy2_config.port
            ))
        })?;

        let mut quic_config = self.build_quic_config(socket_addr)?;
        quic_config.handshake_timeout = quic_config.handshake_timeout.min(remaining(end)?);
        let client = QuicClient::new(quic_config);
        let connection = client.connect().map_err(super::tcp::quic_setup_error)?;

        debug!("Hysteria2 QUIC connection established to {socket_addr}");

        let hy2_conn = Arc::new(Hysteria2Connection::new(
            connection,
            network,
            self.hy2_config.password.clone(),
            self.hy2_config.down_mbps,
        ));

        hy2_conn
            .authenticate_until(end)
            .inspect_err(|_| hy2_conn.close())?;
        if hy2_conn.is_closed() {
            hy2_conn.close();
            return Err(Error::network(
                "Hysteria2 connection closed during authentication",
            ));
        }

        *conn_guard = Some(hy2_conn.clone());

        Ok(hy2_conn)
    }

    fn udp_connection(
        &self,
        target: &TargetAddr,
        data: &[u8],
        end: Instant,
    ) -> Result<Arc<Hysteria2Connection>> {
        if !self.udp_configured() {
            return Err(Error::config("Hysteria2 UDP disabled by configuration"));
        }
        validate_udp(target, data)?;
        self.connect_until(end)
    }

    fn udp_configured(&self) -> bool {
        self.config
            .options
            .get("udp")
            .and_then(nextjson::Value::as_bool)
            .unwrap_or(true)
    }

    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(30);
        self.udp_connection(target, data, end)?
            .exchange(target, data, end)
    }
}

impl OutboundProxy for Hysteria2Outbound {
    fn connect(&self) -> Result<()> {
        let _conn = self.get_or_create_connection()?;
        info!(
            "Hysteria2 outbound '{}' connected to {}:{}",
            self.config.tag, self.hy2_config.server, self.hy2_config.port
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
        Some((self.hy2_config.server.clone(), self.hy2_config.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.udp_configured()
            && self.connection.lock().as_ref().is_none_or(|conn| {
                conn.is_closed()
                    || (*conn.udp_enabled.read() && conn.connection.supports_datagrams())
            })
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(30);
        self.udp_connection(target, data, end)?
            .submit(target, data, sink, end)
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

    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Entry(self))
    }

    fn tcp_dialer(&self) -> Option<&dyn super::TcpDialer> {
        Some(self)
    }
}

impl super::RelayEntry for Hysteria2Outbound {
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
    use super::*;

    #[test]
    fn tcp_status_is_final_before_the_message_and_padding() {
        for bytes in [&b"\x01"[..], b"\xff\x06secret\0"] {
            let mut input = bytes;
            let err = read_tcp_response(&mut input).unwrap_err();
            assert_eq!(
                err.io_cause().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(input, &bytes[1..]);
            assert!(!err.to_string().contains("secret"));
        }
        let mut response = vec![0, 2, 8, 9];
        write_varint(&mut response, MAX_RESPONSE_STRING as u64);
        response.resize(response.len() + MAX_RESPONSE_STRING, 0);
        assert!(read_tcp_response(&mut &response[..response.len() - 1]).is_err());
        response.push(99);
        let mut input = response.as_slice();
        read_tcp_response(&mut input).unwrap();
        assert_eq!(input, [99]);
        let mut too_large = vec![0, 0];
        write_varint(&mut too_large, MAX_RESPONSE_STRING as u64 + 1);
        assert!(matches!(
            read_tcp_response(&mut too_large.as_slice()),
            Err(Error::Protocol { .. })
        ));
    }

    #[test]
    fn test_obfs_type_default() {
        assert_eq!(ObfsType::default(), ObfsType::None);
    }

    #[test]
    fn disabled_udp_rejects_both_interfaces_before_connecting() {
        let config = nextjson::from_str(r#"{"tag":"hy2","type":"hysteria2","server":"127.0.0.1","port":443,"password":"test","udp":false}"#).unwrap();
        let proxy = Hysteria2Outbound::new(config).unwrap();
        assert!(!proxy.supports_udp());
        let target = TargetAddr::Ip("127.0.0.1:53".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| panic!("unexpected UDP reply"));
        assert!(matches!(
            proxy.udp_submit(&target, b"data", &sink),
            Err(Error::Config { .. })
        ));
        assert!(matches!(
            proxy.relay_udp_packet(&target, b"data"),
            Err(Error::Config { .. })
        ));
        assert!(proxy.connection.lock().is_none());
    }

    #[test]
    fn test_hysteria2_config_default() {
        let config = Hysteria2Config::default();
        assert_eq!(config.port, 443);
        assert_eq!(config.alpn, vec!["h3".to_string()]);
        assert!(!config.skip_cert_verify);
        assert!(config.up_mbps.is_none());
        assert!(config.down_mbps.is_none());
    }

    #[test]
    fn test_varint_roundtrip() {
        // QUIC varints cap at 2^62 - 1 (the two top bits are the length).
        let max = (1u64 << 62) - 1;
        for value in [
            0u64,
            1,
            63,
            64,
            255,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            max,
        ] {
            let mut out = Vec::new();
            write_varint(&mut out, value);
            assert_eq!(varint_len(value), out.len());
            assert_eq!(read_varint(&mut out.as_slice()).unwrap(), value);
            for split in 0..out.len() {
                assert!(read_varint(&mut &out[..split]).is_err());
            }
            let (decoded, rest) = read_varint_slice(&out).unwrap();
            assert_eq!(decoded, value);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn test_encode_address_variants() {
        assert_eq!(
            encode_address(&TargetAddr::Domain("example.com".to_string(), 443)),
            "example.com:443"
        );
        let v4 = SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(1, 2, 3, 4),
            80,
        ));
        assert_eq!(encode_address(&TargetAddr::Ip(v4)), "1.2.3.4:80");
        let v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            443,
            0,
            0,
        ));
        assert_eq!(encode_address(&TargetAddr::Ip(v6)), "[::1]:443");
    }

    #[test]
    fn test_parse_address_roundtrip() {
        let cases = [
            TargetAddr::Domain("example.com".to_string(), 443),
            TargetAddr::Ip(SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::new(1, 2, 3, 4),
                8080,
            ))),
            TargetAddr::Ip(SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::LOCALHOST,
                8443,
                0,
                0,
            ))),
        ];
        for target in cases {
            let s = encode_address(&target);
            let parsed = parse_address(&s).unwrap();
            assert_eq!(parsed, target, "for {s}");
        }
    }

    #[test]
    fn test_parse_address_rejects_garbage() {
        assert!(parse_address("").is_err());
        assert!(parse_address("no-port").is_err());
        assert!(parse_address("host:notaport").is_err());
        assert!(parse_address("[::1]443").is_err());
    }

    #[test]
    fn test_udp_message_roundtrip() {
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let payload = b"hello hysteria2 udp";
        let msg = write_udp_message(0xdeadbeef, 0x1234, 2, 5, &encode_address(&target), payload);

        let (session, packet, frag_id, frag_count, decoded_target, decoded_payload) =
            parse_udp_message(&msg).unwrap();
        assert_eq!(session, 0xdeadbeef);
        assert_eq!(packet, 0x1234);
        assert_eq!(frag_id, 2);
        assert_eq!(frag_count, 5);
        assert_eq!(decoded_target, target);
        assert_eq!(decoded_payload, payload);
    }

    #[test]
    fn test_udp_message_rejects_short() {
        assert!(parse_udp_message(&[0u8; 7]).is_err());
    }

    #[test]
    fn test_fragment_assembler_reassembles() {
        let mut a = Fragments::default();
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        assert!(
            a.add((1, 2), 0, 3, Some(target.clone()), b"hel".to_vec())
                .is_none()
        );
        assert!(
            a.add((1, 2), 2, 3, Some(target.clone()), b"lo".to_vec())
                .is_none()
        );
        let (t, full) = a
            .add((1, 2), 1, 3, Some(target.clone()), b"lo wor".to_vec())
            .unwrap();
        assert_eq!(t, target);
        assert_eq!(full, b"hello worlo");
    }

    #[test]
    fn test_fragment_assembler_separates_packets() {
        let mut a = Fragments::default();
        // Two distinct packets; the assembler keeps them separate.
        a.add(
            (1, 1),
            0,
            2,
            Some(TargetAddr::Domain("a".into(), 1)),
            b"x".to_vec(),
        );
        let out = a.add(
            (1, 2),
            0,
            1,
            Some(TargetAddr::Domain("b".into(), 2)),
            b"y".to_vec(),
        );
        assert_eq!(out.unwrap().1, b"y");
    }

    #[test]
    fn auth_response_distinguishes_credentials_from_broken_frames() {
        let check = |status: &str, name: &str, value: &str| {
            auth_response(&h3::encode_fields(&[
                (":status", status.as_bytes().to_vec()),
                (name, value.as_bytes().to_vec()),
            ]))
        };
        assert_eq!(check("103", "hysteria-udp", "true").unwrap(), None);
        assert_eq!(check("233", "hysteria-udp", "TRUE").unwrap(), Some(true));
        assert_eq!(check("233", "hysteria-udp", "false").unwrap(), Some(false));
        for status in ["200", "401", "404"] {
            let error = check(status, "x-reason", "sensitive").unwrap_err();
            assert!(matches!(error, Error::Auth { username: None, .. }));
            assert!(!error.to_string().contains("sensitive"));
        }
        for status in ["101", "23", "+23", "999", "2330"] {
            assert!(matches!(
                check(status, "hysteria-udp", "true"),
                Err(Error::Protocol { .. })
            ));
        }
        assert!(matches!(
            check("233", ":status", "403"),
            Err(Error::Protocol { .. })
        ));
    }

    #[test]
    fn test_auth_field_section_roundtrip() {
        let fields = vec![
            (":method", b"POST".to_vec()),
            (":scheme", b"https".to_vec()),
            (":authority", b"hysteria".to_vec()),
            (":path", b"/auth".to_vec()),
            ("hysteria-auth", b"secret-password".to_vec()),
            ("hysteria-cc-rx", b"12500000".to_vec()),
        ];
        let block = h3::encode_fields(&fields);
        let decoded = h3::decode_fields(&block).unwrap();
        let pairs: Vec<(String, Vec<u8>)> = fields
            .iter()
            .map(|(n, v)| (n.to_string(), v.clone()))
            .collect();
        assert_eq!(decoded, pairs);
    }

    #[test]
    fn test_auth_field_section_dynamic_reference_is_refused() {
        // A field line that references a dynamic-table entry (index 8 below
        // Base 0) must fail: this connection advertises capacity 0.
        let block = [
            // Required Insert Count = 0, Base = 0.
            0x00, 0x00, // Indexed Field Line: `1` + T=0 + index 8 -> dynamic.
            0x88,
        ];
        assert!(h3::decode_fields(&block).is_err());
    }
}
