//! Tailscale DERP relay client.
//!
//! DERP is the fallback transport when two Tailscale nodes cannot reach each
//! other directly over UDP. It is a framed protocol over an HTTP upgrade to
//! a TLS WebSocket-like byte stream: the client authenticates with an NaCl
//! box sealed to the server's node key, then sends and receives encrypted
//! WireGuard datagrams addressed by node public key.

use super::key;
use super::map::DerpNode;
use super::nacl_box;
use crate::common::{
    CancellationToken,
    cancel::CancelRegistration,
    driver_wake::DriverWake,
    socket,
    stream::{BoxStream, StreamHandle},
};
use crate::protocol::ProtocolError;
use crate::protocol::tls::{ClientConfig, TlsConnector};
use nextjson::Value;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::ops::Range;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Magic prefix of the DERP server greeting: `"DERP🔑"`.
pub const MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEPALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;
pub const FRAME_HEALTH: u8 = 0x14;
pub const FRAME_RESTARTING: u8 = 0x15;

const MAX_INFO_LEN: usize = 1 << 20;
const MAX_PACKET_SIZE: usize = 64 << 10;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

/// Events surfaced by [`DerpClient::poll`].
#[derive(Debug)]
pub enum DerpEvent {
    /// A relayed WireGuard datagram from `source`.
    Packet { source: [u8; 32], data: Vec<u8> },
    /// The relay reports that `source` is no longer connected.
    PeerGone { source: [u8; 32] },
    /// The relay is restarting; the caller should reconnect.
    Restarting,
}

/// A connected DERP relay session.
pub struct DerpClient {
    stream: BoxStream,
    _cancel: Option<CancelRegistration>,
    pub server_key: [u8; 32],
    info_key: zeroize::Zeroizing<[u8; KEY_LEN]>,
    rx_raw: Vec<u8>,
    consumed: usize,
    tx: Vec<u8>,
    rate: Option<SendBudget>,
    ping: Option<[u8; 8]>,
    unhealthy: bool,
    restart: Option<(Duration, Duration)>,
    dead: bool,
}

struct SendBudget {
    bytes_per_second: u32,
    burst: u32,
    credit: u64,
    updated: Instant,
}

impl SendBudget {
    // Use byte-nanoseconds so frequent small sends never lose fractional credit.
    fn admit(&mut self, size: usize, now: Instant) -> bool {
        const SCALE: u64 = 1_000_000_000;
        let elapsed = now.saturating_duration_since(self.updated).as_nanos();
        let added = (elapsed * self.bytes_per_second as u128).min(u64::MAX as u128) as u64;
        self.updated = now;
        self.credit = self
            .credit
            .saturating_add(added)
            .min(self.burst as u64 * SCALE);
        let Some(left) = self.credit.checked_sub(size as u64 * SCALE) else {
            return false;
        };
        self.credit = left;
        true
    }
}

fn server_info(shared: &[u8; 32], frame: &[u8]) -> Result<Option<SendBudget>, ProtocolError> {
    let (nonce, sealed) = frame
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(ProtocolError::AuthFailed)?;
    if !(16..=MAX_INFO_LEN).contains(&sealed.len()) {
        return Err(ProtocolError::AuthFailed);
    }
    let plain =
        nacl_box::open_precomputed(shared, nonce, sealed).ok_or(ProtocolError::AuthFailed)?;
    let crate::common::json_map::CheckedValue(info) =
        nextjson::from_slice(&plain).map_err(|_| ProtocolError::AuthFailed)?;
    if info
        .get("version")
        .and_then(crate::common::json_map::exact_u64)
        != Some(2)
    {
        return Err(ProtocolError::Protocol(
            "incompatible DERP ServerInfo".into(),
        ));
    }
    let limit = |key| match info.get(key) {
        None => Ok(0),
        Some(v) => crate::common::json_map::exact_u64(v)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| ProtocolError::Protocol("invalid DERP rate limit".into())),
    };
    match (
        limit("TokenBucketBytesPerSecond")?,
        limit("TokenBucketBytesBurst")?,
    ) {
        (0, _) => Ok(None),
        (_, 0) => Err(ProtocolError::Protocol("incomplete DERP rate limit".into())),
        (bytes_per_second, burst) => Ok(Some(SendBudget {
            bytes_per_second,
            burst,
            credit: burst as u64 * 1_000_000_000,
            updated: Instant::now(),
        })),
    }
}

fn remaining(deadline: Instant) -> Result<Duration, ProtocolError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ProtocolError::Timeout)
}

fn read_head(
    stream: &mut BoxStream,
    deadline: Instant,
    limit: usize,
) -> Result<(u16, Vec<(String, String)>), ProtocolError> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let left = remaining(deadline)?;
        stream
            .set_read_timeout(Some(left.min(Duration::from_millis(250))))
            .ok();
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(ProtocolError::Network(
                    "DERP server closed during HTTP upgrade".into(),
                ));
            }
            Ok(_) => head.push(byte[0]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Err(ProtocolError::Network(format!("DERP HTTP upgrade: {e}")));
            }
        }
        if head.len() > limit {
            return Err(ProtocolError::Protocol(
                "DERP HTTP response head too large".into(),
            ));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    if parts.next() != Some("HTTP/1.1") {
        return Err(ProtocolError::Protocol("invalid DERP HTTP version".into()));
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ProtocolError::Protocol(format!("invalid DERP status: {status_line}")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| ProtocolError::Protocol("malformed DERP HTTP header".into()))?;
        if name.is_empty()
            || name.contains(char::is_whitespace)
            || line.contains(['\r', '\n', '\0'])
        {
            return Err(ProtocolError::Protocol("invalid DERP HTTP header".into()));
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok((status, headers))
}

fn write_frame(stream: &mut dyn Write, kind: u8, payload: &[u8]) -> Result<(), ProtocolError> {
    if payload.len() > MAX_INFO_LEN {
        return Err(ProtocolError::Protocol("DERP frame too large".into()));
    }
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream
        .write_all(&head)
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|e| ProtocolError::Network(format!("DERP write failed: {e}")))
}

fn random_nonce() -> Result<[u8; NONCE_LEN], ProtocolError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|_| ProtocolError::Crypto("OS randomness unavailable".into()))?;
    Ok(nonce)
}

struct Setup {
    stream: BoxStream,
    cancel: Option<CancelRegistration>,
    deadline: crate::common::timer::TimerHandle,
}

// Enable queue wakes only after the TLS, HTTP and DERP handshakes. The
// channel belongs to the region and survives replacement of its TCP socket.
type ReadSignal = Arc<OnceLock<Arc<DriverWake>>>;

struct RegionReader {
    socket: Arc<TcpStream>,
    signal: ReadSignal,
}

impl courierust::courierust_io::Read for RegionReader {
    fn read(&mut self, dst: &mut [u8]) -> courierust::Result<usize> {
        // Wait underneath TLS so buffered records are always drained first.
        // WouldBlock leaves even a partially received TLS record resumable.
        #[cfg(any(unix, windows))]
        if let Some(wake) = self.signal.get()
            && !wake.queued_tcp_readable(&self.socket, Duration::from_millis(100))?
        {
            return Err(courierust::Error::new(
                courierust::courierust_error::ErrorKind::WouldBlock,
            ));
        }
        courierust::courierust_io::Read::read(&mut self.socket, dst)
    }
}

fn certificate_pin(node: &DerpNode) -> Result<Option<[u8; 32]>, ProtocolError> {
    node.cert_name
        .as_deref()
        .and_then(|name| name.strip_prefix("sha256-raw:"))
        .map(|hex| {
            crate::crypto::codec::hex_decode(hex.as_bytes())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| ProtocolError::Tls("invalid DERP certificate pin".into()))
        })
        .transpose()
}

fn dns_candidates(
    node: &DerpNode,
    dial: &socket::DialContext,
    deadline: Instant,
    stop: &CancellationToken,
) -> Result<Vec<SocketAddr>, ProtocolError> {
    let mut addresses = dial
        .resolve_host_with_cancel(
            &node.host_name,
            node.derp_port,
            remaining(deadline)?.min(Duration::from_secs(10)),
            Some(stop),
        )
        .map_err(|e| ProtocolError::Network(format!("DERP lookup: {e}")))?;
    addresses.retain(|addr| {
        let allowed = if addr.is_ipv4() {
            node.ipv4.is_none()
        } else {
            node.ipv6.is_none()
        };
        allowed && addr.port() == node.derp_port && DerpNode::valid_ip(addr.ip())
    });
    if addresses.len() <= 1 {
        return Ok(addresses);
    }
    let mut candidates = Vec::with_capacity(addresses.len().min(8));
    for addr in socket::dial_order(&addresses) {
        if !candidates.contains(&addr) {
            candidates.push(addr);
            if candidates.len() == 8 {
                break;
            }
        }
    }
    Ok(candidates)
}

fn connect_tls_stream(
    node: &DerpNode,
    tcp: TcpStream,
    pinned: Option<&[u8; 32]>,
    extra_roots: &[Vec<u8>],
    deadline: Instant,
    stop: &CancellationToken,
    signal: Option<&ReadSignal>,
) -> Result<Setup, ProtocolError> {
    let server_name = node
        .cert_name
        .as_deref()
        .filter(|name| !name.starts_with("sha256-raw:"))
        .unwrap_or(&node.host_name)
        .to_string();
    let left = remaining(deadline)?;
    crate::common::socket::configure(&tcp, Some(left), Some(left))
        .map_err(|e| ProtocolError::Network(format!("DERP socket: {e}")))?;
    let connector = TlsConnector::new(ClientConfig {
        server_name: Some(server_name.clone()),
        alpn: vec!["http/1.1".into()],
        skip_cert_verify: pinned.is_some(),
        enable_sni: true,
    })
    .map_err(|e| ProtocolError::Tls(format!("DERP TLS: {e}")))?;
    let tcp = Arc::new(tcp);
    let weak = Arc::downgrade(&tcp);
    let cancel = stop.on_cancel_scoped(move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown_shared(std::net::Shutdown::Both);
        }
    });
    let deadline = crate::common::stream::handshake::socket_deadline(&tcp, deadline)
        .map_err(|_| ProtocolError::Timeout)?;
    if stop.is_cancelled() {
        return Err(ProtocolError::Timeout);
    }
    let (stream, peer_cert) = if let Some(signal) = signal {
        let reader = RegionReader {
            socket: tcp.clone(),
            signal: signal.clone(),
        };
        connector.connect_with_reader(reader, tcp, &server_name, extra_roots, &[])
    } else {
        connector.connect_shared(tcp, &server_name, extra_roots)
    }
    .map_err(|e| ProtocolError::Tls(format!("DERP TLS handshake: {e}")))?;
    if let Some(expected) = pinned {
        use crate::crypto::digest::Digest;
        let cert = peer_cert.ok_or_else(|| {
            ProtocolError::Tls("DERP server presented no certificate for pinning".into())
        })?;
        let mut hash = crate::crypto::hash::Sha256::new();
        hash.update(&cert);
        let digest = hash.finalize();
        if digest.as_slice() != expected.as_slice() {
            return Err(ProtocolError::Tls("DERP certificate pin mismatch".into()));
        }
    }
    Ok(Setup {
        stream,
        cancel,
        deadline,
    })
}

impl DerpClient {
    /// Connect to a DERP node, authenticate with ClientInfo and read the
    /// server greeting.
    pub fn connect(
        node: &DerpNode,
        node_private: &[u8; 32],
        extra_roots: &[Vec<u8>],
        deadline: Instant,
    ) -> Result<Self, ProtocolError> {
        Self::connect_region(
            node,
            node_private,
            extra_roots,
            deadline,
            true,
            &CancellationToken::new(),
            None,
        )
    }

    pub(crate) fn connect_region(
        node: &DerpNode,
        node_private: &[u8; 32],
        extra_roots: &[Vec<u8>],
        deadline: Instant,
        preferred: bool,
        stop: &CancellationToken,
        wake: Option<&Arc<DriverWake>>,
    ) -> Result<Self, ProtocolError> {
        if node.host_name.is_empty()
            || node
                .host_name
                .contains(|c: char| c.is_control() || c.is_whitespace())
            || node.stun_only
            || node.derp_port == 0
        {
            return Err(ProtocolError::Protocol("invalid DERP endpoint".into()));
        }
        if stop.is_cancelled() {
            return Err(ProtocolError::Timeout);
        }
        let pin = certificate_pin(node)?;
        let dial = socket::DialContext::current().for_role(socket::DnsRole::ProxyServer);
        dial.ensure_active()
            .map_err(|e| ProtocolError::Network(e.to_string()))?;
        let mut candidates = Vec::new();
        for (addr, v4) in [(node.ipv4, true), (node.ipv6, false)] {
            if let Some(ip) = addr.filter(|ip| ip.is_ipv4() == v4 && DerpNode::valid_ip(*ip)) {
                candidates.push(SocketAddr::new(ip, node.derp_port));
            }
        }
        // DNS for a missing family is a fallback. An explicitly routed relay
        // must remain reachable even when the resolver depends on this tunnel.
        let mut lookup = node.ipv4.is_none() || node.ipv6.is_none();
        // The first reachable TCP socket can stall or fail at TLS, HTTP
        // upgrade or ServerInfo. Reserve time for another address, keeping
        // the original authority and trust requirements for every attempt.
        let mut race = dial.tcp_concurrent();
        let signal = wake.map(|_| Arc::new(OnceLock::new()));
        let mut last = None;
        while lookup || !candidates.is_empty() {
            if stop.is_cancelled() {
                return Err(ProtocolError::Timeout);
            }
            if candidates.is_empty() {
                lookup = false;
                candidates = match dns_candidates(node, &dial, deadline, stop) {
                    _ if stop.is_cancelled() => return Err(ProtocolError::Timeout),
                    Ok(addrs) if !addrs.is_empty() => addrs,
                    Ok(_) => break,
                    Err(e) => return Err(last.unwrap_or(e)),
                };
            }
            let now = Instant::now();
            let attempts = candidates.len() as u32 + u32::from(lookup);
            let end = now + deadline.saturating_duration_since(now) / attempts;
            let budget = remaining(end)?.min(Duration::from_secs(10));
            let socket = if race && candidates.len() > 1 {
                race = false;
                socket::connect_first(&candidates, budget, Some(stop)).map(|winner| {
                    candidates.retain(|addr| *addr != winner.address);
                    winner.stream
                })
            } else {
                socket::connect_addr_with_cancel(&candidates.remove(0), budget, Some(stop))
                    .map(|dial| dial.stream)
            };
            let attempt = socket
                .map_err(|e| ProtocolError::Network(format!("DERP TCP connect: {e}")))
                .and_then(|tcp| {
                    connect_tls_stream(
                        node,
                        tcp,
                        pin.as_ref(),
                        extra_roots,
                        end,
                        stop,
                        signal.as_ref(),
                    )
                })
                .and_then(|setup| Self::authenticate(setup, node, node_private, end, preferred));
            match attempt {
                Ok(client) => {
                    if let (Some(signal), Some(wake)) = (signal, wake) {
                        signal.get_or_init(|| wake.clone());
                    }
                    return Ok(client);
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| ProtocolError::Network("no DERP endpoint".into())))
    }

    fn authenticate(
        setup: Setup,
        node: &DerpNode,
        node_private: &[u8; 32],
        deadline: Instant,
        preferred: bool,
    ) -> Result<Self, ProtocolError> {
        let Setup {
            mut stream,
            cancel,
            deadline: _deadline,
        } = setup;
        let host = if node.host_name.contains(':') {
            format!("[{}]", node.host_name)
        } else {
            node.host_name.clone()
        };
        let host_header = if node.derp_port == 443 {
            host
        } else {
            format!("{host}:{}", node.derp_port)
        };
        let request = format!(
            "GET /derp HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: corduit/{}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        );
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| ProtocolError::Network(format!("DERP upgrade request: {e}")))?;
        let (status, headers) = read_head(&mut stream, deadline, 64 * 1024)?;
        if status != 101 {
            return Err(ProtocolError::Network(format!(
                "DERP server rejected upgrade with HTTP {status}"
            )));
        }
        let upgrade = headers
            .iter()
            .find(|(k, _)| k == "upgrade")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if !upgrade.eq_ignore_ascii_case("DERP")
            || headers.iter().filter(|(name, _)| name == "upgrade").count() != 1
            || !headers.iter().any(|(name, value)| {
                name == "connection"
                    && value
                        .split(',')
                        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
        {
            return Err(ProtocolError::Protocol(format!(
                "DERP upgraded to unexpected protocol '{upgrade}'"
            )));
        }
        stream
            .set_read_timeout(Some(Duration::from_millis(5)))
            .map_err(|e| ProtocolError::Network(e.to_string()))?;
        let node_public = key::public_from_private(node_private);
        let mut client = Self {
            stream,
            _cancel: cancel,
            server_key: [0u8; 32],
            info_key: zeroize::Zeroizing::default(),
            rx_raw: Vec::new(),
            consumed: 0,
            tx: Vec::new(),
            rate: None,
            ping: None,
            unhealthy: false,
            restart: None,
            dead: false,
        };
        // Server greeting: FrameServerKey = Magic || server public key.
        let (kind, range) = loop {
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout);
            }
            if let Some(frame) = client.read_frame()? {
                break frame;
            }
        };
        let payload = &client.rx_raw[range];
        if kind != FRAME_SERVER_KEY || payload.len() < MAGIC.len() + KEY_LEN {
            return Err(ProtocolError::Protocol(format!(
                "unexpected DERP server greeting type {kind:#x} len {}",
                payload.len()
            )));
        }
        if payload[..MAGIC.len()] != MAGIC {
            return Err(ProtocolError::Protocol(
                "invalid DERP server greeting magic".into(),
            ));
        }
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(&payload[MAGIC.len()..MAGIC.len() + KEY_LEN]);
        if server_key.iter().all(|&b| b == 0) {
            return Err(ProtocolError::Protocol("DERP server key is zero".into()));
        }
        client.server_key = server_key;
        *client.info_key = nacl_box::beforenm(node_private, &server_key)?;

        // ClientInfo: version 2, ping acknowledgement support.
        let mut info = nextjson::Map::new();
        info.insert("version".into(), Value::from(2u64));
        info.insert("CanAckPings".into(), Value::from(true));
        let info_json = nextjson::to_string(&Value::Object(info))
            .map_err(|e| ProtocolError::Protocol(format!("DERP client info JSON: {e}")))?;
        let nonce = random_nonce()?;
        let sealed = nacl_box::seal_precomputed(&client.info_key, &nonce, info_json.as_bytes());
        let mut frame = Vec::with_capacity(KEY_LEN + NONCE_LEN + sealed.len());
        frame.extend_from_slice(&node_public);
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&sealed);
        {
            let stream: &mut dyn Write = &mut client.stream;
            write_frame(stream, FRAME_CLIENT_INFO, &frame)?;
            write_frame(stream, FRAME_NOTE_PREFERRED, &[preferred as u8])?;
        }
        loop {
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout);
            }
            let Some((kind, range)) = client.read_frame()? else {
                continue;
            };
            let payload = &client.rx_raw[range];
            match kind {
                FRAME_SERVER_INFO => {
                    client.rate = server_info(&client.info_key, payload)?;
                    break;
                }
                FRAME_PING => {
                    if payload.len() >= 8 {
                        write_frame(&mut *client.stream, FRAME_PONG, &payload[..8])?;
                    }
                }
                FRAME_KEEPALIVE => {}
                FRAME_HEALTH => client.unhealthy = !payload.is_empty(),
                FRAME_RESTARTING => {
                    return Err(ProtocolError::Network(
                        "DERP server is restarting during handshake".into(),
                    ));
                }
                FRAME_RECV_PACKET | FRAME_PEER_GONE | FRAME_SERVER_KEY => {
                    return Err(ProtocolError::AuthFailed);
                }
                _ => {}
            }
        }
        remaining(deadline)?;
        client
            .stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|e| ProtocolError::Network(e.to_string()))?;
        Ok(client)
    }

    /// The payload range is valid in `rx_raw` until the next read. Control
    /// frames need no allocation and a datagram is copied only once, without
    /// its source key, when ownership passes to the receiver.
    fn read_frame(&mut self) -> Result<Option<(u8, Range<usize>)>, ProtocolError> {
        if self.dead {
            return Err(ProtocolError::Network("DERP connection closed".into()));
        }
        if self.consumed != 0 {
            if self.rx_raw.capacity() > 128 * 1024 {
                // A large control message may have a small following frame
                // in the same TLS record. Do not pin the large buffer for it.
                self.rx_raw = self.rx_raw[self.consumed..].to_vec();
                self.consumed = 0;
            } else if self.consumed == self.rx_raw.len() {
                self.rx_raw.clear();
                self.consumed = 0;
            }
        }
        // Bound a single poll even when the peer trickles a frame without idling.
        for _ in 0..32 {
            let unread = &self.rx_raw[self.consumed..];
            if unread.len() >= 5 {
                let kind = unread[0];
                let len = u32::from_be_bytes(unread[1..5].try_into().unwrap()) as usize;
                let limit = match kind {
                    FRAME_RECV_PACKET => KEY_LEN + MAX_PACKET_SIZE,
                    FRAME_SERVER_INFO => NONCE_LEN + MAX_INFO_LEN,
                    _ => MAX_INFO_LEN,
                };
                if len > limit || (kind == FRAME_RECV_PACKET && len < KEY_LEN) {
                    self.dead = true;
                    return Err(ProtocolError::Protocol(format!(
                        "invalid DERP frame length {len}"
                    )));
                }
                if unread.len() >= 5 + len {
                    let start = self.consumed + 5;
                    self.consumed = start + len;
                    return Ok(Some((kind, start..self.consumed)));
                }
            }
            if self.consumed != 0 {
                self.rx_raw.drain(..self.consumed);
                self.consumed = 0;
            }
            let mut buf = [0u8; 4096];
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.dead = true;
                    return Err(ProtocolError::Network("DERP connection closed".into()));
                }
                Ok(n) => {
                    if self.rx_raw.len() + n > MAX_INFO_LEN + NONCE_LEN + 5 + 4096 {
                        self.dead = true;
                        return Err(ProtocolError::Protocol("DERP frame too large".into()));
                    }
                    self.rx_raw.extend_from_slice(&buf[..n]);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => {
                    self.dead = true;
                    return Err(ProtocolError::Network(format!("DERP read failed: {e}")));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn keepalive(&mut self) -> Result<(), ProtocolError> {
        if self.ping.is_some() {
            self.dead = true;
            return Err(ProtocolError::Timeout);
        }
        let mut txid = [0; 8];
        getrandom::fill(&mut txid)
            .map_err(|_| ProtocolError::Crypto("DERP ping entropy unavailable".into()))?;
        write_frame(&mut *self.stream, FRAME_PING, &txid).inspect_err(|_| self.dead = true)?;
        self.ping = Some(txid);
        Ok(())
    }

    /// Send an encrypted WireGuard datagram to `dst`.
    pub fn send_packet(&mut self, dst: &[u8; 32], payload: &[u8]) -> Result<(), ProtocolError> {
        if payload.len() > MAX_PACKET_SIZE {
            return Err(ProtocolError::Protocol("DERP packet too large".into()));
        }
        if self.dead {
            return Err(ProtocolError::Network("DERP connection closed".into()));
        }
        let size = KEY_LEN + payload.len();
        if self
            .rate
            .as_mut()
            .is_some_and(|rate| !rate.admit(size + 5, Instant::now()))
        {
            return Err(ProtocolError::Network("DERP send rate exceeded".into()));
        }
        self.tx.clear();
        self.tx.reserve(size + 5);
        self.tx.push(FRAME_SEND_PACKET);
        self.tx.extend_from_slice(&(size as u32).to_be_bytes());
        self.tx.extend_from_slice(dst);
        self.tx.extend_from_slice(payload);
        let result = self
            .stream
            .write_all(&self.tx)
            .and_then(|()| self.stream.flush())
            .map_err(|e| {
                self.dead = true;
                ProtocolError::Network(format!("DERP write failed: {e}"))
            });
        if self.tx.capacity() > 128 * 1024 {
            self.tx = Vec::new();
        }
        result
    }

    /// Poll for one relayed packet or peer event. Returns `Ok(None)` when no
    /// frame arrived within the poll window.
    pub fn poll(&mut self) -> Result<Option<DerpEvent>, ProtocolError> {
        for _ in 0..16 {
            let Some((kind, range)) = self.read_frame()? else {
                return Ok(None);
            };
            let payload = &self.rx_raw[range];
            match kind {
                FRAME_RECV_PACKET => {
                    if payload.len() <= KEY_LEN {
                        continue;
                    }
                    let mut source = [0u8; 32];
                    source.copy_from_slice(&payload[..KEY_LEN]);
                    let data = payload[KEY_LEN..].to_vec();
                    return Ok(Some(DerpEvent::Packet { source, data }));
                }
                FRAME_PING => {
                    if payload.len() >= 8 {
                        write_frame(&mut *self.stream, FRAME_PONG, &payload[..8])
                            .inspect_err(|_| self.dead = true)?;
                    }
                }
                FRAME_PEER_GONE => {
                    if payload.len() >= KEY_LEN {
                        let mut source = [0u8; 32];
                        source.copy_from_slice(&payload[..KEY_LEN]);
                        return Ok(Some(DerpEvent::PeerGone { source }));
                    }
                }
                FRAME_RESTARTING if payload.len() >= 8 => {
                    let millis = |b: &[u8]| {
                        Duration::from_millis(u32::from_be_bytes(b.try_into().unwrap()).into())
                    };
                    self.restart = Some((millis(&payload[..4]), millis(&payload[4..8])));
                    self.dead = true;
                    return Ok(Some(DerpEvent::Restarting));
                }
                FRAME_PONG if self.ping.as_ref().is_some_and(|id| payload.starts_with(id)) => {
                    self.ping = None
                }
                FRAME_HEALTH => self.unhealthy = !payload.is_empty(),
                FRAME_SERVER_INFO => {
                    self.rate =
                        server_info(&self.info_key, payload).inspect_err(|_| self.dead = true)?;
                }
                FRAME_SERVER_KEY => {
                    self.dead = true;
                    return Err(ProtocolError::Protocol(
                        "unexpected second DERP greeting".into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    pub fn is_closed(&self) -> bool {
        self.dead
    }

    /// Whether the connected server has reported an unresolved health issue.
    pub fn is_unhealthy(&self) -> bool {
        self.unhealthy
    }

    /// Server's suggested initial delay and retry window, when restarting.
    pub fn restart_advice(&self) -> Option<(Duration, Duration)> {
        self.restart
    }

    pub fn close(&mut self) {
        self.dead = true;
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
pub(crate) mod mock_derp {
    use super::*;
    use crate::protocol::cert::CertificateAuthority;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    pub struct MockDerp {
        pub node: DerpNode,
        pub server_key: [u8; 32],
        pub ca_der: Vec<u8>,
        pub ca_pem: String,
        pub received: Arc<Mutex<Vec<Vec<u8>>>>,
        pub client_keys: Arc<Mutex<Vec<[u8; 32]>>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl MockDerp {
        pub fn spawn() -> Self {
            Self::spawn_inner(None, TcpListener::bind(("127.0.0.1", 0)).unwrap())
        }

        pub(super) fn on_listener(listener: TcpListener) -> Self {
            Self::spawn_inner(None, listener)
        }

        /// Mock relay that also terminates WireGuard as `peer_public` (the
        /// private key for that key must be supplied) and answers a UDP
        /// "ping" inside the tunnel with "pong".
        pub fn spawn_wireguard_peer(peer_private: [u8; 32], peer_public: [u8; 32]) -> Self {
            Self::spawn_inner(
                Some((peer_private, peer_public)),
                TcpListener::bind(("127.0.0.1", 0)).unwrap(),
            )
        }

        fn spawn_inner(wg_peer: Option<([u8; 32], [u8; 32])>, listener: TcpListener) -> Self {
            let (ca, _key_der) = CertificateAuthority::generate_with_key("Mock DERP CA").unwrap();
            let cert = ca
                .issue_server("localhost", &["localhost".into()], &[])
                .unwrap();
            let ca_der = ca.certificate_der().to_vec();
            let ca_pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                courierust::courierust_crypto::base64::encode(&ca_der)
            );
            let identity = cert.identity.clone();
            let server_private = key::generate_private_key().unwrap();
            let server_public = key::public_from_private(&server_private);
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let received = Arc::new(Mutex::new(Vec::new()));
            let client_keys = Arc::new(Mutex::new(Vec::new()));
            let stop_thread = stop.clone();
            let received_thread = received.clone();
            let keys_thread = client_keys.clone();
            let handle = thread::spawn(move || {
                while !stop_thread.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((tcp, _)) => {
                            let _ = tcp.set_nonblocking(false);
                            let _ = run_connection(
                                tcp,
                                identity.clone(),
                                server_private,
                                received_thread.clone(),
                                keys_thread.clone(),
                                stop_thread.clone(),
                                wg_peer,
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                node: DerpNode {
                    name: "mock".into(),
                    host_name: "localhost".into(),
                    ipv4: addr.is_ipv4().then_some(addr.ip()),
                    ipv6: addr.is_ipv6().then_some(addr.ip()),
                    derp_port: addr.port(),
                    stun_port: -1,
                    stun_only: false,
                    cert_name: None,
                },
                server_key: server_public,
                ca_der,
                ca_pem,
                received,
                client_keys,
                stop,
                handle: Some(handle),
            }
        }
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

    impl Drop for MockDerp {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn run_connection(
        tcp: TcpStream,
        identity: courierust::courierust_tls::Identity,
        server_private: [u8; 32],
        received: Arc<Mutex<Vec<Vec<u8>>>>,
        client_keys: Arc<Mutex<Vec<[u8; 32]>>>,
        stop: Arc<AtomicBool>,
        wg_peer: Option<([u8; 32], [u8; 32])>,
    ) -> Result<(), ProtocolError> {
        tcp.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let acceptor = courierust::courierust_tls::TlsAcceptor::new(
            courierust::courierust_tls::ServerConfig {
                identity,
                alpn: vec![b"http/1.1".to_vec()],
                min_version: courierust::courierust_tls::TlsVersion::Tls12,
                max_version: courierust::courierust_tls::TlsVersion::Tls13,
                session_ticket_key: None,
                client_auth: None,
            },
        );
        let raw = Arc::new(tcp);
        let tls = acceptor
            .accept(raw.clone(), raw.clone())
            .map_err(|e| ProtocolError::Tls(e.to_string()))?;
        use crate::common::stream::SyncStream;
        let mut stream = crate::protocol::tls::TlsStream::new(tls, raw);
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream
                .read_exact(&mut byte)
                .map_err(|e| ProtocolError::Network(e.to_string()))?;
            head.push(byte[0]);
            if head.len() > 16 * 1024 {
                return Err(ProtocolError::Protocol("DERP request head too big".into()));
            }
        }
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
            )
            .and_then(|()| stream.flush())
            .map_err(|e| ProtocolError::Network(e.to_string()))?;
        let server_public = key::public_from_private(&server_private);
        let mut greeting = MAGIC.to_vec();
        greeting.extend_from_slice(&server_public);
        write_frame(&mut stream, FRAME_SERVER_KEY, &greeting)?;
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .ok();

        let mut buf = Vec::new();
        let mut client_key: Option<[u8; 32]> = None;
        let mut ping_sent = false;
        let mut wg_session: Option<crate::protocol::wireguard::WireguardSession> = None;
        while !stop.load(Ordering::Acquire) {
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    while buf.len() >= 5 {
                        let kind = buf[0];
                        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
                        if buf.len() < 5 + len {
                            break;
                        }
                        let payload = buf[5..5 + len].to_vec();
                        buf.drain(..5 + len);
                        match kind {
                            FRAME_CLIENT_INFO => {
                                if payload.len() < KEY_LEN + NONCE_LEN + 16 {
                                    return Err(ProtocolError::Protocol(
                                        "short DERP client info".into(),
                                    ));
                                }
                                let mut key_bytes = [0u8; 32];
                                key_bytes.copy_from_slice(&payload[..KEY_LEN]);
                                let nonce: [u8; NONCE_LEN] =
                                    payload[KEY_LEN..KEY_LEN + NONCE_LEN].try_into().unwrap();
                                let sealed = &payload[KEY_LEN + NONCE_LEN..];
                                let opened =
                                    nacl_box::open(&server_private, &key_bytes, &nonce, sealed)?
                                        .ok_or(ProtocolError::AuthFailed)?;
                                let value: Value =
                                    nextjson::from_str(std::str::from_utf8(&opened).unwrap())
                                        .map_err(|_| ProtocolError::AuthFailed)?;
                                if value.get("version").and_then(Value::as_u64) != Some(2) {
                                    return Err(ProtocolError::AuthFailed);
                                }
                                client_keys.lock().unwrap().push(key_bytes);
                                client_key = Some(key_bytes);
                                let nonce = random_nonce()?;
                                let sealed = nacl_box::seal(
                                    &server_private,
                                    &key_bytes,
                                    &nonce,
                                    br#"{"version":2}"#,
                                )?;
                                let mut info = nonce.to_vec();
                                info.extend_from_slice(&sealed);
                                write_frame(&mut stream, FRAME_SERVER_INFO, &info)?;
                                if !ping_sent {
                                    ping_sent = true;
                                    write_frame(
                                        &mut stream,
                                        FRAME_PING,
                                        &[1, 2, 3, 4, 5, 6, 7, 8],
                                    )?;
                                }
                            }
                            FRAME_SEND_PACKET => {
                                if payload.len() < KEY_LEN {
                                    continue;
                                }
                                let mut dst = [0u8; 32];
                                dst.copy_from_slice(&payload[..KEY_LEN]);
                                let wg_payload = &payload[KEY_LEN..];
                                received.lock().unwrap().push(wg_payload.to_vec());
                                if let Some((peer_private, peer_public)) = wg_peer {
                                    if dst != peer_public {
                                        continue;
                                    }
                                    if wg_payload.len() == 148 && wg_payload[0] == 1 {
                                        use crate::protocol::wireguard::{
                                            HandshakeInitiation, HandshakeState, WireguardSession,
                                        };
                                        let Ok(init) = HandshakeInitiation::from_bytes(wg_payload)
                                        else {
                                            continue;
                                        };
                                        let Ok(mut state) = HandshakeState::new_responder(
                                            peer_private,
                                            peer_public,
                                            None,
                                        ) else {
                                            continue;
                                        };
                                        if state.process_initiation(&init).is_err() {
                                            continue;
                                        }
                                        let Ok((response, keys)) = state.create_response() else {
                                            continue;
                                        };
                                        wg_session = Some(WireguardSession::new(keys));
                                        let mut frame = Vec::with_capacity(KEY_LEN + 92);
                                        frame.extend_from_slice(&peer_public);
                                        frame.extend_from_slice(&response.to_bytes());
                                        write_frame(&mut stream, FRAME_RECV_PACKET, &frame).ok();
                                    } else if wg_payload.len() >= 32
                                        && wg_payload[0] == 4
                                        && let Some(session) = wg_session.as_ref()
                                        && let Ok(plain) = session.decrypt_packet(wg_payload)
                                        && let Some((src_ip, dst_ip, src_port, dst_port, data)) =
                                            parse_udp(&plain)
                                    {
                                        let reply = build_udp_reply(
                                            dst_ip,
                                            src_ip,
                                            dst_port,
                                            src_port,
                                            if data == b"ping" {
                                                b"pong"
                                            } else {
                                                b"relay-reply!"
                                            },
                                        );
                                        if let Ok(encrypted) = session.encrypt_packet(&reply) {
                                            let mut frame =
                                                Vec::with_capacity(KEY_LEN + encrypted.len());
                                            frame.extend_from_slice(&peer_public);
                                            frame.extend_from_slice(&encrypted);
                                            write_frame(&mut stream, FRAME_RECV_PACKET, &frame)
                                                .ok();
                                        }
                                    }
                                } else if let Some(client) = client_key {
                                    let mut reply = Vec::with_capacity(KEY_LEN + 12);
                                    reply.extend_from_slice(&dst);
                                    reply.extend_from_slice(b"relay-reply!");
                                    write_frame(&mut stream, FRAME_RECV_PACKET, &reply).ok();
                                    let _ = client;
                                }
                            }
                            FRAME_PONG => {}
                            _ => {}
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derp_region_cancellation_during_dns_discards_the_late_answer() {
        socket::assert_lookup_cancelled(
            socket::DnsRole::ProxyServer,
            "relay.test",
            |port, stop| {
                let node = DerpNode {
                    name: "test".into(),
                    host_name: "relay.test".into(),
                    ipv4: None,
                    ipv6: None,
                    derp_port: port,
                    stun_only: false,
                    stun_port: -1,
                    cert_name: None,
                };
                let result = DerpClient::connect_region(
                    &node,
                    &key::generate_private_key().unwrap(),
                    &[],
                    Instant::now() + Duration::from_secs(10),
                    false,
                    stop,
                    None,
                );
                assert!(matches!(result, Err(ProtocolError::Timeout)));
            },
        );
    }

    #[test]
    fn derp_timeout_fallback_and_cancel_during_authenticated_read() {
        let server = mock_derp::MockDerp::spawn();
        for wake in [DriverWake::default(), DriverWake::new()].map(Arc::new) {
            let token = CancellationToken::new();
            let limit = Duration::from_secs(5);
            let mut client = DerpClient::connect_region(
                &server.node,
                &key::generate_private_key().unwrap(),
                std::slice::from_ref(&server.ca_der),
                Instant::now() + limit,
                false,
                &token,
                Some(&wake),
            )
            .unwrap();
            // The first wake has no loopback socket. The existing socket
            // timeout must still allow idle polls and subsequent delivery.
            wake.arm_queue();
            wake.notify();
            assert!(client.poll().unwrap().is_none());
            client.send_packet(&[9; 32], b"after idle").unwrap();
            let until = Instant::now() + limit;
            loop {
                assert!(Instant::now() < until);
                wake.arm_queue();
                if let Some(DerpEvent::Packet { source, data }) = client.poll().unwrap() {
                    assert_eq!(source, [9; 32]);
                    assert_eq!(data, b"relay-reply!");
                    break;
                }
            }
            let (armed, ready) = std::sync::mpsc::sync_channel(0);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    wake.arm_queue();
                    armed.send(()).unwrap();
                    while !client.is_closed() {
                        assert!(Instant::now() < until);
                        let _ = client.poll();
                        wake.arm_queue();
                    }
                });
                ready.recv_timeout(limit).unwrap();
                token.cancel();
                wake.notify();
                token.cancel();
            });
            assert!(client.send_packet(&[9; 32], b"stopped").is_err());
        }
        assert_eq!(server.client_keys.lock().unwrap().len(), 2);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn derp_region_wake_resumes_tls_header_and_body_without_losing_replies() {
        use std::net::{Shutdown, TcpListener};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc::channel;
        let timeout = Duration::from_secs(5);
        let server = mock_derp::MockDerp::spawn();
        let mut node = server.node.clone();
        let gate = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut upstream = TcpStream::connect((node.ipv4.unwrap(), node.derp_port)).unwrap();
        node.derp_port = gate.local_addr().unwrap().port();
        let split = Arc::new(AtomicBool::new(false));
        let active = split.clone();
        let (part, ready) = channel();
        let (resume, go) = channel();
        let bridge = std::thread::spawn(move || {
            let (mut downstream, _) = gate.accept().unwrap();
            downstream.set_nodelay(true).unwrap();
            upstream.set_read_timeout(Some(timeout)).unwrap();
            let mut reader = downstream.try_clone().unwrap();
            let mut writer = upstream.try_clone().unwrap();
            let upload = std::thread::spawn(move || {
                let _ = std::io::copy(&mut reader, &mut writer);
                let _ = writer.shutdown(Shutdown::Both);
            });
            // Pass through the handshake intact. Split one real encrypted
            // record after two header bytes and again inside the ciphertext.
            let mut header = [0; 5];
            loop {
                upstream.read_exact(&mut header).unwrap();
                let mut body = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                upstream.read_exact(&mut body).unwrap();
                if active.load(Ordering::Acquire) {
                    downstream.write_all(&header[..2]).unwrap();
                    part.send(()).unwrap();
                    go.recv_timeout(timeout).unwrap();
                    downstream.write_all(&header[2..]).unwrap();
                    downstream.write_all(&body[..3]).unwrap();
                    part.send(()).unwrap();
                    go.recv_timeout(timeout).unwrap();
                    downstream.write_all(&body[3..]).unwrap();
                    break;
                }
                downstream.write_all(&header).unwrap();
                downstream.write_all(&body).unwrap();
            }
            let _ = std::io::copy(&mut upstream, &mut downstream);
            upload.join().unwrap();
        });
        let wake = Arc::new(DriverWake::new());
        let stop = CancellationToken::new();
        let mut client = DerpClient::connect_region(
            &node,
            &key::generate_private_key().unwrap(),
            std::slice::from_ref(&server.ca_der),
            Instant::now() + timeout,
            true,
            &stop,
            Some(&wake),
        )
        .unwrap();
        split.store(true, Ordering::Release);
        client.send_packet(&[1; 32], b"before").unwrap();
        for n in 2..=3 {
            ready.recv_timeout(timeout).unwrap();
            wake.arm_queue();
            assert!(client.poll().unwrap().is_none());
            wake.arm_queue();
            wake.notify();
            assert!(client.poll().unwrap().is_none());
            client.send_packet(&[n; 32], b"during").unwrap();
            resume.send(()).unwrap();
        }
        let end = Instant::now() + timeout;
        for n in 1..=3 {
            loop {
                assert!(Instant::now() < end);
                wake.arm_queue();
                if let Some(DerpEvent::Packet { source, data }) = client.poll().unwrap() {
                    assert_eq!(source, [n; 32]);
                    assert_eq!(data, b"relay-reply!");
                    break;
                }
            }
        }
        stop.cancel();
        drop(client);
        bridge.join().unwrap();
        assert_eq!(server.client_keys.lock().unwrap().len(), 1);
    }

    #[test]
    fn derp_dns_fallback_cannot_restore_a_disabled_or_fixed_family() {
        struct Resolver;
        impl socket::HostResolver for Resolver {
            fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
                assert_eq!((host, port), ("example.test", 8443));
                Ok([
                    "127.0.0.1:8443",
                    "[::1]:8443",
                    "[::1]:8443",
                    "[::]:8443",
                    "[::ffff:127.0.0.1]:8443",
                    "[::1]:443",
                ]
                .map(|addr| addr.parse().unwrap())
                .to_vec())
            }
        }
        let mut node = DerpNode {
            name: "local".into(),
            host_name: "example.test".into(),
            ipv4: DerpNode::DISABLED_IPV4,
            ipv6: None,
            derp_port: 8443,
            stun_only: false,
            stun_port: -1,
            cert_name: None,
        };
        let dial = socket::DialContext::new(Some(std::sync::Arc::new(Resolver)), true);
        let end = Instant::now() + Duration::from_secs(2);
        for ipv4 in [DerpNode::DISABLED_IPV4, Some("192.0.2.2".parse().unwrap())] {
            node.ipv4 = ipv4;
            assert_eq!(
                dns_candidates(&node, &dial, end, &CancellationToken::new()).unwrap(),
                ["[::1]:8443".parse::<SocketAddr>().unwrap()]
            );
        }
        node.ipv4 = None;
        node.ipv6 = DerpNode::DISABLED_IPV6;
        assert_eq!(
            dns_candidates(&node, &dial, end, &CancellationToken::new()).unwrap(),
            ["127.0.0.1:8443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn derp_stalled_ipv4_tls_leaves_time_to_authenticate_over_ipv6() {
        use std::net::TcpListener;
        let stalled = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        stalled.set_nonblocking(true).unwrap();
        let first = stalled.local_addr().unwrap();
        let server =
            mock_derp::MockDerp::on_listener(TcpListener::bind(("::1", first.port())).unwrap());
        let mut node = server.node.clone();
        node.ipv4 = Some(first.ip());
        let private = key::generate_private_key().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        // The IPv4 listener completes TCP without ever answering ClientHello.
        let mut client = socket::DialContext::new(None, false)
            .scope(|| {
                DerpClient::connect(
                    &node,
                    &private,
                    std::slice::from_ref(&server.ca_der),
                    deadline,
                )
            })
            .unwrap();
        let (mut first, _) = stalled.accept().unwrap();
        first.set_nonblocking(false).unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut hello = [0; 1];
        first.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [22]);
        assert_eq!(client.server_key, server.server_key);
        client.send_packet(&[1; 32], b"dual stack").unwrap();
        loop {
            assert!(Instant::now() < deadline);
            if let Some(DerpEvent::Packet { data, .. }) = client.poll().unwrap() {
                assert_eq!(data, b"relay-reply!");
                break;
            }
        }
    }

    #[test]
    fn derp_server_info_requires_an_authenticated_v2_object() {
        let a = key::generate_private_key().unwrap();
        let b = key::generate_private_key().unwrap();
        let public = key::public_from_private(&b);
        let shared = nacl_box::beforenm(&a, &public).unwrap();
        let encode = |s: &[u8]| {
            let nonce = random_nonce().unwrap();
            let mut data = nonce.to_vec();
            data.extend(nacl_box::seal(&b, &key::public_from_private(&a), &nonce, s).unwrap());
            data
        };
        for bad in [
            b"{}".as_slice(),
            br#"{"version":1}"#,
            br#"{"version":2.5}"#,
            br#"{"version":2,"TokenBucketBytesPerSecond":32.5,"TokenBucketBytesBurst":64}"#,
            br#"{"version":2,"version":2}"#,
            b"[]",
        ] {
            assert!(server_info(&shared, &encode(bad)).is_err());
        }
        let mut msg =
            encode(br#"{"version":2,"TokenBucketBytesBurst":200,"TokenBucketBytesPerSecond":100}"#);
        let mut budget = server_info(&shared, &msg).unwrap().unwrap();
        let now = budget.updated;
        assert!(budget.admit(200, now));
        assert!(!budget.admit(1, now));
        assert!(budget.admit(50, now + Duration::from_millis(500)));
        assert!(server_info(&shared, &msg[..NONCE_LEN + 15]).is_err());
        msg[NONCE_LEN] ^= 1;
        assert!(server_info(&shared, &msg).is_err());
    }

    #[test]
    #[ignore = "requires isolated Tailscale derpserver with certificate pin"]
    fn derp_official_two_clients() {
        let addr: std::net::SocketAddr = std::env::var("CORDUIT_DERP_ENDPOINT")
            .unwrap()
            .parse()
            .unwrap();
        assert!(addr.ip().is_loopback());
        let node = DerpNode {
            name: "local".into(),
            host_name: "localhost".into(),
            ipv4: Some(addr.ip()),
            ipv6: None,
            derp_port: addr.port(),
            stun_only: false,
            stun_port: -1,
            cert_name: Some(format!(
                "sha256-raw:{}",
                std::env::var("CORDUIT_DERP_PIN").unwrap()
            )),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let client = || {
            let private = key::generate_private_key().unwrap();
            (
                key::public_from_private(&private),
                DerpClient::connect(&node, &private, &[], deadline).unwrap(),
            )
        };
        let (a, mut alice) = client();
        let (b, mut bob) = client();
        // The server must answer an authenticated session's liveness probes,
        // including after a large fragmented receive.
        for size in [1, 1420, 4096, MAX_PACKET_SIZE] {
            let mut packet = vec![0; size];
            getrandom::fill(&mut packet).unwrap();
            alice.send_packet(&b, &packet).unwrap();
            let receive = |rx: &mut DerpClient, key| loop {
                assert!(Instant::now() < deadline);
                if let Some(DerpEvent::Packet { source, data }) = rx.poll().unwrap() {
                    assert_eq!(source, key);
                    assert_eq!(data, packet);
                    break;
                }
            };
            receive(&mut bob, a);
            bob.send_packet(&a, &packet).unwrap();
            receive(&mut alice, b);
            alice.keepalive().unwrap();
            bob.keepalive().unwrap();
            for client in [&mut alice, &mut bob] {
                while client.ping.is_some() {
                    assert!(Instant::now() < deadline, "missing DERP Pong");
                    client.poll().unwrap();
                }
            }
        }
    }

    #[test]
    fn derp_coalesced_frames_release_large_buffers_and_observe_control_changes() {
        let server = mock_derp::MockDerp::spawn();
        let mut client = DerpClient::connect(
            &server.node,
            &key::generate_private_key().unwrap(),
            std::slice::from_ref(&server.ca_der),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let mut wire = Vec::new();
        write_frame(&mut wire, 0x89, &vec![7; MAX_INFO_LEN]).unwrap();
        write_frame(&mut wire, FRAME_HEALTH, b"temporary problem").unwrap();
        write_frame(&mut wire, FRAME_PEER_GONE, &[4; 33]).unwrap();
        write_frame(&mut wire, FRAME_HEALTH, &[]).unwrap();
        write_frame(&mut wire, FRAME_RECV_PACKET, &[5; 45]).unwrap();
        write_frame(&mut wire, FRAME_RESTARTING, &[0, 0, 0, 250, 0, 0, 3, 232]).unwrap();
        client.rx_raw = wire;
        client.consumed = 0;
        assert!(
            matches!(client.poll().unwrap(),Some(DerpEvent::PeerGone { source }) if source == [4;32])
        );
        assert!(client.is_unhealthy());
        assert!(client.rx_raw.capacity() < 4096);
        assert!(
            matches!(client.poll().unwrap(),Some(DerpEvent::Packet {source, data}) if source == [5;32] && data == [5;13])
        );
        assert!(!client.is_unhealthy());
        assert!(matches!(
            client.poll().unwrap(),
            Some(DerpEvent::Restarting)
        ));
        assert_eq!(
            client.restart_advice(),
            Some((Duration::from_millis(250), Duration::from_secs(1)))
        );
        assert!(client.is_closed());
        assert!(client.poll().is_err());
    }

    #[test]
    fn derp_reauthenticates_server_updates_and_rejects_oversized_wire_packets() {
        let server = mock_derp::MockDerp::spawn();
        for invalid_info in [true, false] {
            let mut client = DerpClient::connect(
                &server.node,
                &key::generate_private_key().unwrap(),
                std::slice::from_ref(&server.ca_der),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
            let mut wire = Vec::new();
            let nonce = random_nonce().unwrap();
            let mut info = nonce.to_vec();
            info.extend(nacl_box::seal_precomputed(
                &client.info_key,
                &nonce,
                br#"{"version":2,"TokenBucketBytesBurst":80,"TokenBucketBytesPerSecond":10}"#,
            ));
            write_frame(&mut wire, FRAME_SERVER_INFO, &info).unwrap();
            write_frame(&mut wire, FRAME_PEER_GONE, &[1; KEY_LEN]).unwrap();
            if invalid_info {
                info[NONCE_LEN] ^= 1;
                write_frame(&mut wire, FRAME_SERVER_INFO, &info).unwrap();
            } else {
                wire.push(FRAME_RECV_PACKET);
                wire.extend_from_slice(&((MAX_PACKET_SIZE + KEY_LEN + 1) as u32).to_be_bytes());
            }
            client.rx_raw = wire;
            client.consumed = 0;
            assert!(matches!(
                client.poll().unwrap(),
                Some(DerpEvent::PeerGone { .. })
            ));
            assert_eq!(client.rate.as_ref().unwrap().burst, 80);
            assert!(client.send_packet(&[3; 32], &[0; 44]).is_err());
            assert!(!client.is_closed());
            assert!(client.poll().is_err());
            assert!(client.is_closed());
        }
    }

    #[test]
    fn derp_client_upgrades_authenticates_and_relays_packets() {
        let server = mock_derp::MockDerp::spawn();
        let node_private = super::key::generate_private_key().unwrap();
        let node_public = super::key::public_from_private(&node_private);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut client = DerpClient::connect(
            &server.node,
            &node_private,
            std::slice::from_ref(&server.ca_der),
            deadline,
        )
        .unwrap();
        assert_eq!(client.server_key, server.server_key);
        let peer_key = [0x42u8; 32];
        client.send_packet(&peer_key, b"wireguard-payload").unwrap();
        let mut got_reply = false;
        while Instant::now() < deadline {
            if let Some(DerpEvent::Packet { source, data }) = client.poll().unwrap() {
                assert_eq!(source, peer_key);
                assert_eq!(data, b"relay-reply!");
                got_reply = true;
                break;
            }
        }
        assert!(got_reply);
        assert_eq!(
            server.received.lock().unwrap().as_slice(),
            &[b"wireguard-payload".to_vec()]
        );
        assert_eq!(
            server.client_keys.lock().unwrap().as_slice(),
            &[node_public]
        );
    }
}
