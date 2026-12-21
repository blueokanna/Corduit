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
use crate::common::stream::BoxStream;
use crate::protocol::ProtocolError;
use crate::protocol::tls::{ClientConfig, TlsConnector};
use nextjson::Value;
use std::io::{Read, Write};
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
    pub server_key: [u8; 32],
    rx_raw: Vec<u8>,
    dead: bool,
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
    let _version = parts.next();
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ProtocolError::Protocol(format!("invalid DERP status: {status_line}")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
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

fn connect_tls_stream(
    node: &DerpNode,
    extra_roots: &[Vec<u8>],
    deadline: Instant,
) -> Result<BoxStream, ProtocolError> {
    let port = node.derp_port;
    let timeout = remaining(deadline)?.min(Duration::from_secs(10));
    let pinned = node
        .cert_name
        .as_deref()
        .and_then(|name| name.strip_prefix("sha256-raw:"))
        .and_then(|hex| crate::crypto::codec::hex_decode(hex.as_bytes()).ok())
        .filter(|bytes| bytes.len() == 32);
    let server_name = node
        .cert_name
        .as_deref()
        .filter(|name| !name.starts_with("sha256-raw:"))
        .unwrap_or(&node.host_name)
        .to_string();
    let mut candidates = Vec::new();
    if let Some(ip) = node.ipv4 {
        candidates.push(ip.to_string());
    }
    if let Some(ip) = node.ipv6 {
        candidates.push(ip.to_string());
    }
    if candidates.is_empty() {
        candidates.push(node.host_name.clone());
    }
    let mut tcp = None;
    let mut last_error = None;
    for candidate in candidates {
        let left = remaining(deadline)?.min(timeout);
        match crate::common::socket::connect_host(&candidate, port, left) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        ProtocolError::Network(format!(
            "DERP TCP connect: {}",
            last_error
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no endpoint".into())
        ))
    })?;
    tcp.set_nodelay(true).ok();
    let connector = TlsConnector::new(ClientConfig {
        server_name: Some(server_name.clone()),
        alpn: vec!["http/1.1".into()],
        skip_cert_verify: pinned.is_some(),
        enable_sni: true,
    })
    .map_err(|e| ProtocolError::Tls(format!("DERP TLS: {e}")))?;
    let (stream, peer_cert) = connector
        .connect_capture(tcp, &server_name, extra_roots)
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
    Ok(stream)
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
        let mut stream = connect_tls_stream(node, extra_roots, deadline)?;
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
        if !upgrade.eq_ignore_ascii_case("DERP") {
            return Err(ProtocolError::Protocol(format!(
                "DERP upgraded to unexpected protocol '{upgrade}'"
            )));
        }
        stream
            .set_read_timeout(Some(Duration::from_millis(250)))
            .ok();
        let node_public = key::public_from_private(node_private);
        let mut client = Self {
            stream,
            server_key: [0u8; 32],
            rx_raw: Vec::new(),
            dead: false,
        };
        // Server greeting: FrameServerKey = Magic || server public key.
        let (kind, payload) = loop {
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout);
            }
            if let Some(frame) = client.read_frame()? {
                break frame;
            }
        };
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

        // ClientInfo: version 2, ping acknowledgement support.
        let mut info = nextjson::Map::new();
        info.insert("version".into(), Value::from(2u64));
        info.insert("CanAckPings".into(), Value::from(true));
        let info_json = nextjson::to_string(&Value::Object(info))
            .map_err(|e| ProtocolError::Protocol(format!("DERP client info JSON: {e}")))?;
        let nonce = random_nonce()?;
        let sealed = nacl_box::seal(node_private, &server_key, &nonce, info_json.as_bytes())?;
        let mut frame = Vec::with_capacity(KEY_LEN + NONCE_LEN + sealed.len());
        frame.extend_from_slice(&node_public);
        frame.extend_from_slice(&nonce);
        frame.extend_from_slice(&sealed);
        {
            let stream: &mut dyn Write = &mut client.stream;
            write_frame(stream, FRAME_CLIENT_INFO, &frame)?;
            // Ask the server to treat this connection as our home relay.
            write_frame(stream, FRAME_NOTE_PREFERRED, &[1])?;
        }
        // Wait for the server's encrypted ServerInfo frame. It is sent only
        // after the server has decrypted and accepted ClientInfo (including
        // any client verification the relay performs), so returning after
        // this frame also avoids racing SendPacket against registration.
        loop {
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout);
            }
            let Some((kind, payload)) = client.read_frame()? else {
                continue;
            };
            match kind {
                FRAME_SERVER_INFO => break,
                FRAME_PING => {
                    if payload.len() >= 8 {
                        write_frame(&mut *client.stream, FRAME_PONG, &payload[..8])?;
                    }
                }
                FRAME_KEEPALIVE | FRAME_HEALTH => {}
                FRAME_RESTARTING => {
                    return Err(ProtocolError::Network(
                        "DERP server is restarting during handshake".into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(client)
    }

    /// Read one complete frame, waiting up to the transport poll timeout.
    fn read_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, ProtocolError> {
        if self.dead {
            return Err(ProtocolError::Network("DERP connection closed".into()));
        }
        loop {
            if self.rx_raw.len() >= 5 {
                let kind = self.rx_raw[0];
                let len = u32::from_be_bytes([
                    self.rx_raw[1],
                    self.rx_raw[2],
                    self.rx_raw[3],
                    self.rx_raw[4],
                ]) as usize;
                if len > MAX_INFO_LEN {
                    return Err(ProtocolError::Protocol(format!(
                        "DERP frame length {len} exceeds limit"
                    )));
                }
                if self.rx_raw.len() >= 5 + len {
                    let payload = self.rx_raw[5..5 + len].to_vec();
                    self.rx_raw.drain(..5 + len);
                    return Ok(Some((kind, payload)));
                }
            }
            let mut buf = [0u8; 4096];
            self.stream
                .set_read_timeout(Some(Duration::from_millis(5)))
                .ok();
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    self.dead = true;
                    return Err(ProtocolError::Network("DERP connection closed".into()));
                }
                Ok(n) => {
                    if self.rx_raw.len() + n > MAX_INFO_LEN + 5 + 4096 {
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
    }

    /// Send an encrypted WireGuard datagram to `dst`.
    pub fn send_packet(&mut self, dst: &[u8; 32], payload: &[u8]) -> Result<(), ProtocolError> {
        if payload.len() > MAX_PACKET_SIZE {
            return Err(ProtocolError::Protocol("DERP packet too large".into()));
        }
        let mut frame = Vec::with_capacity(KEY_LEN + payload.len());
        frame.extend_from_slice(dst);
        frame.extend_from_slice(payload);
        write_frame(&mut *self.stream, FRAME_SEND_PACKET, &frame)
    }

    /// Poll for one relayed packet or peer event. Returns `Ok(None)` when no
    /// frame arrived within the poll window.
    pub fn poll(&mut self) -> Result<Option<DerpEvent>, ProtocolError> {
        loop {
            let Some((kind, payload)) = self.read_frame()? else {
                return Ok(None);
            };
            match kind {
                FRAME_RECV_PACKET => {
                    if payload.len() < KEY_LEN {
                        continue;
                    }
                    let mut source = [0u8; 32];
                    source.copy_from_slice(&payload[..KEY_LEN]);
                    let data = payload[KEY_LEN..].to_vec();
                    if data.is_empty() {
                        continue;
                    }
                    return Ok(Some(DerpEvent::Packet { source, data }));
                }
                FRAME_PING => {
                    if payload.len() >= 8 {
                        write_frame(&mut *self.stream, FRAME_PONG, &payload[..8])?;
                    }
                }
                FRAME_PEER_GONE => {
                    if payload.len() >= KEY_LEN {
                        let mut source = [0u8; 32];
                        source.copy_from_slice(&payload[..KEY_LEN]);
                        return Ok(Some(DerpEvent::PeerGone { source }));
                    }
                }
                FRAME_RESTARTING => return Ok(Some(DerpEvent::Restarting)),
                FRAME_SERVER_INFO | FRAME_KEEPALIVE | FRAME_PONG | FRAME_HEALTH => {}
                _ => {}
            }
        }
    }

    pub fn is_closed(&self) -> bool {
        self.dead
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
            Self::spawn_inner(None)
        }

        /// Mock relay that also terminates WireGuard as `peer_public` (the
        /// private key for that key must be supplied) and answers a UDP
        /// "ping" inside the tunnel with "pong".
        pub fn spawn_wireguard_peer(peer_private: [u8; 32], peer_public: [u8; 32]) -> Self {
            Self::spawn_inner(Some((peer_private, peer_public)))
        }

        fn spawn_inner(wg_peer: Option<([u8; 32], [u8; 32])>) -> Self {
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
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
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
                    ipv4: Some("127.0.0.1".parse().unwrap()),
                    ipv6: None,
                    derp_port: port,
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
        // Read HTTP request head.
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
            // Read frames with short polling.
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
                                // ServerInfo frame: nonce || box(json).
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
