use super::udp_sessions::SessionSink;
use super::udp_sessions::UdpSessions;
use crate::common::stream::BoxStream;
use crate::crypto::aead::{Aead, AeadInPlace, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305};
use crate::crypto::digest::Digest;
use crate::crypto::hash::{Md5, Sha1};
use crate::crypto::kdf::Hkdf;
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::engine::tls::yaml_value_to_string;
#[cfg(test)]
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long a Shadowsocks UDP session may stay silent before it folds.
///
/// The session keeps a socket and a reader thread alive; an association that
/// is gone must not leave either behind for long.
const SS_UDP_SESSION_IDLE: Duration = Duration::from_secs(120);

/// Read timeout of the session reader between liveness checks.
const SS_UDP_POLL: Duration = Duration::from_secs(30);

/// Shadowsocks outbound proxy
pub struct ShadowsocksOutbound {
    config: OutboundConfig,
    server: String,
    port: u16,
    password: String,
    cipher: String,
    udp_enabled: bool,
    /// The SIP003 plugin shaping this node's stream, if the profile names one.
    plugin: crate::engine::outbound::sip003::Plugin,
    udp_sessions: UdpSessions<SsUdpSession>,
}

impl OutboundProxy for ShadowsocksOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Self::supports_hop(&self.config).then_some(super::TcpHop::Shadowsocks(self))
    }

    fn connect(&self) -> Result<()> {
        let _stream =
            crate::common::socket::connect_host(&self.server, self.port, Duration::from_secs(30))
                .map_err(|e| {
                Error::network(format!(
                    "Failed to connect to Shadowsocks server {}:{}: {}",
                    self.server, self.port, e
                ))
            })?;
        tracing::info!(
            "Shadowsocks outbound '{}' connected to {}:{}",
            self.config.tag,
            self.server,
            self.port
        );
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        // Shadowsocks doesn't maintain persistent connections in this impl
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn supports_udp(&self) -> bool {
        self.udp_enabled
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if !self.udp_enabled {
            return Err(Error::config(
                "UDP relay is not enabled for this Shadowsocks proxy",
            ));
        }
        self.relay_udp(target, data)
    }

    /// Session-based submission: the datagram is encrypted onto the target's
    /// shared socket and this returns without waiting for anything. Replies
    /// stream back through `sink` from the session's reader thread.
    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        if !self.udp_enabled {
            return Err(Error::config(
                "UDP relay is not enabled for this Shadowsocks proxy",
            ));
        }
        self.udp_sessions
            .get_or_open(sink, target, "corduit-ss-udp", || {
                let session = self.create_udp_session(sink, target)?;
                let password = self.password.clone();
                Ok((session, move |reader| pump_ss_udp_replies(reader, password)))
            })?
            .send(&self.password, data)
    }

    fn test_http_latency(
        &self,
        test_url: &str,
        timeout: std::time::Duration,
    ) -> Result<std::time::Duration> {
        let probe = crate::common::http_probe::HttpProbe::new(test_url, timeout)?;
        let target = TargetAddr::Domain(probe.url.host.clone(), probe.url.port);
        let transport = self.connect_transport(probe.remaining()?)?;
        let stream = self.handshake_stream(probe.bound_stream(transport), &target, None)?;
        probe.finish_stream(Box::new(stream))
    }

    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }

    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<std::sync::Arc<crate::engine::connection_tracker::TrackedConnection>>,
    ) -> Result<()> {
        let transport = self.connect_transport(Duration::from_secs(30))?;
        let ss_stream = self.handshake_stream(transport, &target, None)?;

        relay_streams!(inbound, ss_stream, connection)
    }
}

impl ShadowsocksOutbound {
    // A SIP003 plugin owns its dial. A chain must use the supplied stream
    // exactly as negotiated by the preceding hop.
    pub(super) fn supports_hop(config: &OutboundConfig) -> bool {
        let options = &config.options;
        options
            .keys()
            .all(|k| matches!(k.as_str(), "cipher" | "method" | "password" | "udp"))
            && options
                .get("password")
                .and_then(|v| v.as_str())
                .is_some_and(|v| !v.is_empty())
            && options.get("udp").is_none_or(|v| v.as_bool().is_some())
            && !(options.contains_key("cipher") && options.contains_key("method"))
            && options
                .get("cipher")
                .or_else(|| options.get("method"))
                .is_none_or(|v| v.as_str().is_some_and(|s| CipherSpec::new(s).is_ok()))
    }

    pub(super) fn tunnel_over(
        &self,
        transport: BoxStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        Ok(Box::new(self.handshake_stream(
            transport,
            target,
            Some(end),
        )?))
    }

    fn connect_transport(&self, timeout: Duration) -> Result<BoxStream> {
        let transport = self.plugin.wrap(&self.server, self.port, timeout)?;
        transport.set_read_timeout(Some(timeout))?;
        transport.set_write_timeout(Some(timeout))?;
        Ok(transport)
    }

    fn handshake_stream(
        &self,
        mut transport: BoxStream,
        target: &TargetAddr,
        deadline: Option<Instant>,
    ) -> Result<ShadowsocksStream> {
        let spec = CipherSpec::new(&self.cipher)?;
        let mut salt = vec![0; spec.salt_len];
        getrandom::fill(&mut salt)
            .map_err(|e| Error::network(format!("Failed to generate SS salt: {e}")))?;
        let key = derive_subkey_for_cipher(&self.password, &salt, &spec)?;
        let mut enc = AeadCipher::new(spec, key);
        let mut hello = salt;
        append_chunk(&mut hello, &mut enc, &self.build_address_header(target)?)?;
        if let Some(end) = deadline {
            let mut io = super::chain::Handshake {
                io: &mut *transport,
                end,
            };
            io.write_all(&hello)?;
            io.flush()?;
        } else {
            transport.write_all(&hello)?;
            transport.flush()?;
        }
        let stream = ShadowsocksStream::new(transport, enc, spec, self.password.clone());
        stream.handshake_end.set(deadline);
        Ok(stream)
    }

    pub fn new(config: OutboundConfig) -> Result<Self> {
        let server = config
            .server
            .as_ref()
            .ok_or_else(|| Error::config("Missing server address for Shadowsocks"))?
            .clone();

        let port = config
            .port
            .ok_or_else(|| Error::config("Missing port for Shadowsocks"))?;

        let password = config
            .options
            .get("password")
            .map(yaml_value_to_string)
            .unwrap_or_default();

        let cipher = config
            .options
            .get("cipher")
            .or_else(|| config.options.get("method"))
            .map(yaml_value_to_string)
            .unwrap_or_else(|| "aes-256-gcm".to_string());

        let udp_enabled = config
            .options
            .get("udp")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        // The plugin shapes the TCP stream only, so it is resolved here and
        // its verdict on UDP is applied before the proxy can ever hand a
        // datagram to a socket the server will not answer on.
        let plugin = crate::engine::outbound::sip003::Plugin::parse(&config.options, &server)?;
        if !plugin.carries_udp() && udp_enabled {
            tracing::warn!(
                "Shadowsocks outbound '{}': the plugin only shapes TCP; UDP is disabled for \
                 this node",
                config.tag
            );
        }
        let udp_enabled = udp_enabled && plugin.carries_udp();

        tracing::debug!(
            "Creating SS outbound: server={}, port={}, cipher={}, password_len={}, udp={}",
            server,
            port,
            cipher,
            password.len(),
            udp_enabled
        );

        if password.is_empty() {
            return Err(Error::config("Missing password for Shadowsocks"));
        }

        // Validate the cipher at construction, not at first use: a config
        // naming a cipher this build cannot speak (the 2022 suite, a typo)
        // must fail when the engine is built, not per connection.
        let _ = CipherSpec::new(&cipher)?;

        Ok(Self {
            config,
            server,
            port,
            password,
            cipher,
            udp_enabled,
            plugin,
            udp_sessions: UdpSessions::new(),
        })
    }

    fn create_udp_session(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
    ) -> Result<SsUdpSession> {
        let cipher_spec = CipherSpec::new(&self.cipher)?;
        let resolve_timeout = Duration::from_secs(10);
        let resolved: SocketAddr =
            crate::common::socket::resolve_host(&self.server, self.port, resolve_timeout)
                .map_err(|e| Error::network(format!("Failed to resolve SS server: {e}")))?
                .into_iter()
                .next()
                .ok_or_else(|| Error::network("No addresses found for SS server"))?;

        let socket = crate::common::socket::udp_bind_for(
            "0.0.0.0:0".parse().unwrap(),
            SS_UDP_POLL,
            Some(resolved.ip()),
        )
        .map_err(|e| Error::network(format!("Failed to bind UDP socket: {e}")))?;
        socket
            .connect(resolved)
            .map_err(|e| Error::network(format!("Failed to connect UDP to SS server: {e}")))?;

        Ok(SsUdpSession {
            socket,
            cipher_spec,
            sink: SessionSink::new(sink),
            last_active: parking_lot::Mutex::new(Instant::now()),
            target: target.clone(),
        })
    }

    /// Build SOCKS5-style address header for Shadowsocks
    fn build_address_header(&self, target: &TargetAddr) -> Result<Vec<u8>> {
        build_ss_address_header(target)
    }

    /// Check if UDP relay is enabled
    pub fn is_udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    /// Relay UDP packets through Shadowsocks
    ///
    /// Encrypts the outgoing packet (with address header) and decrypts the
    /// reply, using a fresh one-shot UDP socket (immune to Windows ICMP
    /// poisoning).
    pub fn relay_udp(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        if !self.udp_enabled {
            return Err(Error::config(
                "UDP relay is not enabled for this Shadowsocks proxy",
            ));
        }

        let cipher_spec = CipherSpec::new(&self.cipher)?;
        let timeout = Duration::from_secs(5);

        let resolved_addr: SocketAddr =
            crate::common::socket::resolve_host(&self.server, self.port, timeout)
                .map_err(|e| Error::network(format!("Failed to resolve SS server: {}", e)))?
                .into_iter()
                .next()
                .ok_or_else(|| Error::network("No addresses found for SS server"))?;

        let server_socket = crate::common::socket::udp_bind_for(
            "0.0.0.0:0".parse().unwrap(),
            timeout,
            Some(resolved_addr.ip()),
        )
        .map_err(|e| Error::network(format!("Failed to bind UDP socket: {}", e)))?;

        server_socket
            .connect(resolved_addr)
            .map_err(|e| Error::network(format!("Failed to connect UDP to SS server: {}", e)))?;

        let encrypted = self.encrypt_udp_packet(target, data, &cipher_spec)?;
        server_socket
            .send(&encrypted)
            .map_err(|e| Error::network(format!("Failed to send UDP packet: {}", e)))?;

        tracing::debug!(
            "Shadowsocks UDP: sent {} bytes to {} via {}:{}",
            data.len(),
            target,
            self.server,
            self.port
        );

        let mut recv_buf = vec![0u8; 65535];
        let recv_len =
            crate::common::socket::recv_udp_timeout(&server_socket, &mut recv_buf, timeout)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::TimedOut {
                        Error::network("UDP receive timeout")
                    } else {
                        Error::network(format!("Failed to receive UDP packet: {}", e))
                    }
                })?;

        let (response_data, _response_addr) =
            self.decrypt_udp_packet(&recv_buf[..recv_len], &cipher_spec)?;

        tracing::debug!(
            "Shadowsocks UDP: received {} bytes response",
            response_data.len()
        );

        Ok(response_data)
    }

    /// Encrypt a UDP packet for Shadowsocks
    /// Format: [salt][encrypted([address][payload])]
    fn encrypt_udp_packet(
        &self,
        target: &TargetAddr,
        data: &[u8],
        cipher_spec: &CipherSpec,
    ) -> Result<Vec<u8>> {
        encrypt_udp_datagram(&self.password, target, data, cipher_spec)
    }

    /// Decrypt a UDP packet from Shadowsocks
    /// Format: [salt][encrypted([address][payload])]
    /// Returns: (payload, target_address)
    fn decrypt_udp_packet(
        &self,
        data: &[u8],
        cipher_spec: &CipherSpec,
    ) -> Result<(Vec<u8>, TargetAddr)> {
        decrypt_udp_datagram(&self.password, cipher_spec, data)
    }
}

/// One long-lived Shadowsocks UDP relay for one destination.
///
/// Each session belongs to a single association. A weak sink lets the
/// association release its client socket independently of the reply reader.
struct SsUdpSession {
    socket: std::net::UdpSocket,
    cipher_spec: CipherSpec,
    sink: SessionSink,
    last_active: parking_lot::Mutex<Instant>,
    target: TargetAddr,
}

impl SsUdpSession {
    fn send(&self, password: &str, data: &[u8]) -> Result<()> {
        let encrypted = encrypt_udp_datagram(password, &self.target, data, &self.cipher_spec)?;
        if !self.sink.active() {
            return Err(Error::network("Shadowsocks UDP association closed"));
        }
        self.socket
            .send(&encrypted)
            .map_err(|e| Error::network(format!("Failed to send UDP packet: {e}")))?;
        *self.last_active.lock() = Instant::now();
        Ok(())
    }
}

/// Read replies until the flow goes quiet for [`SS_UDP_SESSION_IDLE`].
fn pump_ss_udp_replies(session: Arc<SsUdpSession>, password: String) {
    while session.sink.active() {
        match crate::common::datagram::recv(&session.socket, SS_UDP_POLL) {
            Ok(packet) => {
                let Some(sink) = session.sink.upgrade() else {
                    break;
                };
                *session.last_active.lock() = Instant::now();
                match decrypt_udp_datagram(&password, &session.cipher_spec, &packet) {
                    Ok((payload, _source)) => sink.deliver(&session.target, &payload),
                    Err(e) => {
                        tracing::debug!("Shadowsocks UDP reply could not be decrypted: {e}");
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::ConnectionReset
                ) =>
            {
                if session.last_active.lock().elapsed() >= SS_UDP_SESSION_IDLE {
                    break;
                }
            }
            Err(e) => {
                tracing::debug!("Shadowsocks UDP session ended: {e}");
                break;
            }
        }
    }
}

/// SOCKS5-style address header the Shadowsocks UDP payload starts with.
fn build_ss_address_header(target: &TargetAddr) -> Result<Vec<u8>> {
    let mut header = Vec::new();

    match target {
        TargetAddr::Domain(domain, port) => {
            header.push(0x03);
            if domain.len() > 255 {
                return Err(Error::protocol("Domain name too long"));
            }
            header.push(domain.len() as u8);
            header.extend_from_slice(domain.as_bytes());
            header.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(addr) => match addr {
            std::net::SocketAddr::V4(v4) => {
                // 0x01 = IPv4
                header.push(0x01);
                header.extend_from_slice(&v4.ip().octets());
                header.extend_from_slice(&v4.port().to_be_bytes());
            }
            std::net::SocketAddr::V6(v6) => {
                // 0x04 = IPv6
                header.push(0x04);
                header.extend_from_slice(&v6.ip().octets());
                header.extend_from_slice(&v6.port().to_be_bytes());
            }
        },
    }

    Ok(header)
}

/// Encrypt one UDP datagram: `[salt][encrypted([address][payload])]`.
fn encrypt_udp_datagram(
    password: &str,
    target: &TargetAddr,
    data: &[u8],
    cipher_spec: &CipherSpec,
) -> Result<Vec<u8>> {
    let mut salt = vec![0u8; cipher_spec.salt_len];
    getrandom::fill(&mut salt)
        .map_err(|e| Error::network(format!("Failed to generate salt: {e}")))?;

    let key = derive_subkey_for_cipher(password, &salt, cipher_spec)?;

    let mut payload = build_ss_address_header(target)?;
    payload.extend_from_slice(data);

    let encrypted = encrypt_udp_payload(&key, &payload, cipher_spec)?;

    let mut result = salt;
    result.extend_from_slice(&encrypted);
    Ok(result)
}

/// Decrypt one UDP datagram; returns `(payload, source address)`.
fn decrypt_udp_datagram(
    password: &str,
    cipher_spec: &CipherSpec,
    data: &[u8],
) -> Result<(Vec<u8>, TargetAddr)> {
    if data.len() < cipher_spec.salt_len + cipher_spec.tag_len {
        return Err(Error::protocol("UDP packet too short"));
    }

    let salt = &data[..cipher_spec.salt_len];
    let encrypted = &data[cipher_spec.salt_len..];
    let key = derive_subkey_for_cipher(password, salt, cipher_spec)?;
    let decrypted = decrypt_udp_payload(&key, encrypted, cipher_spec)?;

    let (target, addr_len) = parse_address_header(&decrypted)?;
    let payload = decrypted[addr_len..].to_vec();
    Ok((payload, target))
}

/// A `std::io::Read + Write + SyncStream` adapter over the Shadowsocks
/// chunked-encryption codec, so the bidirectional relay can drive the
/// upstream socket: writes encrypt one chunk at a time, reads consume the
/// server salt once and then decrypt chunk-by-chunk. Read/write timeouts
/// surface as `WouldBlock`/`TimedOut` and are treated as idle by the relay.
struct ShadowsocksStream {
    inner: BoxStream,
    handshake_end: std::cell::Cell<Option<Instant>>,
    enc: AeadCipher,
    dec: Option<AeadCipher>,
    password: String,
    cipher_spec: CipherSpec,
    // Only authenticated bytes of `wire` are visible to the caller.
    ready: std::ops::Range<usize>,
    eof: bool,
    stage: SsReadStage,
    wire: Vec<u8>,
    filled: usize,
    read_failed: bool,
    write_failed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SsReadStage {
    Salt,
    Length,
    Payload,
}

impl ShadowsocksStream {
    fn new(inner: BoxStream, enc: AeadCipher, cipher_spec: CipherSpec, password: String) -> Self {
        Self {
            inner,
            handshake_end: std::cell::Cell::new(None),
            enc,
            dec: None,
            password,
            cipher_spec,
            ready: 0..0,
            eof: false,
            stage: SsReadStage::Salt,
            wire: vec![0; cipher_spec.salt_len],
            filled: 0,
            read_failed: false,
            write_failed: false,
        }
    }

    fn next_stage(&mut self, stage: SsReadStage, size: usize) {
        self.stage = stage;
        self.wire.resize(size, 0);
        self.filled = 0;
    }

    // Persist every framing byte and nonce across the relay's short read polls.
    // EOF is clean only between records, never inside a salt, length or tag.
    fn read_chunk(&mut self) -> std::io::Result<Option<usize>> {
        loop {
            {
                while self.filled < self.wire.len() {
                    // Reading one inner handshake byte can require a salt,
                    // a length and a fragmented authenticated record.
                    if let Some(end) = self.handshake_end.get() {
                        self.inner
                            .set_read_timeout(Some(super::chain::left(end)?))?;
                    }
                    match self.inner.read(&mut self.wire[self.filled..]) {
                        Ok(0) if self.stage == SsReadStage::Length && self.filled == 0 => {
                            return Ok(None);
                        }
                        Ok(0) => {
                            let message = if self.stage == SsReadStage::Salt && self.filled == 0 {
                                "Shadowsocks peer closed before sending a response (no salt received); \
                                 check server reachability, cipher/password and SIP003 plugin settings"
                                    .to_string()
                            } else {
                                let stage = match self.stage {
                                    SsReadStage::Salt => "salt",
                                    SsReadStage::Length => "encrypted length",
                                    SsReadStage::Payload => "encrypted payload",
                                };
                                format!(
                                    "truncated Shadowsocks record: {stage}, received {} of {} bytes",
                                    self.filled,
                                    self.wire.len()
                                )
                            };
                            return Err(std::io::Error::new(ErrorKind::UnexpectedEof, message));
                        }
                        Ok(n) => self.filled += n,
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    }
                }
            }
            match self.stage {
                SsReadStage::Salt => {
                    let key =
                        derive_subkey_for_cipher(&self.password, &self.wire, &self.cipher_spec)
                            .map_err(|error| {
                                std::io::Error::new(ErrorKind::InvalidData, error.to_string())
                            })?;
                    self.dec = Some(AeadCipher::new(self.cipher_spec, key));
                    self.next_stage(SsReadStage::Length, 2 + self.cipher_spec.tag_len);
                }
                SsReadStage::Length | SsReadStage::Payload => {
                    let size = self.wire.len() - self.cipher_spec.tag_len;
                    let (data, tag) = self.wire.split_at_mut(size);
                    self.dec
                        .as_mut()
                        .expect("salt initialized cipher")
                        .decrypt_record(data, tag)
                        .map_err(|error| {
                            std::io::Error::new(ErrorKind::InvalidData, error.to_string())
                        })?;
                    if self.stage == SsReadStage::Payload {
                        return Ok(Some(size));
                    }
                    let size = u16::from_be_bytes([data[0], data[1]]) as usize;
                    if size > 0x3fff {
                        return Err(std::io::Error::new(
                            ErrorKind::InvalidData,
                            "Shadowsocks record exceeds 16 KiB",
                        ));
                    }
                    self.next_stage(SsReadStage::Payload, size + self.cipher_spec.tag_len);
                }
            }
        }
    }
}

impl std::io::Read for ShadowsocksStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.read_failed {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "Shadowsocks reader already failed",
            ));
        }
        loop {
            if self.eof {
                return Ok(0);
            }
            if self.ready.is_empty() {
                match self.read_chunk() {
                    Ok(Some(size)) => self.ready = 0..size,
                    Ok(None) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Err(error) => {
                        self.read_failed =
                            !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
                        return Err(error);
                    }
                }
            }
            let n = self.ready.len().min(buf.len());
            buf[..n].copy_from_slice(&self.wire[self.ready.start..self.ready.start + n]);
            self.ready.start += n;
            if self.ready.is_empty() {
                self.next_stage(SsReadStage::Length, 2 + self.cipher_spec.tag_len);
            }
            if n != 0 {
                return Ok(n);
            }
        }
    }
}

impl std::io::Write for ShadowsocksStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.write_failed {
            return Err(std::io::Error::new(
                ErrorKind::BrokenPipe,
                "Shadowsocks writer already failed",
            ));
        }
        // Report progress one complete record at a time. Once a nonce has
        // been consumed a partial wire write must terminate this direction.
        let chunk = &buf[..buf.len().min(0x3fff)];
        let mut frame = Vec::with_capacity(chunk.len() + 34);
        self.write_failed = true;
        append_chunk(&mut frame, &mut self.enc, chunk)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if let Some(end) = self.handshake_end.get() {
            super::chain::Handshake {
                io: &mut *self.inner,
                end,
            }
            .write_all(&frame)?;
        } else {
            self.inner.write_all(&frame)?;
        }
        self.write_failed = false;
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl crate::common::stream::SyncStream for ShadowsocksStream {
    fn finish_write(&mut self) -> std::io::Result<()> {
        self.inner.finish_write()
    }

    /// Tolerant half-close: the inner stream may be a TLS session whose own
    /// hook closes the socket, and macOS reports a repeated `shutdown(Write)`
    /// as `ENOTCONN` — neither leaves the write half usable.
    fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        crate::common::stream::shutdown_lenient(&*self.inner, how)
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        // The chain clears transport timeouts when every hop has finished.
        if timeout.is_none() {
            self.handshake_end.set(None);
        }
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> std::io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }
}

/// AEAD cipher specifications
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CipherSpec {
    pub key_len: usize,
    pub salt_len: usize,
    pub tag_len: usize,
    pub cipher_type: CipherType,
}

/// Cipher type enumeration
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum CipherType {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl CipherSpec {
    pub fn new(method: &str) -> Result<Self> {
        match method.to_lowercase().as_str() {
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self {
                key_len: 32,
                salt_len: 32,
                tag_len: 16,
                cipher_type: CipherType::Aes256Gcm,
            }),
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self {
                key_len: 16,
                salt_len: 16,
                tag_len: 16,
                cipher_type: CipherType::Aes128Gcm,
            }),
            "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => Ok(Self {
                key_len: 32,
                salt_len: 32,
                tag_len: 16,
                cipher_type: CipherType::Chacha20Poly1305,
            }),
            "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
            | "2022-blake3-chacha8-poly1305" => Err(Error::config(
                "Shadowsocks 2022 ciphers (2022-blake3-*) are not implemented: \
                 SIP022 framing, timestamps and its replay window are missing. \
                 Use a 2017 AEAD cipher (aes-256-gcm, aes-128-gcm, \
                 chacha20-ietf-poly1305)",
            )),
            _ => Err(Error::config(format!(
                "Unsupported shadowsocks cipher: {}",
                method
            ))),
        }
    }
}

/// Derive key from password using EVP_BytesToKey (OpenSSL-style MD5)
fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    let mut key = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password.as_bytes());
        prev = hasher.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// HKDF-SHA1 derive subkey (from master key + salt)
fn derive_subkey(password: &str, salt: &[u8], key_len: usize) -> Result<Vec<u8>> {
    // First derive master key from password using EVP_BytesToKey
    let master_key = evp_bytes_to_key(password, key_len);

    // Then derive session subkey using HKDF-SHA1
    let hk = Hkdf::<Sha1>::new(Some(salt), &master_key);
    let mut okm = vec![0u8; key_len];
    hk.expand(b"ss-subkey", &mut okm)
        .map_err(|e| Error::protocol(format!("HKDF expand failed: {}", e)))?;
    Ok(okm)
}

/// Derive subkey based on cipher type
fn derive_subkey_for_cipher(
    password: &str,
    salt: &[u8],
    cipher_spec: &CipherSpec,
) -> Result<Vec<u8>> {
    derive_subkey(password, salt, cipher_spec.key_len)
}

/// AEAD cipher with incrementing nonce
/// Supports AES-256-GCM, AES-128-GCM, and ChaCha20-Poly1305
#[allow(clippy::large_enum_variant)]
enum AeadCipherInner {
    Aes256Gcm(Aes256Gcm),
    Aes128Gcm(Aes128Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

struct AeadCipher {
    inner: AeadCipherInner,
    counter: u64,
}

impl AeadCipher {
    fn new(spec: CipherSpec, key: Vec<u8>) -> Self {
        let inner = match spec.cipher_type {
            CipherType::Aes256Gcm => AeadCipherInner::Aes256Gcm(
                Aes256Gcm::new_from_slice(&key).expect("validated key length"),
            ),
            CipherType::Aes128Gcm => AeadCipherInner::Aes128Gcm(
                Aes128Gcm::new_from_slice(&key).expect("validated key length"),
            ),
            CipherType::Chacha20Poly1305 => AeadCipherInner::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(&key).expect("validated key length"),
            ),
        };
        Self { inner, counter: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        nonce
    }

    fn cipher(&self) -> &dyn AeadInPlace {
        match &self.inner {
            AeadCipherInner::Aes256Gcm(cipher) => cipher,
            AeadCipherInner::Aes128Gcm(cipher) => cipher,
            AeadCipherInner::ChaCha20Poly1305(cipher) => cipher,
        }
    }

    fn append_encrypted(&mut self, out: &mut Vec<u8>, plaintext: &[u8]) -> Result<()> {
        let nonce = self.next_nonce();
        let start = out.len();
        out.extend_from_slice(plaintext);
        let mut tag = [0; 16];
        self.cipher()
            .encrypt_in_place_detached(&nonce, &[], &mut out[start..], &mut tag)
            .map_err(|e| Error::protocol(format!("AEAD encrypt failed: {e:?}")))?;
        out.extend_from_slice(&tag);
        Ok(())
    }

    #[cfg(test)]
    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        self.append_encrypted(&mut out, plaintext)?;
        Ok(out)
    }

    fn decrypt_record(&mut self, data: &mut [u8], tag: &[u8]) -> Result<()> {
        let nonce = self.next_nonce();
        self.cipher()
            .decrypt_in_place_detached(&nonce, &[], data, tag)
            .map_err(|e| Error::protocol(format!("AEAD decrypt failed: {e:?}")))
    }

    #[cfg(test)]
    fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (data, tag) = ciphertext.split_at(ciphertext.len().saturating_sub(16));
        let mut data = data.to_vec();
        self.decrypt_record(&mut data, tag)?;
        Ok(data)
    }
}

fn append_chunk(out: &mut Vec<u8>, enc: &mut AeadCipher, data: &[u8]) -> Result<()> {
    let len = data.len();
    if len > 0x3fff {
        return Err(Error::protocol("Shadowsocks chunk too large (>16KB)"));
    }

    out.reserve(len + 34);
    enc.append_encrypted(out, &(len as u16).to_be_bytes())?;
    // An empty payload still has an authentication tag and consumes a nonce.
    enc.append_encrypted(out, data)
}

/// Encrypt UDP payload (single-shot, not chunked like TCP)
fn encrypt_udp_payload(key: &[u8], plaintext: &[u8], cipher_spec: &CipherSpec) -> Result<Vec<u8>> {
    // UDP uses nonce = 0 for single-shot encryption
    let nonce = [0u8; 12];

    match cipher_spec.cipher_type {
        CipherType::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
        CipherType::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
        CipherType::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).expect("validated key length");
            cipher
                .encrypt(&nonce, plaintext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD encrypt failed: {:?}", e)))
        }
    }
}

/// Decrypt UDP payload (single-shot, not chunked like TCP)
fn decrypt_udp_payload(key: &[u8], ciphertext: &[u8], cipher_spec: &CipherSpec) -> Result<Vec<u8>> {
    // UDP uses nonce = 0 for single-shot decryption
    let nonce = [0u8; 12];

    match cipher_spec.cipher_type {
        CipherType::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
        CipherType::Aes128Gcm => {
            let cipher = Aes128Gcm::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
        CipherType::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key).expect("validated key length");
            cipher
                .decrypt(&nonce, ciphertext, &[])
                .map_err(|e| Error::protocol(format!("UDP AEAD decrypt failed: {:?}", e)))
        }
    }
}

/// Parse SOCKS5-style address header from buffer
/// Returns (TargetAddr, bytes_consumed)
fn parse_address_header(data: &[u8]) -> Result<(TargetAddr, usize)> {
    if data.is_empty() {
        return Err(Error::protocol("Empty address header"));
    }

    let atype = data[0];
    match atype {
        0x01 => {
            // IPv4: 1 + 4 + 2 = 7 bytes
            if data.len() < 7 {
                return Err(Error::protocol("IPv4 address too short"));
            }
            let ip = std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Ok((
                TargetAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                    ip, port,
                ))),
                7,
            ))
        }
        0x03 => {
            if data.len() < 2 {
                return Err(Error::protocol("Domain address too short"));
            }
            let domain_len = data[1] as usize;
            let total_len = 2 + domain_len + 2;
            if data.len() < total_len {
                return Err(Error::protocol("Domain address incomplete"));
            }
            let domain = String::from_utf8(data[2..2 + domain_len].to_vec())
                .map_err(|_| Error::protocol("Invalid domain encoding"))?;
            let port = u16::from_be_bytes([data[2 + domain_len], data[3 + domain_len]]);
            Ok((TargetAddr::Domain(domain, port), total_len))
        }
        0x04 => {
            if data.len() < 19 {
                return Err(Error::protocol("IPv6 address too short"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Ok((
                TargetAddr::Ip(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    ip, port, 0, 0,
                ))),
                19,
            ))
        }
        _ => Err(Error::protocol(format!("Unknown address type: {}", atype))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loopback_outbound(cipher: &str) -> (ShadowsocksOutbound, std::net::TcpListener) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let outbound = ShadowsocksOutbound::new(OutboundConfig {
            tag: "loopback-ss".into(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".into()),
            port: Some(listener.local_addr().unwrap().port()),
            options: HashMap::from([
                ("password".into(), "test".into()),
                ("cipher".into(), cipher.into()),
            ]),
        })
        .unwrap();
        (outbound, listener)
    }

    fn accept_peer(listener: std::net::TcpListener, cipher: &str) -> ShadowsocksStream {
        accept_target(listener, cipher).0
    }

    fn accept_target(
        listener: std::net::TcpListener,
        cipher: &str,
    ) -> (ShadowsocksStream, TargetAddr) {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let spec = CipherSpec::new(cipher).unwrap();
        let salt = vec![9; spec.salt_len];
        let key = derive_subkey_for_cipher("test", &salt, &spec).unwrap();
        socket.write_all(&salt).unwrap();
        let mut peer = ShadowsocksStream::new(
            Box::new(socket),
            AeadCipher::new(spec, key),
            spec,
            "test".into(),
        );
        let mut address = [0; 259];
        let size = peer.read(&mut address).unwrap();
        let (target, consumed) = parse_address_header(&address[..size]).unwrap();
        assert_eq!(consumed, size);
        (peer, target)
    }

    #[test]
    fn shadowsocks_entry_carries_connect_and_preserves_the_exit_greeting() {
        use crate::engine::outbound::{HttpOutbound, ProxyRegistry, chain};
        let (entry, listener) = loopback_outbound("aes-256-gcm");
        let exit = HttpOutbound::new(OutboundConfig {
            tag: "exit".into(),
            outbound_type: crate::engine::config::OutboundType::Http,
            server: Some("remote.invalid".into()),
            port: Some(8080),
            options: Default::default(),
        })
        .unwrap();
        let registry = ProxyRegistry::default();
        registry.write().insert("entry".into(), Arc::new(entry));
        registry.write().insert("exit".into(), Arc::new(exit));
        let peer = std::thread::spawn(move || {
            let (mut channel, addr) = accept_target(listener, "aes-256-gcm");
            assert_eq!(addr, TargetAddr::Domain("remote.invalid".into(), 8080));
            let mut buf = [0; 512];
            let n = channel.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Connection: keep-alive\r\n\r\n");
            channel
                .write_all(b"HTTP/1.1 200 OK\r\n\r\ngreeting")
                .unwrap();
            channel.read_exact(&mut buf[..4]).unwrap();
            assert_eq!(&buf[..4], b"ping");
            assert_eq!(channel.read(&mut buf).unwrap(), 0);
            channel.write_all(b"pong").unwrap();
        });
        let mut stream = chain::open(
            &registry,
            &["entry".into(), "exit".into()],
            &TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
            Duration::from_secs(3),
        )
        .unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut buf = [0; 8];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"greeting");
        stream.write_all(b"ping").unwrap();
        stream.finish_write().unwrap();
        stream.read_exact(&mut buf[..4]).unwrap();
        assert_eq!(&buf[..4], b"pong");
        peer.join().unwrap();
    }

    #[test]
    fn socks5_over_shadowsocks_stops_at_denial_cancellation_or_deadline() {
        use crate::common::CancellationToken;
        use crate::engine::outbound::{ProxyRegistry, Socks5Outbound, chain};
        #[derive(Clone, Copy, Debug)]
        enum Outcome {
            Denied,
            Cancelled,
            Stalled,
        }
        for outcome in [Outcome::Denied, Outcome::Cancelled, Outcome::Stalled] {
            let (entry, listener) = loopback_outbound("aes-128-gcm");
            let exit = Socks5Outbound::new(OutboundConfig {
                tag: "exit".into(),
                outbound_type: crate::engine::config::OutboundType::Socks5,
                server: Some("remote.invalid".into()),
                port: Some(1080),
                options: HashMap::from([
                    ("username".into(), "user".into()),
                    ("password".into(), "invalid".into()),
                ]),
            })
            .unwrap();
            let registry = ProxyRegistry::default();
            registry.write().insert("entry".into(), Arc::new(entry));
            registry.write().insert("exit".into(), Arc::new(exit));
            let token = CancellationToken::new();
            let cancel = token.clone();
            let peer = std::thread::spawn(move || {
                let (mut channel, addr) = accept_target(listener, "aes-128-gcm");
                assert_eq!(addr, TargetAddr::Domain("remote.invalid".into(), 1080));
                let mut hello = [0; 3];
                channel.read_exact(&mut hello).unwrap();
                assert_eq!(hello, [5, 1, 2]);
                channel.write_all(&[5, 2]).unwrap();
                let mut auth = [0; 14];
                channel.read_exact(&mut auth).unwrap();
                assert_eq!(&auth, b"\x01\x04user\x07invalid");
                let mut response = Vec::new();
                append_chunk(&mut response, &mut channel.enc, &[1, 1]).unwrap();
                // Leave the last byte of the payload tag outstanding.
                let last = response.pop().unwrap();
                channel.inner.write_all(&response).unwrap();
                match outcome {
                    Outcome::Denied => channel.inner.write_all(&[last]).unwrap(),
                    Outcome::Cancelled => cancel.cancel(),
                    Outcome::Stalled => (),
                }
                match channel.read(&mut [0]) {
                    Ok(0) => (),
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                        ) => {}
                    result => {
                        panic!("{outcome:?}: expected closure without a CONNECT, got {result:?}")
                    }
                }
            });
            let timeout = if matches!(outcome, Outcome::Stalled) {
                Duration::from_millis(650)
            } else {
                Duration::from_secs(8)
            };
            let start = Instant::now();
            let error = chain::open_cancellable(
                &registry,
                &["entry".into(), "exit".into()],
                &TargetAddr::Domain("never.invalid".into(), 443),
                timeout,
                Some(token),
            )
            .err()
            .expect("handshake must fail");
            let elapsed = start.elapsed();
            peer.join().unwrap();
            assert!(elapsed < Duration::from_secs(3), "{outcome:?} {elapsed:?}");
            match outcome {
                Outcome::Denied => {
                    assert!(error.to_string().contains("SOCKS5 authentication failed"))
                }
                Outcome::Stalled => assert!(elapsed >= Duration::from_millis(550)),
                Outcome::Cancelled => (),
            }
        }
    }

    #[test]
    fn expired_chain_deadline_is_disarmed_before_application_data() {
        use crate::common::stream::SyncStream;
        let (mut stream, _) = framed_reader("aes-128-gcm", None, false);
        stream.handshake_end.set(Some(Instant::now()));
        let mut buf = [0; 5];
        assert_eq!(
            stream.read(&mut buf).unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        stream.set_read_timeout(None).unwrap();
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"first");
    }

    #[test]
    fn public_latency_probe_uses_the_selected_cipher_and_checks_http_status() {
        let cipher = "chacha20-ietf-poly1305";
        for status in [204, 503] {
            let (_, listener) = loopback_outbound(cipher);
            let port = listener.local_addr().unwrap().port();
            let worker = std::thread::spawn(move || {
                let (mut peer, target) = accept_target(listener, cipher);
                assert_eq!(target, TargetAddr::Domain("www.gstatic.com".into(), 80));
                let mut request = [0; 2048];
                let len = peer.read(&mut request).unwrap();
                assert!(request[..len].starts_with(b"GET /generate_204 HTTP/1.1\r\n"));
                peer.write_all(b"HTTP/1.").unwrap();
                write!(peer, "1 {status} Test\r\n\r\n").unwrap();
            });
            let result = crate::api::test_shadowsocks_latency(
                "127.0.0.1".into(),
                port,
                "test".into(),
                cipher.into(),
                3000,
            )
            .unwrap();
            worker.join().unwrap();
            assert_eq!(result.success, status == 204);
            assert_eq!(result.latency_ms.is_some(), status == 204);
            if status == 503 {
                assert!(result.error.unwrap().contains("503"));
            }
        }
    }

    #[test]
    fn http_probe_preserves_query_and_reads_status_across_ss_records() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let (outbound, listener) = loopback_outbound(cipher);
            let worker = std::thread::spawn(move || {
                let mut peer = accept_peer(listener, cipher);
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    peer.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                    assert!(request.len() < 4096);
                }
                assert!(request.starts_with(b"GET /probe?x=1 HTTP/1.1\r\n"));
                assert!(String::from_utf8_lossy(&request).contains("Host: example.com:8080\r\n"));
                peer.write_all(b"HT").unwrap();
                peer.write_all(b"TP/1.1 204 No Content\r\n\r\n").unwrap();
            });
            assert!(
                outbound
                    .test_http_latency("http://example.com:8080/probe?x=1", Duration::from_secs(3))
                    .is_ok()
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn https_probe_sends_tls_inside_shadowsocks_and_rejects_plaintext_peer() {
        let (outbound, listener) = loopback_outbound("aes-128-gcm");
        let worker = std::thread::spawn(move || {
            let mut peer = accept_peer(listener, "aes-128-gcm");
            let mut prefix = [0; 3];
            peer.read_exact(&mut prefix).unwrap();
            assert_eq!(prefix[..2], [0x16, 0x03], "expected TLS ClientHello");
            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        });
        assert!(
            outbound
                .test_http_latency("https://example.com/probe", Duration::from_secs(3))
                .is_err()
        );
        worker.join().unwrap();
    }

    #[test]
    fn http_probe_rejects_failed_status_and_unsafe_url() {
        let (outbound, listener) = loopback_outbound("aes-128-gcm");
        let worker = std::thread::spawn(move || {
            let mut peer = accept_peer(listener, "aes-128-gcm");
            let mut request = [0; 2048];
            assert!(peer.read(&mut request).unwrap() > 0);
            peer.write_all(b"HTTP/1.1 503 Unavailable\r\n\r\n").unwrap();
        });
        let error = outbound
            .test_http_latency("http://example.com/", Duration::from_secs(3))
            .unwrap_err();
        assert!(error.to_string().contains("503"), "{error}");
        worker.join().unwrap();
        assert!(
            outbound
                .test_http_latency("http://example.com/\r\nInjected:x", Duration::from_secs(3))
                .is_err()
        );
    }

    #[test]
    fn eof_diagnostics_distinguish_missing_response_from_partial_records() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let spec = CipherSpec::new(cipher).unwrap();
            for (cut, expected) in [
                (0, "no salt received"),
                (1, "salt, received 1"),
                (spec.salt_len + 1, "encrypted length, received 1"),
                (
                    spec.salt_len + 2 + spec.tag_len + 1,
                    "encrypted payload, received 1",
                ),
            ] {
                let (mut reader, _) = framed_reader(cipher, Some(cut), false);
                let error = reader.read(&mut [0; 32]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
                assert!(error.to_string().contains(expected), "{cipher}: {error}");
                assert!(reader.read(&mut [0; 32]).is_err());
            }
        }
    }

    #[test]
    fn empty_record_authenticates_payload_and_advances_both_nonces() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = vec![7; spec.key_len];
            let mut enc = AeadCipher::new(spec, key.clone());
            let mut dec = AeadCipher::new(spec, key);
            let mut wire = Vec::new();
            append_chunk(&mut wire, &mut enc, b"").unwrap();
            assert_eq!(wire.len(), 2 + 2 * spec.tag_len, "{cipher}");
            assert_eq!(dec.decrypt(&wire[..2 + spec.tag_len]).unwrap(), [0, 0]);
            assert!(dec.decrypt(&wire[2 + spec.tag_len..]).unwrap().is_empty());
            let next = enc.encrypt(b"next").unwrap();
            assert_eq!(dec.decrypt(&next).unwrap(), b"next");
        }
    }

    struct Fragmented {
        bytes: std::io::Cursor<Vec<u8>>,
        pause: bool,
        fragmented: bool,
    }

    impl Read for Fragmented {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.fragmented {
                self.pause = !self.pause;
                if self.pause {
                    return Err(ErrorKind::TimedOut.into());
                }
                let n = buf.len().min(1);
                self.bytes.read(&mut buf[..n])
            } else {
                self.bytes.read(buf)
            }
        }
    }
    impl Write for Fragmented {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl crate::common::stream::SyncStream for Fragmented {
        fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn framed_reader(
        cipher: &str,
        truncate: Option<usize>,
        fragmented: bool,
    ) -> (ShadowsocksStream, usize) {
        let spec = CipherSpec::new(cipher).unwrap();
        let salt = vec![7; spec.salt_len];
        let key = derive_subkey_for_cipher("test", &salt, &spec).unwrap();
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut wire = salt;
        append_chunk(&mut wire, &mut enc, b"first").unwrap();
        let boundary = wire.len();
        append_chunk(&mut wire, &mut enc, b"second").unwrap();
        if let Some(size) = truncate {
            wire.truncate(size);
        }
        let inner = Fragmented {
            bytes: std::io::Cursor::new(wire),
            pause: false,
            fragmented,
        };
        (
            ShadowsocksStream::new(
                Box::new(inner),
                AeadCipher::new(spec, key),
                spec,
                "test".into(),
            ),
            boundary,
        )
    }

    #[test]
    fn nested_writes_emit_complete_records_and_stop_after_a_partial_failure() {
        use crate::common::stream::SyncStream;
        use std::sync::Mutex;
        struct Sink(Arc<Mutex<Vec<usize>>>, Option<usize>);
        impl Read for Sink {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for Sink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().push(bytes.len());
                if let Some(left) = &mut self.1 {
                    if *left == 0 {
                        return Err(ErrorKind::TimedOut.into());
                    }
                    let n = bytes.len().min(*left);
                    *left -= n;
                    return Ok(n);
                }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl SyncStream for Sink {
            fn shutdown(&self, _: std::net::Shutdown) -> std::io::Result<()> {
                Ok(())
            }
        }
        for stop in [None, Some(9)] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut io: BoxStream = Box::new(Sink(calls.clone(), stop));
            for layer in 1..=8 {
                let spec = CipherSpec::new("aes-128-gcm").unwrap();
                io = Box::new(ShadowsocksStream::new(
                    io,
                    AeadCipher::new(spec, vec![layer; 16]),
                    spec,
                    "test".into(),
                ));
            }
            let payload = [0x5a; 100];
            if stop.is_some() {
                assert_eq!(io.write(&payload).unwrap_err().kind(), ErrorKind::TimedOut);
                assert_eq!(
                    io.write(&payload).unwrap_err().kind(),
                    ErrorKind::BrokenPipe
                );
                assert_eq!(*calls.lock().unwrap(), [372, 363]);
            } else {
                io.write_all(&payload).unwrap();
                assert_eq!(*calls.lock().unwrap(), [372]);
                calls.lock().unwrap().clear();
                io.write_all(&[0; 0x4000]).unwrap();
                assert_eq!(calls.lock().unwrap().len(), 9);
            }
        }
    }

    #[test]
    fn invalid_record_authentication_never_exposes_data_or_advances_to_another_record() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            for wrong_password in [false, true] {
                let (mut stream, _) = framed_reader(cipher, None, false);
                if wrong_password {
                    stream.password = "wrong".into();
                } else {
                    let spec = stream.cipher_spec;
                    let mut wire = vec![7; spec.salt_len];
                    let mut enc = AeadCipher::new(
                        spec,
                        derive_subkey_for_cipher("test", &wire, &spec).unwrap(),
                    );
                    append_chunk(&mut wire, &mut enc, b"private").unwrap();
                    *wire.last_mut().unwrap() ^= 1;
                    append_chunk(&mut wire, &mut enc, b"next").unwrap();
                    stream.inner = Box::new(Fragmented {
                        bytes: std::io::Cursor::new(wire),
                        pause: false,
                        fragmented: false,
                    });
                }
                let mut output = [0xaa; 32];
                for _ in 0..2 {
                    assert_eq!(
                        stream.read(&mut output).unwrap_err().kind(),
                        ErrorKind::InvalidData
                    );
                    assert_eq!(output, [0xaa; 32]);
                }
            }
        }
    }

    #[test]
    fn every_framing_byte_survives_read_timeouts() {
        for cipher in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
            let (mut reader, _) = framed_reader(cipher, None, true);
            assert_eq!(reader.read(&mut []).unwrap(), 0);
            let mut received = Vec::new();
            let mut buf = [0; 3];
            for _ in 0..512 {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                    Err(e) => panic!("{cipher}: {e}"),
                }
            }
            assert_eq!(received, b"firstsecond", "{cipher}");
            assert!(reader.eof);
        }
    }

    #[test]
    fn partial_records_are_errors_but_record_boundary_eof_is_clean() {
        let (_, boundary) = framed_reader("aes-128-gcm", None, false);
        for size in 0..boundary {
            if size == 16 {
                continue;
            }
            let (mut reader, _) = framed_reader("aes-128-gcm", Some(size), false);
            assert_eq!(
                reader.read(&mut [0; 32]).unwrap_err().kind(),
                ErrorKind::UnexpectedEof,
                "cut at {size}"
            );
            assert!(reader.read(&mut [0; 32]).is_err());
        }
        let (mut reader, _) = framed_reader("aes-128-gcm", Some(boundary), false);
        let mut data = Vec::new();
        reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"first");
    }

    #[test]
    fn test_cipher_spec_aes_256_gcm() {
        let spec = CipherSpec::new("aes-256-gcm").unwrap();
        assert_eq!(spec.key_len, 32);
        assert_eq!(spec.salt_len, 32);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Aes256Gcm);
    }

    #[test]
    fn test_cipher_spec_aes_128_gcm() {
        let spec = CipherSpec::new("aes-128-gcm").unwrap();
        assert_eq!(spec.key_len, 16);
        assert_eq!(spec.salt_len, 16);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Aes128Gcm);
    }

    #[test]
    fn test_cipher_spec_chacha20() {
        let spec = CipherSpec::new("chacha20-ietf-poly1305").unwrap();
        assert_eq!(spec.key_len, 32);
        assert_eq!(spec.salt_len, 32);
        assert_eq!(spec.tag_len, 16);
        assert_eq!(spec.cipher_type, CipherType::Chacha20Poly1305);
    }

    #[test]
    fn cipher_spec_2022_names_are_rejected_with_a_reason() {
        for name in [
            "2022-blake3-aes-256-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-chacha20-poly1305",
            "2022-blake3-chacha8-poly1305",
        ] {
            let error = CipherSpec::new(name).err().unwrap_or_else(|| {
                panic!("{name} must not be accepted before SIP022 is implemented")
            });
            assert!(
                error.to_string().contains("not implemented"),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn test_aead_cipher_encrypt_decrypt_roundtrip() {
        let spec = CipherSpec::new("aes-256-gcm").unwrap();
        let key = vec![0u8; 32];
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut dec = AeadCipher::new(spec, key);

        let plaintext = b"Hello, Shadowsocks!";
        let ciphertext = enc.encrypt(plaintext).unwrap();
        let decrypted = dec.decrypt(&ciphertext).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aead_cipher_chacha20_roundtrip() {
        let spec = CipherSpec::new("chacha20-ietf-poly1305").unwrap();
        let key = vec![0u8; 32];
        let mut enc = AeadCipher::new(spec, key.clone());
        let mut dec = AeadCipher::new(spec, key);

        let plaintext = b"Hello, ChaCha20!";
        let ciphertext = enc.encrypt(plaintext).unwrap();
        let decrypted = dec.decrypt(&ciphertext).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_address_header_ipv4() {
        let config = OutboundConfig {
            tag: "test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".to_string()),
            port: Some(8388),
            options: {
                let mut opts = std::collections::HashMap::new();
                opts.insert(
                    "password".to_string(),
                    nextjson::Value::String("test".to_string()),
                );
                opts.insert(
                    "cipher".to_string(),
                    nextjson::Value::String("aes-256-gcm".to_string()),
                );
                opts
            },
        };
        let outbound = ShadowsocksOutbound::new(config).unwrap();

        let target = TargetAddr::Ip(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 168, 1, 1),
            443,
        )));
        let header = outbound.build_address_header(&target).unwrap();

        assert_eq!(header[0], 0x01); // IPv4 type
        assert_eq!(&header[1..5], &[192, 168, 1, 1]); // IP address
        assert_eq!(&header[5..7], &[0x01, 0xBB]); // Port 443 in big-endian
    }

    #[test]
    fn test_address_header_domain() {
        let config = OutboundConfig {
            tag: "test".to_string(),
            outbound_type: crate::engine::config::OutboundType::Shadowsocks,
            server: Some("127.0.0.1".to_string()),
            port: Some(8388),
            options: {
                let mut opts = std::collections::HashMap::new();
                opts.insert(
                    "password".to_string(),
                    nextjson::Value::String("test".to_string()),
                );
                opts.insert(
                    "cipher".to_string(),
                    nextjson::Value::String("aes-256-gcm".to_string()),
                );
                opts
            },
        };
        let outbound = ShadowsocksOutbound::new(config).unwrap();

        let target = TargetAddr::Domain("example.com".to_string(), 80);
        let header = outbound.build_address_header(&target).unwrap();

        assert_eq!(header[0], 0x03); // Domain type
        assert_eq!(header[1], 11); // Domain length
        assert_eq!(&header[2..13], b"example.com");
        assert_eq!(&header[13..15], &[0x00, 0x50]); // Port 80 in big-endian
    }

    #[test]
    fn test_parse_address_header_ipv4() {
        let data = [0x01, 192, 168, 1, 1, 0x01, 0xBB]; // IPv4 192.168.1.1:443
        let (target, len) = parse_address_header(&data).unwrap();

        assert_eq!(len, 7);
        match target {
            TargetAddr::Ip(addr) => {
                assert_eq!(addr.ip().to_string(), "192.168.1.1");
                assert_eq!(addr.port(), 443);
            }
            _ => panic!("Expected IP address"),
        }
    }

    #[test]
    fn test_parse_address_header_domain() {
        let mut data = vec![0x03, 11]; // Domain type, length 11
        data.extend_from_slice(b"example.com");
        data.extend_from_slice(&[0x00, 0x50]); // Port 80

        let (target, len) = parse_address_header(&data).unwrap();

        assert_eq!(len, 15);
        match target {
            TargetAddr::Domain(domain, port) => {
                assert_eq!(domain, "example.com");
                assert_eq!(port, 80);
            }
            _ => panic!("Expected domain address"),
        }
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;

    fn arb_cipher_type() -> impl Strategy<Value = &'static str> {
        prop_oneof![
            Just("aes-256-gcm"),
            Just("aes-128-gcm"),
            Just("chacha20-ietf-poly1305"),
        ]
    }

    fn arb_plaintext() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(any::<u8>(), 1..1024)
    }

    fn arb_key_for_cipher(cipher: &str) -> Vec<u8> {
        let spec = CipherSpec::new(cipher).unwrap();
        vec![0x42u8; spec.key_len]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(100))]

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext and supported cipher, encrypting then decrypting
        /// should produce the original plaintext.
        #[test]
        fn prop_aead_encrypt_decrypt_roundtrip(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key.clone());
            let mut dec = AeadCipher::new(spec, key);

            let ciphertext = enc.encrypt(&plaintext).unwrap();
            let decrypted = dec.decrypt(&ciphertext).unwrap();

            prop_assert_eq!(plaintext, decrypted);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext, the ciphertext should be longer than plaintext
        /// by exactly the tag length.
        #[test]
        fn prop_ciphertext_length(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext = enc.encrypt(&plaintext).unwrap();

            prop_assert_eq!(ciphertext.len(), plaintext.len() + spec.tag_len);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* two different plaintexts with the same key, the ciphertexts
        /// should be different (due to incrementing nonce).
        #[test]
        fn prop_different_plaintexts_different_ciphertexts(
            plaintext1 in arb_plaintext(),
            plaintext2 in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            prop_assume!(plaintext1 != plaintext2);

            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext1 = enc.encrypt(&plaintext1).unwrap();
            let ciphertext2 = enc.encrypt(&plaintext2).unwrap();

            prop_assert_ne!(ciphertext1, ciphertext2);
        }

        /// **Feature: rust-codebase-optimization, Property: 加密解密往返**
        /// **Validates: Requirements 5.1**
        /// *For any* plaintext encrypted twice with the same key, the ciphertexts
        /// should be different (due to incrementing nonce).
        #[test]
        fn prop_same_plaintext_different_ciphertexts(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let mut enc = AeadCipher::new(spec, key);
            let ciphertext1 = enc.encrypt(&plaintext).unwrap();
            let ciphertext2 = enc.encrypt(&plaintext).unwrap();

            // Same plaintext encrypted twice should produce different ciphertexts
            // because the nonce increments
            prop_assert_ne!(ciphertext1, ciphertext2);
        }

        /// **Feature: rust-codebase-optimization, Property: UDP加密解密往返**
        /// **Validates: Requirements 5.1, 5.10**
        /// *For any* plaintext and supported cipher, UDP encrypt then decrypt
        /// should produce the original plaintext.
        #[test]
        fn prop_udp_encrypt_decrypt_roundtrip(
            plaintext in arb_plaintext(),
            cipher in arb_cipher_type(),
        ) {
            let spec = CipherSpec::new(cipher).unwrap();
            let key = arb_key_for_cipher(cipher);

            let encrypted = encrypt_udp_payload(&key, &plaintext, &spec).unwrap();
            let decrypted = decrypt_udp_payload(&key, &encrypted, &spec).unwrap();

            prop_assert_eq!(plaintext, decrypted);
        }
    }
}

#[cfg(test)]
mod openssl_interop_vectors {
    use super::*;
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    // Generated independently with Node/OpenSSL createHash, hkdfSync and
    // createCipheriv, not Corduit crypto. Fixed salts are TEST DATA ONLY.
    #[test]
    fn aead_wire_matches_openssl_for_all_supported_ciphers() {
        let vectors = [
            (
                "aes-128-gcm",
                "5a528d3bcd81e0ad2e21bd9097ee9980",
                "25ba62fd9354f731a8f8a8f15f859491",
                "e4a57f045f2451484ab83272f7d1901c41ea4f6297a67935dcd4347c87c42fb8ead4ee3c6c1a3c1a4aa2e95233199ba89858d25c635c79c4f546520e28108684ba2ceec0467a21d75702f9da8be4acc6e035ed0d0cff43",
            ),
            (
                "aes-256-gcm",
                "5a528d3bcd81e0ad2e21bd9097ee9980363b23a367ca7a38f9d15ba88254c5b5",
                "c12861428702fd4b8ebca894a3f2869573697d48ba14046a10666f341388793f",
                "0bb0a2515a9949182c3161012be5027ea9e4a3ae490e6044204694d1ecc30653b0fbadc8400cdc44ed743c1be9510bdee26a7154ac3af426c3e8060ba92563b5ddac874573cd15fc44514cf671c9f7c080eeb476047d22",
            ),
            (
                "chacha20-ietf-poly1305",
                "5a528d3bcd81e0ad2e21bd9097ee9980363b23a367ca7a38f9d15ba88254c5b5",
                "c12861428702fd4b8ebca894a3f2869573697d48ba14046a10666f341388793f",
                "9cd6448d816ce283af9bebfa1341c7e704b7c10848605643c8bd520c4de45027d2acda110889a8886f9614536fec6aaf2afba0c457f9c803895b0df18ea9802890799d6624ed2c2b7646134e0ab8af59923478bbff8845",
            ),
        ];
        for (method, master, key, wire) in vectors {
            let spec = CipherSpec::new(method).unwrap();
            let salt: Vec<u8> = (0..spec.salt_len as u8).collect();
            assert_eq!(
                hex(&evp_bytes_to_key("interop-password", spec.key_len)),
                master,
                "{method} master key"
            );
            let subkey = derive_subkey_for_cipher("interop-password", &salt, &spec).unwrap();
            assert_eq!(hex(&subkey), key, "{method} subkey");
            let mut cipher = AeadCipher::new(spec, subkey);
            let mut output = Vec::new();
            append_chunk(&mut output, &mut cipher, b"\x03\x0bexample.com\x01\xbb").unwrap();
            append_chunk(&mut output, &mut cipher, b"test").unwrap();
            assert_eq!(
                hex(&output),
                wire,
                "{method} framing and authentication tags"
            );
        }
    }
}
