//! Tailscale control plane client: `/key` discovery, ts2021 Noise upgrade,
//! machine registration and the streaming network map.
//!
//! The control connection is HTTP/2 (prior knowledge) inside the Noise
//! transport. Both official Tailscale control and Headscale implement this
//! protocol (Headscale serves it on its normal HTTP/HTTPS listener).

use super::h2::{H2Client, H2Event};
use super::key::{self, CAPABILITY_VERSION};
use super::map::MapFrameDecoder;
use super::noise::{self, ClientHandshake};
use crate::common::CancellationToken;
use crate::common::stream::BoxStream;
use crate::protocol::ProtocolError;
use crate::protocol::tls::{ClientConfig, TlsConnector};
use nextjson::Value;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

/// Parsed control server URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlEndpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing slash (empty for normal servers).
    pub base_path: String,
}

impl ControlEndpoint {
    pub fn parse(url: &str) -> Result<Self, ProtocolError> {
        let url = url.trim();
        if url.is_empty() || url.contains(char::is_control) {
            return Err(ProtocolError::InvalidConfig(
                "invalid Tailscale control URL".into(),
            ));
        }
        let (scheme, rest) = match url.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => ("https".to_string(), url),
        };
        if scheme != "http" && scheme != "https" {
            return Err(ProtocolError::InvalidConfig(format!(
                "unsupported Tailscale control URL scheme '{scheme}'"
            )));
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains(char::is_whitespace) {
            return Err(ProtocolError::InvalidConfig(
                "Tailscale control URL has no host".into(),
            ));
        }
        let (host, port) = if let Some(after) = authority.strip_prefix('[') {
            let end = after.find(']').ok_or_else(|| {
                ProtocolError::InvalidConfig("invalid IPv6 control URL host".into())
            })?;
            let host = &after[..end];
            let suffix = &after[end + 1..];
            let port =
                if suffix.is_empty() {
                    None
                } else {
                    let text = suffix.strip_prefix(':').ok_or_else(|| {
                        ProtocolError::InvalidConfig("invalid control URL authority".into())
                    })?;
                    Some(text.parse::<u16>().map_err(|_| {
                        ProtocolError::InvalidConfig("invalid control URL port".into())
                    })?)
                };
            (host.to_string(), port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            match port.parse::<u16>() {
                Ok(port) if !host.contains(':') && !host.is_empty() => {
                    (host.to_string(), Some(port))
                }
                _ if authority.contains(':') => (authority.to_string(), None),
                _ => {
                    return Err(ProtocolError::InvalidConfig(
                        "invalid control URL port".into(),
                    ));
                }
            }
        } else {
            (authority.to_string(), None)
        };
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = port.unwrap_or(default_port);
        if port == 0 {
            return Err(ProtocolError::InvalidConfig(
                "invalid Tailscale control URL port".into(),
            ));
        }
        let base_path = path.trim_end_matches('/').to_string();
        Ok(Self {
            scheme,
            host,
            port,
            base_path,
        })
    }

    /// `Host[:port]` for HTTP/1.1 `Host` headers and TLS authority.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// HTTP/2 `:authority` used by the reference client (hostname only).
    pub fn h2_authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    pub fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }

    pub fn path(&self, endpoint: &str) -> String {
        format!("{}{}", self.base_path, endpoint)
    }
}

fn is_https(endpoint: &ControlEndpoint) -> bool {
    endpoint.scheme == "https"
}

fn connect_stream(
    endpoint: &ControlEndpoint,
    extra_roots: &[Vec<u8>],
    timeout: Duration,
    cancel: Option<&CancellationToken>,
) -> Result<BoxStream, ProtocolError> {
    let tcp = crate::common::socket::connect_host(&endpoint.host, endpoint.port, timeout)
        .map_err(|e| ProtocolError::Network(format!("Tailscale control connect: {e}")))?;
    if let Some(cancel) = cancel {
        // Mesh sessions use one token per registration, covering at most the
        // key fetch and this control socket, including TLS and Noise setup.
        let interrupt = tcp
            .try_clone()
            .map_err(|e| ProtocolError::Network(e.to_string()))?;
        cancel.on_cancel(move || {
            let _ = interrupt.shutdown(std::net::Shutdown::Both);
        });
    }
    crate::common::socket::configure(&tcp, Some(timeout), Some(timeout))
        .map_err(|e| ProtocolError::Network(format!("Tailscale control socket: {e}")))?;
    let stream: BoxStream = if is_https(endpoint) {
        let connector = TlsConnector::new(ClientConfig {
            server_name: Some(endpoint.host.clone()),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: false,
            enable_sni: true,
        })
        .map_err(|e| ProtocolError::Tls(format!("Tailscale control TLS: {e}")))?;
        connector
            .connect_capture(tcp, &endpoint.host, extra_roots)
            .map(|(stream, _)| stream)
            .map_err(|e| ProtocolError::Tls(format!("Tailscale control TLS: {e}")))?
    } else {
        Box::new(tcp)
    };
    if cancel.is_some() {
        stream
            .set_read_timeout(Some(timeout.min(noise::CANCEL_POLL)))
            .map_err(|e| ProtocolError::Network(format!("Tailscale HTTP timeout: {e}")))?;
    }
    Ok(stream)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn check_http_read(
    deadline: Instant,
    cancel: Option<&CancellationToken>,
) -> Result<(), ProtocolError> {
    if cancel.is_some_and(CancellationToken::is_cancelled) {
        return Err(ProtocolError::Network("Tailscale control cancelled".into()));
    }
    if Instant::now() >= deadline {
        return Err(ProtocolError::Timeout);
    }
    Ok(())
}

fn read_http_head(
    stream: &mut dyn Read,
    deadline: Instant,
    limit: usize,
    cancel: Option<&CancellationToken>,
) -> Result<(u16, Vec<(String, String)>), ProtocolError> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        check_http_read(deadline, cancel)?;
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(ProtocolError::Network(
                    "Tailscale control closed during HTTP response".into(),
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
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(e) => {
                return Err(ProtocolError::Network(format!(
                    "Tailscale control HTTP read: {e}"
                )));
            }
        }
        if head.len() > limit {
            return Err(ProtocolError::Protocol(
                "Tailscale control HTTP head too large".into(),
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
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            ProtocolError::Protocol(format!(
                "invalid Tailscale control HTTP status: {status_line}"
            ))
        })?;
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

fn read_http_body(
    stream: &mut dyn Read,
    headers: &[(String, String)],
    deadline: Instant,
    limit: usize,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut body = Vec::new();
    let content_length =
        header_value(headers, "content-length").and_then(|v| v.parse::<usize>().ok());
    if let Some(len) = content_length {
        if len > limit {
            return Err(ProtocolError::Protocol(
                "Tailscale control response too large".into(),
            ));
        }
        body.resize(len, 0);
        let mut offset = 0;
        while offset < len {
            check_http_read(deadline, cancel)?;
            match stream.read(&mut body[offset..]) {
                Ok(0) => {
                    return Err(ProtocolError::Network(
                        "Tailscale control response truncated".into(),
                    ));
                }
                Ok(n) => offset += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => {
                    return Err(ProtocolError::Network(format!(
                        "Tailscale control HTTP body: {e}"
                    )));
                }
            }
        }
        return Ok(body);
    }
    // No Content-Length: read until the peer closes (Connection: close).
    let mut chunk = [0u8; 4096];
    loop {
        check_http_read(deadline, cancel)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if body.len() + n > limit {
                    return Err(ProtocolError::Protocol(
                        "Tailscale control response too large".into(),
                    ));
                }
                body.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => {
                return Err(ProtocolError::Network(format!(
                    "Tailscale control HTTP body: {e}"
                )));
            }
        }
    }
    Ok(body)
}

/// Issue an HTTP/1.1 GET (used for `/key`). Returns status, headers and body.
type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

fn http_get(
    endpoint: &ControlEndpoint,
    path: &str,
    extra_roots: &[Vec<u8>],
    deadline: Instant,
    cancel: Option<&CancellationToken>,
) -> Result<HttpResponse, ProtocolError> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ProtocolError::Timeout)?;
    let mut stream = connect_stream(
        endpoint,
        extra_roots,
        remaining.min(Duration::from_secs(10)),
        cancel,
    )?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: corduit/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        endpoint.authority(),
        env!("CARGO_PKG_VERSION")
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| ProtocolError::Network(format!("Tailscale control key request: {e}")))?;
    let (status, headers) = read_http_head(&mut *stream, deadline, 64 * 1024, cancel)?;
    let body = read_http_body(&mut *stream, &headers, deadline, 64 * 1024, cancel)?;
    Ok((status, headers, body))
}

/// Fetch the control server's Noise public key from `/key?v=<version>`.
pub fn fetch_server_public_key(
    endpoint: &ControlEndpoint,
    extra_roots: &[Vec<u8>],
    deadline: Instant,
) -> Result<[u8; 32], ProtocolError> {
    fetch_key_with_cancel(endpoint, extra_roots, deadline, None)
}

pub(crate) fn fetch_key_with_cancel(
    endpoint: &ControlEndpoint,
    extra_roots: &[Vec<u8>],
    deadline: Instant,
    cancel: Option<&CancellationToken>,
) -> Result<[u8; 32], ProtocolError> {
    let path = endpoint.path(&format!("/key?v={CAPABILITY_VERSION}"));
    let (status, _, body) = http_get(endpoint, &path, extra_roots, deadline, cancel)?;
    if status != 200 {
        return Err(ProtocolError::Network(format!(
            "Tailscale control key endpoint returned HTTP {status}"
        )));
    }
    let text = std::str::from_utf8(&body)
        .map_err(|_| ProtocolError::Protocol("Tailscale control key is not UTF-8".into()))?;
    let trimmed = text.trim();
    if let Ok(value) = nextjson::from_str::<Value>(trimmed) {
        for name in [
            "publicKey",
            "PublicKey",
            "legacyPublicKey",
            "LegacyPublicKey",
        ] {
            if let Some(key) = value.get(name).and_then(Value::as_str)
                && let Ok(key) = key::parse_public_key(key)
            {
                return Ok(key);
            }
        }
        return Err(ProtocolError::Protocol(
            "Tailscale control key response has no usable public key".into(),
        ));
    }
    key::parse_public_key(trimmed)
}

/// An open Noise + HTTP/2 control connection.
pub struct ControlConnection {
    pub endpoint: ControlEndpoint,
    pub h2: H2Client,
    map_decoder: MapFrameDecoder,
    map_stream: Option<u32>,
    map_status: Option<u16>,
    map_ended: bool,
    node_key_header: Option<String>,
    pending_frames: Vec<Vec<u8>>,
}

impl ControlConnection {
    /// Open a control connection: TCP/TLS, HTTP `101` upgrade carrying the
    /// Noise IK initiation, then complete the Noise handshake.
    pub fn open(
        endpoint: &ControlEndpoint,
        machine_private: &[u8; 32],
        control_public: &[u8; 32],
        extra_roots: &[Vec<u8>],
        deadline: Instant,
    ) -> Result<Self, ProtocolError> {
        Self::open_with_cancel(
            endpoint,
            machine_private,
            control_public,
            extra_roots,
            deadline,
            None,
        )
    }

    pub(crate) fn open_with_cancel(
        endpoint: &ControlEndpoint,
        machine_private: &[u8; 32],
        control_public: &[u8; 32],
        extra_roots: &[Vec<u8>],
        deadline: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<Self, ProtocolError> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ProtocolError::Timeout)?;
        let (init, handshake): (Vec<u8>, ClientHandshake) =
            noise::client_initiation(machine_private, control_public, CAPABILITY_VERSION)?;
        let mut stream = connect_stream(
            endpoint,
            extra_roots,
            remaining.min(Duration::from_secs(10)),
            cancel,
        )?;
        let init_b64 = courierust::courierust_crypto::base64::encode(&init);
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: corduit/{}\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\nX-Tailscale-Handshake: {init_b64}\r\n\r\n",
            endpoint.path("/ts2021"),
            endpoint.authority(),
            env!("CARGO_PKG_VERSION")
        );
        stream
            .write_all(request.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| ProtocolError::Network(format!("Tailscale control upgrade: {e}")))?;
        let (status, headers) = read_http_head(&mut *stream, deadline, 64 * 1024, cancel)?;
        if status != 101 {
            return Err(ProtocolError::Network(format!(
                "Tailscale control upgrade rejected with HTTP {status}"
            )));
        }
        let upgraded = header_value(&headers, "upgrade").unwrap_or("");
        if !upgraded.eq_ignore_ascii_case("tailscale-control-protocol") {
            return Err(ProtocolError::Protocol(format!(
                "Tailscale control upgraded to unexpected protocol '{upgraded}'"
            )));
        }
        let noise_conn = handshake.complete_until(stream, deadline, cancel)?;
        let (reader, writer) = noise_conn.into_halves();
        let h2 = H2Client::new(reader, writer, &endpoint.scheme)?;
        Ok(Self {
            endpoint: endpoint.clone(),
            h2,
            map_decoder: MapFrameDecoder::new(),
            map_stream: None,
            map_status: None,
            map_ended: false,
            node_key_header: None,
            pending_frames: Vec::new(),
        })
    }

    fn next_events(&mut self, deadline: Instant) -> Result<Vec<H2Event>, ProtocolError> {
        loop {
            let events = self.h2.drain_events();
            if !events.is_empty() {
                return Ok(events);
            }
            if self.h2.is_closed() {
                return Err(ProtocolError::Network(
                    "Tailscale control connection closed".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout);
            }
            self.h2.poll()?;
        }
    }

    /// POST `/machine/register` and return the raw JSON response body.
    pub fn register(&mut self, body: &[u8], deadline: Instant) -> Result<Vec<u8>, ProtocolError> {
        let authority = self.endpoint.h2_authority();
        let path = self.endpoint.path("/machine/register");
        let header_refs: Vec<(&str, &str)> = self
            .node_key_header
            .as_ref()
            .map(|key| vec![("Ts-Lb", key.as_str())])
            .unwrap_or_default();
        let stream = self
            .h2
            .send_request("POST", &authority, &path, &header_refs, body, true)?;
        let mut status: Option<u16> = None;
        let mut response = Vec::new();
        let mut done = false;
        let mut overflow = false;
        while !done {
            let events = self.next_events(deadline)?;
            for event in events {
                match event {
                    H2Event::Headers {
                        stream_id,
                        status: code,
                        end_stream,
                    } if stream_id == stream => {
                        if let Some(code) = code {
                            status = Some(code);
                        }
                        if end_stream {
                            done = true;
                        }
                    }
                    H2Event::Data {
                        stream_id,
                        data,
                        end_stream,
                    } if stream_id == stream => {
                        if response.len() + data.len() > 8 << 20 {
                            overflow = true;
                        } else {
                            response.extend_from_slice(&data);
                        }
                        if end_stream {
                            done = true;
                        }
                    }
                    H2Event::Reset { stream_id } if stream_id == stream => {
                        done = true;
                    }
                    H2Event::GoAway if !done => {
                        return Err(ProtocolError::Network(
                            "Tailscale control connection received GOAWAY".into(),
                        ));
                    }
                    _ => {}
                }
            }
        }
        if overflow {
            return Err(ProtocolError::Protocol(
                "Tailscale register response too large".into(),
            ));
        }
        match status {
            Some(200) => Ok(response),
            Some(code) => Err(ProtocolError::Network(format!(
                "Tailscale register failed with HTTP {code}: {}",
                String::from_utf8_lossy(&response[..response.len().min(200)])
            ))),
            None => Err(ProtocolError::Protocol(
                "Tailscale register response had no status".into(),
            )),
        }
    }

    /// POST `/machine/map` and begin consuming the streaming response.
    pub fn start_map(&mut self, body: &[u8], deadline: Instant) -> Result<u32, ProtocolError> {
        let authority = self.endpoint.h2_authority();
        let path = self.endpoint.path("/machine/map");
        let header_refs: Vec<(&str, &str)> = self
            .node_key_header
            .as_ref()
            .map(|key| vec![("Ts-Lb", key.as_str())])
            .unwrap_or_default();
        let stream = self
            .h2
            .send_request("POST", &authority, &path, &header_refs, body, true)?;
        self.map_stream = Some(stream);
        self.map_decoder = MapFrameDecoder::new();
        self.map_status = None;
        self.map_ended = false;
        self.pending_frames.clear();
        while self.map_status.is_none() && !self.map_ended {
            let events = self.next_events(deadline)?;
            for event in &events {
                self.apply_map_event(event)?;
            }
        }
        match self.map_status {
            Some(200) => Ok(stream),
            Some(code) => Err(ProtocolError::Network(format!(
                "Tailscale map request failed with HTTP {code}"
            ))),
            None => Err(ProtocolError::Network(
                "Tailscale map stream ended before response headers".into(),
            )),
        }
    }

    fn apply_map_event(&mut self, event: &H2Event) -> Result<(), ProtocolError> {
        match event {
            H2Event::Headers {
                stream_id,
                status,
                end_stream,
            } if Some(*stream_id) == self.map_stream => {
                if let Some(code) = status {
                    self.map_status = Some(*code);
                }
                if *end_stream {
                    self.map_decoder.finish()?;
                    self.map_ended = true;
                }
            }
            H2Event::Data {
                stream_id,
                data,
                end_stream,
            } if Some(*stream_id) == self.map_stream => {
                self.pending_frames.extend(self.map_decoder.push(data)?);
                if *end_stream {
                    self.map_decoder.finish()?;
                    self.map_ended = true;
                }
            }
            H2Event::Reset { stream_id } if Some(*stream_id) == self.map_stream => {
                self.map_decoder.finish()?;
                self.map_ended = true;
            }
            H2Event::GoAway => {
                self.map_decoder.finish()?;
                self.map_ended = true;
            }
            _ => {}
        }
        Ok(())
    }

    /// Poll once for new map frames. Returns decoded uncompressed JSON
    /// messages (empty when nothing arrived). Errors when the stream has
    /// ended after all buffered frames were returned.
    pub fn poll_map(&mut self) -> Result<Vec<Vec<u8>>, ProtocolError> {
        if !self.pending_frames.is_empty() {
            return Ok(std::mem::take(&mut self.pending_frames));
        }
        if self.map_ended {
            return Err(ProtocolError::Network("Tailscale map stream ended".into()));
        }
        let events = self.h2.drain_events();
        if events.is_empty() {
            self.h2.poll()?;
        }
        let events = if events.is_empty() {
            self.h2.drain_events()
        } else {
            events
        };
        let mut frames = Vec::new();
        for event in &events {
            self.apply_map_event(event)?;
        }
        frames.append(&mut self.pending_frames);
        if frames.is_empty() && self.map_ended {
            return Err(ProtocolError::Network("Tailscale map stream ended".into()));
        }
        Ok(frames)
    }

    pub fn map_ended(&self) -> bool {
        self.map_ended
    }

    /// Close the HTTP/2 session and underlying transport.
    pub fn close(&mut self) {
        self.h2.close();
    }
}

/// Build the Hostinfo JSON object used in register and map requests.
pub fn hostinfo(hostname: &str, backend_log_id: &str, advertise_exit_node: bool) -> Value {
    let mut map = nextjson::Map::new();
    map.insert(
        "IPNVersion".into(),
        Value::from(format!("corduit-{}", env!("CARGO_PKG_VERSION"))),
    );
    let os = std::env::consts::OS;
    map.insert("OS".into(), Value::from(os));
    map.insert("Hostname".into(), Value::from(hostname));
    map.insert("BackendLogID".into(), Value::from(backend_log_id));
    map.insert("Userspace".into(), Value::from(true));
    if advertise_exit_node {
        map.insert(
            "RoutableIPs".into(),
            Value::Array(vec![Value::from("0.0.0.0/0"), Value::from("::/0")]),
        );
    }
    Value::Object(map)
}

pub fn zero_node_public() -> String {
    format!("nodekey:{}", "0".repeat(64))
}

pub fn zero_tl_public() -> String {
    format!("nlpub:{}", "0".repeat(64))
}

/// Build a RegisterRequest JSON body.
pub fn build_register_request(
    node_public: &[u8; 32],
    auth_key: Option<&str>,
    hostinfo: Value,
) -> Value {
    let mut map = nextjson::Map::new();
    map.insert("Version".into(), Value::from(CAPABILITY_VERSION as u64));
    map.insert(
        "NodeKey".into(),
        Value::from(key::format_node_public(node_public)),
    );
    map.insert("OldNodeKey".into(), Value::from(zero_node_public()));
    map.insert("NLKey".into(), Value::from(zero_tl_public()));
    if let Some(auth_key) = auth_key.filter(|s| !s.is_empty()) {
        let mut auth = nextjson::Map::new();
        auth.insert("AuthKey".into(), Value::from(auth_key));
        map.insert("Auth".into(), Value::Object(auth));
    }
    map.insert("Expiry".into(), Value::from("0001-01-01T00:00:00Z"));
    map.insert("Followup".into(), Value::from(""));
    map.insert("Hostinfo".into(), hostinfo);
    Value::Object(map)
}

/// Build a MapRequest JSON body.
pub fn build_map_request(
    node_public: &[u8; 32],
    disco_public: &[u8; 32],
    hostinfo: Value,
    endpoints: &[std::net::SocketAddr],
) -> Value {
    let mut map = nextjson::Map::new();
    map.insert("Version".into(), Value::from(CAPABILITY_VERSION as u64));
    map.insert("Compress".into(), Value::from("zstd"));
    map.insert("KeepAlive".into(), Value::from(true));
    map.insert(
        "NodeKey".into(),
        Value::from(key::format_node_public(node_public)),
    );
    map.insert(
        "DiscoKey".into(),
        Value::from(key::format_disco_public(disco_public)),
    );
    map.insert("Stream".into(), Value::from(true));
    map.insert("Hostinfo".into(), hostinfo);
    if !endpoints.is_empty() {
        map.insert(
            "Endpoints".into(),
            Value::Array(
                endpoints
                    .iter()
                    .map(|addr| Value::from(addr.to_string()))
                    .collect(),
            ),
        );
        // EndpointLocal = 1 for locally observed UDP endpoints.
        map.insert(
            "EndpointTypes".into(),
            Value::Array(endpoints.iter().map(|_| Value::from(1u64)).collect()),
        );
    }
    Value::Object(map)
}

/// Inspect a RegisterResponse body. Returns a human-readable reason when the
/// node is not authorized (server error, interactive AuthURL, or not
/// machine-authorized).
pub fn register_response_error(body: &[u8]) -> Result<(), String> {
    let text =
        std::str::from_utf8(body).map_err(|_| "register response is not UTF-8".to_string())?;
    let value: Value =
        nextjson::from_str(text).map_err(|e| format!("register response JSON: {e}"))?;
    if let Some(error) = value.get("Error").and_then(Value::as_str)
        && !error.is_empty()
    {
        return Err(format!("control server error: {error}"));
    }
    if let Some(url) = value.get("AuthURL").and_then(Value::as_str)
        && !url.is_empty()
    {
        return Err(format!("interactive login required: visit {url}"));
    }
    if value.get("MachineAuthorized").and_then(Value::as_bool) == Some(false) {
        return Err("machine is not authorized on the tailnet".into());
    }
    Ok(())
}

/// Parse a RegisterResponse body; returns `Ok(())` when the node is authorized.
pub fn check_register_response(body: &[u8]) -> Result<(), ProtocolError> {
    register_response_error(body)
        .map_err(|message| ProtocolError::Protocol(format!("Tailscale register: {message}")))
}

impl ControlConnection {
    pub fn set_lb_node_key(&mut self, node_public: &[u8; 32]) {
        self.node_key_header = Some(key::format_node_public(node_public));
    }
}
