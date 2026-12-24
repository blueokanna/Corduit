//! Local TLS man-in-the-middle proxy inbound.
//!
//! Clients issue HTTP CONNECT; the inbound terminates TLS with a leaf
//! certificate signed by a local CA, decrypts HTTP/1.1 requests, routes each
//! request through the rule engine and selected outbound, then re-encrypts to
//! the origin over verified TLS. Request targets and headers stay out of logs.

mod policy;
pub use policy::MitmScripts;

use crate::common::cancel::CancellationToken;
use crate::common::listener::{Accepted, ConnectionListener, Slot};
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::config::InboundConfig;
use crate::engine::config::inspection::{allowed_hosts, canonical_host};
use crate::engine::connection_tracker::{ConnectionHandle, TrackedConnection};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::auth::InboundAuth;
use crate::engine::inbound::forward;
use crate::engine::inbound::{InboundListener, bind_tcp_listener};
use crate::engine::outbound::{OutboundManager, TargetAddr};
use crate::engine::routing::{InboundContext, RouteRequest, Router};
use crate::protocol::cert::{CertificateAuthority, IssuedCertificate};
use crate::protocol::tls::TlsStream as ClientTlsStream;
use courierust::courierust_error::{Error as CError, ErrorKind as CErrorKind};
use courierust::courierust_h1 as h1;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version,
};
use courierust::courierust_io::{Read as CRead, Write as CWrite};
use courierust::courierust_tls::{
    ClientConfig as TlsClientConfig, Identity, ServerConfig, TlsAcceptor, TlsConnector, TlsVersion,
};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 64 * 1024;
/// Bound for streamed request/response bodies. Bodies are never buffered
/// whole; this only limits the total bytes copied per message.
const MAX_STREAM_BODY: u64 = 4 * 1024 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 2048;
const MAX_CERT_CACHE: usize = 512;

pub struct MitmInbound {
    scripts: Arc<MitmScripts>,
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
    ready: Arc<parking_lot::RwLock<bool>>,
    core: Mutex<Option<Arc<MitmCore>>>,
    server: Mutex<Option<ConnectionListener>>,
}

struct MitmCore {
    tag: String,
    listen_port: u16,
    scripts: Arc<MitmScripts>,
    allowed_hosts: Option<std::collections::HashSet<String>>,
    ca: Arc<CertificateAuthority>,
    upstream_roots: Vec<Vec<u8>>,
    certs: Mutex<HashMap<String, Identity>>,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
}

impl InboundListener for MitmInbound {
    fn start(&self) -> Result<()> {
        self.start_listener()
    }
    fn stop(&self) -> Result<()> {
        let mut server = self.server.lock().take();
        if let Some(server) = server.as_mut() {
            server.stop();
        }
        Ok(())
    }
    fn tag(&self) -> &str {
        &self.config.tag
    }
}

fn option<'a>(config: &'a InboundConfig, names: &[&str]) -> Option<&'a str> {
    names
        .iter()
        .find_map(|name| config.options.get(*name))
        .and_then(nextjson::Value::as_str)
}

fn load_authority(config: &InboundConfig) -> Result<(Arc<CertificateAuthority>, Vec<Vec<u8>>)> {
    let cert_value = option(config, &["ca-cert", "ca-cert-file"]);
    let key_value = option(config, &["ca-key", "ca-key-file"]);
    let ca = match (cert_value, key_value) {
        (None, None) => {
            let (ca, _) = CertificateAuthority::generate_with_key("Corduit TLS Interception CA")
                .map_err(|e| Error::config(format!("MITM CA generation failed: {e}")))?;
            tracing::warn!(
                target: "corduit::mitm",
                "No ca-cert/ca-key configured; using an ephemeral CA. Configure persistent files so clients can trust it."
            );
            ca
        }
        (Some(cert), Some(key)) => {
            let cert_inline = cert.contains("-----BEGIN");
            let key_inline = key.contains("-----BEGIN");
            match (cert_inline, key_inline) {
                (true, true) => {
                    CertificateAuthority::from_pem_or_der(cert.as_bytes(), key.as_bytes())
                        .map_err(|e| Error::config(format!("MITM CA load failed: {e}")))?
                }
                (false, false) => {
                    let cert_path = std::path::Path::new(cert);
                    let key_path = std::path::Path::new(key);
                    let exists = |p: &std::path::Path| {
                        p.try_exists()
                            .map_err(|_| Error::config("Cannot inspect MITM authority files"))
                    };
                    match (exists(cert_path)?, exists(key_path)?) {
                        (true, true) => CertificateAuthority::from_files(cert_path, key_path)
                            .map_err(|e| Error::config(format!("MITM CA load failed: {e}")))?,
                        (false, false) => {
                            let (ca, key_der) = CertificateAuthority::generate_with_key(
                                "Corduit TLS Interception CA",
                            )
                            .map_err(|e| {
                                Error::config(format!("MITM CA generation failed: {e}"))
                            })?;
                            for path in [cert_path, key_path] {
                                if let Some(parent) = path.parent()
                                    && !parent.as_os_str().is_empty()
                                {
                                    std::fs::create_dir_all(parent).map_err(|e| {
                                        Error::config(format!("MITM CA directory: {e}"))
                                    })?;
                                }
                            }
                            persist_authority(
                                cert_path,
                                key_path,
                                ca.certificate_pem().as_bytes(),
                                crate::protocol::cert::pkcs8_pem(&key_der).as_bytes(),
                            )
                            .map_err(|e| Error::config(format!("MITM CA creation failed: {e}")))?;
                            ca
                        }
                        _ => {
                            return Err(Error::config(
                                "MITM ca-cert and ca-key must both exist or both be absent",
                            ));
                        }
                    }
                }
                _ => {
                    return Err(Error::config(
                        "MITM ca-cert and ca-key must both be inline PEM or both be paths",
                    ));
                }
            }
        }
        _ => {
            return Err(Error::config(
                "MITM inbound requires both ca-cert and ca-key, or neither",
            ));
        }
    };
    // The authority used to sign client-facing leaves confers no origin trust.
    let mut extra = Vec::new();
    if let Some(value) = option(config, &["upstream-ca-cert"]) {
        let parsed = if value.contains("-----BEGIN") {
            courierust::courierust_tls::x509::parse_pem_certificates(value)
                .map_err(|e| Error::config(format!("MITM upstream-ca-cert: {e}")))?
        } else {
            let bytes = std::fs::read(value)
                .map_err(|e| Error::config(format!("MITM upstream-ca-cert '{value}': {e}")))?;
            if bytes.starts_with(b"-----BEGIN") {
                let text = String::from_utf8(bytes)
                    .map_err(|_| Error::config("MITM upstream-ca-cert is not UTF-8"))?;
                courierust::courierust_tls::x509::parse_pem_certificates(&text)
                    .map_err(|e| Error::config(format!("MITM upstream-ca-cert: {e}")))?
            } else {
                vec![bytes]
            }
        };
        extra.extend(parsed);
    }
    Ok((Arc::new(ca), extra))
}

fn persist_authority(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    cert: &[u8],
    key: &[u8],
) -> std::io::Result<()> {
    // Both files must be new. Never truncate an existing key, including when
    // two listeners concurrently initialize the same authority directory.
    write_private_file(key_path, key)?;
    if let Err(error) = write_private_file(cert_path, cert) {
        std::fs::remove_file(key_path)?;
        return Err(error);
    }
    Ok(())
}

fn write_private_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(data).and_then(|_| file.sync_all()) {
        drop(file);
        std::fs::remove_file(path)?;
        return Err(error);
    }
    Ok(())
}

impl MitmInbound {
    pub fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        auth: Arc<InboundAuth>,
        ready: Arc<parking_lot::RwLock<bool>>,
        scripts: Arc<MitmScripts>,
    ) -> Self {
        Self {
            scripts,
            config,
            router,
            outbound_manager,
            auth,
            ready,
            core: Mutex::new(None),
            server: Mutex::new(None),
        }
    }

    #[allow(dead_code)]
    pub fn ca_certificate_pem(&self) -> Option<String> {
        self.core
            .lock()
            .as_ref()
            .map(|core| core.ca.certificate_pem())
    }

    fn start_listener(&self) -> Result<()> {
        let mut slot = self.server.lock();
        if slot.is_some() {
            return Ok(());
        }
        let hosts = allowed_hosts(&self.config)?;
        let (listener, addr) = bind_tcp_listener(&self.config.listen, self.config.port, "MITM")?;
        if !listener.local_addr()?.ip().is_loopback() && (!self.auth.required() || hosts.is_none())
        {
            return Err(Error::config(
                "Non-loopback MITM requires authentication and allowed-hosts",
            ));
        }
        let (ca, upstream_roots) = load_authority(&self.config)?;
        let core = Arc::new(MitmCore {
            tag: self.config.tag.clone(),
            listen_port: listener.local_addr()?.port(),
            scripts: Arc::clone(&self.scripts),
            allowed_hosts: hosts,
            ca,
            upstream_roots,
            certs: Mutex::new(HashMap::new()),
            router: Arc::clone(&self.router),
            outbound_manager: Arc::clone(&self.outbound_manager),
            auth: Arc::clone(&self.auth),
        });
        let active = core.clone();
        let ready = Arc::clone(&self.ready);
        let mut server = ConnectionListener::new(listener, addr, MAX_CONNECTIONS);
        server
            .start_owned("corduit-mitm-conn", move |accepted| {
                if !*ready.read() {
                    return;
                }
                let peer = accepted.peer;
                if let Err(error) = core.handle(accepted) {
                    tracing::debug!(target: "corduit::mitm", %peer, "MITM connection ended: {error}");
                }
            })
            .map_err(|e| Error::network(format!("Failed to serve MITM inbound on {addr}: {e}")))?;
        *self.core.lock() = Some(active);
        *slot = Some(server);
        tracing::info!("TLS MITM inbound listening on {addr}");
        Ok(())
    }
}

impl MitmCore {
    fn identity_for(&self, host: &str) -> Result<Identity> {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(identity) = self.certs.lock().get(&key) {
            return Ok(identity.clone());
        }
        let (dns, ips) = match key.parse::<IpAddr>() {
            Ok(ip) => (Vec::new(), vec![ip]),
            Err(_) => (vec![key.clone()], Vec::new()),
        };
        let issued: IssuedCertificate = self
            .ca
            .issue_server(&key, &dns, &ips)
            .map_err(|e| Error::network(format!("MITM leaf certificate: {e}")))?;
        let mut cache = self.certs.lock();
        if cache.len() >= MAX_CERT_CACHE {
            cache.clear();
        }
        cache.insert(key, issued.identity.clone());
        Ok(issued.identity)
    }

    fn handle(&self, accepted: Accepted) -> std::result::Result<(), String> {
        let Accepted {
            mut stream,
            slot,
            peer: _,
        } = accepted;
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let head = read_head(&mut stream, MAX_HEAD)?
            .ok_or_else(|| "connection closed before request".to_string())?;
        let (method, target, _version, headers) = parse_request_head(&head)?;
        if method.as_str() != "CONNECT" {
            let _ = write_simple_response(
                &mut stream,
                StatusCode::METHOD_NOT_ALLOWED,
                "MITM inbound expects HTTP CONNECT",
            );
            return Ok(());
        }
        let user = match self.auth.authenticate_http(&headers) {
            Ok(user) => user,
            Err(_) => {
                let _ = write_simple_response(
                    &mut stream,
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "Proxy authentication required",
                );
                return Ok(());
            }
        };
        let Some((host, port)) = parse_authority(target) else {
            let _ = write_simple_response(
                &mut stream,
                StatusCode::BAD_REQUEST,
                "Invalid CONNECT target",
            );
            return Ok(());
        };
        if self
            .allowed_hosts
            .as_ref()
            .is_some_and(|list| !list.contains(&host))
        {
            let _ = write_simple_response(
                &mut stream,
                StatusCode::FORBIDDEN,
                "Host outside inspection scope",
            );
            return Ok(());
        }
        if !matches_authority(&headers, &host, port)
            || headers.contains_key("transfer-encoding")
            || headers.contains_key("content-length")
        {
            let _ = write_simple_response(
                &mut stream,
                StatusCode::BAD_REQUEST,
                "Invalid CONNECT headers",
            );
            return Ok(());
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("failed to answer CONNECT: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let identity = self.identity_for(&host).map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::new(ServerConfig {
            identity,
            alpn: vec![b"http/1.1".to_vec()],
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            session_ticket_key: None,
            client_auth: None,
        });
        let raw = Arc::new(stream);
        let tls = acceptor
            .accept(raw.clone(), raw.clone())
            .map_err(|e| format!("client TLS handshake failed: {e}"))?;
        // The completed handshake also covers fragmented ClientHello records.
        if let Some(sni) = tls.server_name()
            && canonical_host(sni).as_deref() != Some(host.as_str())
        {
            return Err("CONNECT and TLS host differ".into());
        }
        let mut decrypted = BufReader::new(ClientTlsStream::new(tls, raw));
        let ctx = MitmContext {
            core: self,
            host,
            port,
            user,
            _slot: Some(slot),
        };
        ctx.serve(&mut decrypted).map_err(|e| e.to_string())
    }
}

struct MitmContext<'a> {
    core: &'a MitmCore,
    host: String,
    port: u16,
    user: Option<String>,
    _slot: Option<Slot>,
}

type UpstreamTls = courierust::courierust_tls::TlsStream<DuplexIo, DuplexIo>;

struct UpstreamConn {
    cancel: CancellationToken,
    tls: UpstreamTls,
    app: Arc<std::sync::Mutex<forward::MemDuplex>>,
    relay: Option<std::thread::JoinHandle<()>>,
}

impl UpstreamConn {
    fn shutdown(&mut self) {
        self.cancel.cancel();
        if let Ok(guard) = self.app.lock() {
            let _ = SyncStream::shutdown(&*guard, Shutdown::Both);
        }
        if let Some(handle) = self.relay.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for UpstreamConn {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct TlsWriter<'a> {
    tls: &'a mut UpstreamTls,
}

impl Write for TlsWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CWrite::write(&mut *self.tls, buf).map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        CWrite::flush(&mut *self.tls).map_err(|e| std::io::Error::other(e.to_string()))
    }
}

fn read_line_limited<R: BufRead>(reader: &mut R, line: &mut Vec<u8>, limit: usize) -> Result<()> {
    line.clear();
    let n = reader
        .take(limit as u64 + 1)
        .read_until(b'\n', line)
        .map_err(|e| Error::network(format!("stream line read failed: {e}")))?;
    if n == 0 {
        return Err(Error::protocol("unexpected EOF in streamed framing"));
    }
    if line.len() > limit || !line.ends_with(b"\r\n") {
        return Err(Error::protocol("streamed framing line exceeds limit"));
    }
    Ok(())
}

/// Stream the decoded payload with regenerated framing and no trailers.
fn copy_chunked_framed<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
) -> Result<u64> {
    let mut line = Vec::new();
    let mut total = 0u64;
    loop {
        read_line_limited(reader, &mut line, 8 * 1024)?;
        let text = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| Error::protocol("invalid chunk size line"))?;
        let size_text = text.split(';').next().unwrap_or_default();
        if text.contains(char::is_control) || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::protocol("invalid chunk size line"));
        }
        let size = u64::from_str_radix(size_text, 16)
            .map_err(|_| Error::protocol("invalid chunk size"))?;
        if size == 0 {
            // Consume trailers locally. Never forward late framing or routing fields.
            let mut remaining = MAX_HEAD;
            loop {
                read_line_limited(reader, &mut line, remaining.min(8192))?;
                remaining -= line.len();
                if line == b"\r\n" {
                    writer.write_all(b"0\r\n\r\n")?;
                    return Ok(total);
                }
                if !line.contains(&b':') || line[..line.len() - 2].contains(&b'\r') {
                    return Err(Error::protocol("invalid chunk trailer"));
                }
            }
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| Error::protocol("chunked body size overflow"))?;
        if total > limit {
            return Err(Error::protocol("chunked body exceeds limit"));
        }
        write!(writer, "{size:x}\r\n")?;
        let mut remaining = size;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = reader
                .read(&mut buf[..want])
                .map_err(|e| Error::network(format!("chunk data read failed: {e}")))?;
            if n == 0 {
                return Err(Error::protocol("truncated chunk data"));
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| Error::network(format!("chunk data write failed: {e}")))?;
            remaining -= n as u64;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| Error::network(format!("chunk terminator read failed: {e}")))?;
        if crlf != *b"\r\n" {
            return Err(Error::protocol("missing CRLF after chunk"));
        }
        writer
            .write_all(&crlf)
            .map_err(|e| Error::network(format!("chunk terminator write failed: {e}")))?;
    }
}

fn copy_exact<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    remaining: u64,
    limit: u64,
) -> Result<u64> {
    if remaining > limit {
        return Err(Error::protocol("message body exceeds streaming limit"));
    }
    let total = remaining;
    let mut remaining = remaining;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| Error::network(format!("body read failed: {e}")))?;
        if n == 0 {
            return Err(Error::protocol("truncated message body"));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| Error::network(format!("body write failed: {e}")))?;
        remaining -= n as u64;
    }
    Ok(total)
}

fn copy_to_eof<R: Read, W: Write>(reader: &mut R, writer: &mut W, limit: u64) -> Result<u64> {
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| Error::network(format!("body read failed: {e}")))?;
        if n == 0 {
            return Ok(total);
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| Error::protocol("body size overflow"))?;
        if total > limit {
            return Err(Error::protocol("message body exceeds streaming limit"));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| Error::network(format!("body write failed: {e}")))?;
    }
}

fn read_response_head_stream<R: BufRead>(
    reader: &mut R,
) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = reader
            .take((MAX_HEAD - head.len()) as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::network(format!("upstream response head read failed: {e}")))?;
        if n == 0 {
            return Err(Error::network("truncated upstream response head"));
        }
        if head.len().saturating_add(line.len()) > MAX_HEAD {
            return Err(Error::protocol("upstream response head exceeds limit"));
        }
        head.extend_from_slice(&line);
        if !line.ends_with(b"\r\n") {
            return Err(Error::protocol("invalid upstream line ending"));
        }
        if line == b"\r\n" {
            break;
        }
    }
    forward::parse_response_head(&head)
}

impl MitmContext<'_> {
    fn serve<S: Read + Write>(mut self, stream: &mut BufReader<S>) -> Result<()> {
        let _slot = self._slot.take();
        loop {
            let Some(head) = read_decrypted_head(stream, MAX_HEAD)? else {
                return Ok(());
            };
            let (method, target, version, mut headers) = match parse_request_head(&head) {
                Ok(parsed) => parsed,
                Err(error) => {
                    let _ = write_response_simple(
                        stream.get_mut(),
                        StatusCode::BAD_REQUEST,
                        "Bad Request",
                        &error,
                    );
                    return Ok(());
                }
            };
            if !matches_authority(&headers, &self.host, self.port)
                || method.as_str() == "CONNECT"
                || !target_in_scope(target, &self.host, self.port)
            {
                let _ = write_response_simple(
                    stream.get_mut(),
                    StatusCode::BAD_REQUEST,
                    "Bad Request",
                    "Host or request target differs from CONNECT",
                );
                return Ok(());
            }
            let framing = match h1::body_length(&headers, Some(&method), None) {
                Ok(h1::BodyLen::None) => forward::StreamRequestFraming::None {
                    had_content_length: headers.contains_key("content-length"),
                },
                Ok(h1::BodyLen::Length(length)) => {
                    let length = u64::try_from(length).unwrap_or(u64::MAX);
                    if length > MAX_STREAM_BODY {
                        let _ = write_response_simple(
                            stream.get_mut(),
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "Payload Too Large",
                            "request body exceeds limit",
                        );
                        return Ok(());
                    }
                    forward::StreamRequestFraming::Length(length)
                }
                Ok(h1::BodyLen::Chunked) => forward::StreamRequestFraming::Chunked,
                Err(error) => {
                    let _ = write_response_simple(
                        stream.get_mut(),
                        StatusCode::BAD_REQUEST,
                        "Bad Request",
                        &error.to_string(),
                    );
                    return Ok(());
                }
            };
            let expect_continue = headers.contains_key("expect");
            if expect_continue
                && (headers.get_all("expect").count() != 1
                    || version != Version::HTTP_11
                    || !headers
                        .get("expect")
                        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue")))
            {
                let _ = write_response_simple(
                    stream.get_mut(),
                    StatusCode::EXPECTATION_FAILED,
                    "Expectation Failed",
                    "Unsupported expectation",
                );
                return Ok(());
            }
            let keep_alive = h1::keep_alive_requested(version, &headers);
            let mut exchange = policy::Exchange::new(&self, &method, origin_form(target));
            if exchange.handled(stream.get_mut(), &mut headers, None)? {
                return Ok(());
            }
            let request_head = forward::build_streaming_request_head(
                &method,
                &exchange.path,
                &headers,
                &self.host,
                self.port,
                framing,
            );
            if request_head.len() > MAX_HEAD {
                write_response_simple(
                    stream.get_mut(),
                    StatusCode::BAD_REQUEST,
                    "Bad Request",
                    "Forwarded request head exceeds limit",
                )?;
                return Ok(());
            }
            let mut upstream = match self.open_upstream() {
                Ok(upstream) => upstream,
                Err(error) => {
                    tracing::debug!(target: "corduit::mitm", %error, "upstream request failed");
                    let _ = write_response_simple(
                        stream.get_mut(),
                        StatusCode::BAD_GATEWAY,
                        "Bad Gateway",
                        "Upstream connection failed",
                    );
                    return Ok(());
                }
            };
            if let Err(error) = CWrite::write_all(&mut upstream.tls, &request_head)
                .and_then(|()| CWrite::flush(&mut upstream.tls))
            {
                return Err(Error::network(format!(
                    "upstream TLS write failed: {error}"
                )));
            }
            if expect_continue
                && !matches!(
                    framing,
                    forward::StreamRequestFraming::None { .. }
                        | forward::StreamRequestFraming::Length(0)
                )
            {
                stream
                    .get_mut()
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                stream.get_mut().flush()?;
            }
            let _request_bytes = {
                let mut writer = TlsWriter {
                    tls: &mut upstream.tls,
                };
                let copied = match framing {
                    forward::StreamRequestFraming::None { .. } => Ok(0),
                    forward::StreamRequestFraming::Length(length) => {
                        copy_exact(stream, &mut writer, length, MAX_STREAM_BODY)
                    }
                    forward::StreamRequestFraming::Chunked => {
                        copy_chunked_framed(stream, &mut writer, MAX_STREAM_BODY)
                    }
                };
                copied.and_then(|bytes| {
                    writer
                        .flush()
                        .map_err(|e| Error::network(format!("upstream TLS flush failed: {e}")))?;
                    Ok(bytes)
                })?
            };
            if let Err(error) = CWrite::flush(&mut upstream.tls) {
                return Err(Error::network(format!(
                    "upstream TLS flush failed: {error}"
                )));
            }
            // Signal end-of-request on the in-memory duplex transport.
            if let Ok(guard) = upstream.app.lock() {
                let _ = SyncStream::shutdown(&*guard, Shutdown::Write);
            }
            let close = self.stream_response(
                stream.get_mut(),
                &mut upstream.tls,
                method == Method::HEAD,
                keep_alive,
                &mut exchange,
            )?;
            drop(upstream);
            if close {
                return Ok(());
            }
        }
    }

    fn stream_response<S: Write>(
        &self,
        client: &mut S,
        tls: &mut UpstreamTls,
        is_head: bool,
        request_keep_alive: bool,
        exchange: &mut policy::Exchange<'_>,
    ) -> Result<bool> {
        let mut reader = BufReader::with_capacity(16 * 1024, UpstreamReader { tls });
        let mut informational = 0;
        loop {
            let (status, headers, chunked, content_length) =
                read_response_head_stream(&mut reader)?;
            if status.is_informational() {
                informational += 1;
                if informational > 16 {
                    return Err(Error::protocol("Too many informational responses"));
                }
                if status == StatusCode::SWITCHING_PROTOCOLS {
                    return Err(Error::protocol(
                        "MITM does not support protocol upgrade responses",
                    ));
                }
                // Do not publish early hints before the final policy decision.
                if exchange.active() {
                    continue;
                }
                let connection_named = forward::connection_tokens(&headers);
                let mut out_headers = HeaderMap::new();
                for (name, value) in headers.iter() {
                    let lower = name.as_str().to_ascii_lowercase();
                    if forward::is_hop_by_hop(&lower)
                        || connection_named.contains(&lower)
                        || lower == "content-length"
                        || lower == "transfer-encoding"
                    {
                        continue;
                    }
                    out_headers.append(name.clone(), value.clone());
                }
                out_headers.insert(
                    HeaderName::from_static("connection"),
                    HeaderValue::from_static(if request_keep_alive {
                        "keep-alive"
                    } else {
                        "close"
                    }),
                );
                let mut head_bytes = Vec::new();
                h1::write_response_head(&mut head_bytes, status, Version::HTTP_11, &out_headers)
                    .map_err(|e| Error::protocol(format!("response serialize: {e}")))?;
                client
                    .write_all(&head_bytes)
                    .and_then(|()| client.flush())
                    .map_err(|e| {
                        Error::network(format!("decrypted informational write failed: {e}"))
                    })?;
                continue;
            }
            let no_body =
                is_head || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED;
            let connection_named = forward::connection_tokens(&headers);
            let upstream_close = connection_named.contains("close");
            let close_delimited = !no_body && !chunked && content_length.is_none();
            if !no_body
                && !chunked
                && let Some(length) = content_length
                && length > MAX_STREAM_BODY
            {
                return Err(Error::protocol("response body exceeds streaming limit"));
            }
            let close = !request_keep_alive || upstream_close || close_delimited;
            let mut out_headers = HeaderMap::new();
            for (name, value) in headers.iter() {
                let lower = name.as_str().to_ascii_lowercase();
                if forward::is_hop_by_hop(&lower)
                    || connection_named.contains(&lower)
                    || lower == "content-length"
                    || lower == "transfer-encoding"
                {
                    continue;
                }
                out_headers.append(name.clone(), value.clone());
            }
            if exchange.handled(client, &mut out_headers, Some(status))? {
                return Ok(true);
            }
            if no_body {
                if status != StatusCode::NO_CONTENT
                    && let Some(length) = content_length
                {
                    out_headers.insert(
                        HeaderName::from_static("content-length"),
                        HeaderValue::from_bytes(length.to_string().as_bytes())
                            .map_err(|e| Error::protocol(format!("response header: {e}")))?,
                    );
                }
            } else if chunked {
                out_headers.insert(
                    HeaderName::from_static("transfer-encoding"),
                    HeaderValue::from_static("chunked"),
                );
            } else if let Some(length) = content_length {
                out_headers.insert(
                    HeaderName::from_static("content-length"),
                    HeaderValue::from_bytes(length.to_string().as_bytes())
                        .map_err(|e| Error::protocol(format!("response header: {e}")))?,
                );
            }
            out_headers.insert(
                HeaderName::from_static("connection"),
                HeaderValue::from_static(if close { "close" } else { "keep-alive" }),
            );
            let mut head_bytes = Vec::new();
            h1::write_response_head(&mut head_bytes, status, Version::HTTP_11, &out_headers)
                .map_err(|e| Error::protocol(format!("response serialize: {e}")))?;
            if head_bytes.len() > MAX_HEAD {
                write_response_simple(
                    client,
                    StatusCode::BAD_GATEWAY,
                    "Bad Gateway",
                    "Forwarded response head exceeds limit",
                )?;
                return Ok(true);
            }
            client
                .write_all(&head_bytes)
                .and_then(|()| client.flush())
                .map_err(|e| {
                    Error::network(format!("decrypted response head write failed: {e}"))
                })?;
            let body_bytes = if no_body {
                0
            } else if chunked {
                copy_chunked_framed(&mut reader, client, MAX_STREAM_BODY)?
            } else if let Some(length) = content_length {
                copy_exact(&mut reader, client, length, MAX_STREAM_BODY)?
            } else {
                copy_to_eof(&mut reader, client, MAX_STREAM_BODY)?
            };
            client
                .flush()
                .map_err(|e| Error::network(format!("decrypted response flush failed: {e}")))?;
            tracing::debug!(
                target: "corduit::mitm",
                status = status.as_u16(),
                bytes = body_bytes,
                "decrypted HTTPS response"
            );
            return Ok(close);
        }
    }

    fn open_upstream(&self) -> Result<UpstreamConn> {
        let host = &self.host;
        let port = self.port;
        let target_ip = host.parse::<IpAddr>().ok();
        let outbound_tag = self
            .core
            .router
            .route(&RouteRequest {
                domain: target_ip.is_none().then_some(host.as_str()),
                dst_ip: target_ip,
                dst_port: Some(port),
                inbound: InboundContext {
                    name: Some(&self.core.tag),
                    inbound_type: Some("TLS-MITM"),
                    user: self.user.as_deref(),
                    port: Some(self.core.listen_port),
                },
                ..RouteRequest::default()
            })
            .outbound;
        let outbound = self
            .core
            .outbound_manager
            .get_proxy(&outbound_tag)
            .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;
        let target = match target_ip {
            Some(ip) => TargetAddr::Ip((ip, port).into()),
            None => TargetAddr::Domain(host.clone(), port),
        };
        let (app, relay_side) = forward::mem_duplex(256 * 1024);
        let app = Arc::new(std::sync::Mutex::new(app));
        let tracker = self.core.outbound_manager.connection_tracker();
        let tracked = tracker.track(TrackedConnection::new_with_ip(
            self.core.tag.clone(),
            outbound_tag,
            host.clone(),
            target_ip.map(|ip| ip.to_string()),
            port,
            "HTTPS".into(),
            "tcp".into(),
            "TLS-MITM".into(),
            target.to_string(),
        ));
        let cancel = tracked.cancellation_token();
        let handle = ConnectionHandle::new(tracker, tracked.clone());
        let relay_thread = std::thread::Builder::new()
            .name("corduit-mitm-upstream".into())
            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
            .spawn(move || {
                let _handle = handle;
                if let Err(error) = outbound.relay_tcp_with_connection(
                    Box::new(relay_side) as BoxStream,
                    target,
                    Some(tracked),
                ) {
                    tracing::debug!(target: "corduit::mitm", %error, "MITM upstream relay ended");
                }
            })
            .map_err(|e| Error::network(format!("MITM upstream thread: {e}")))?;

        let mut roots = crate::common::roots::system_root_store().clone();
        for root in &self.core.upstream_roots {
            roots.add_der(root.clone());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let connector = TlsConnector::new(TlsClientConfig {
            roots,
            verify: true,
            alpn: vec![b"http/1.1".to_vec()],
            now,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            identity: None,
            profile: None,
        });
        let io = DuplexIo(app.clone());
        match connector.connect(host, io.clone(), io) {
            Ok(tls) => Ok(UpstreamConn {
                cancel,
                tls,
                app,
                relay: Some(relay_thread),
            }),
            Err(e) => {
                cancel.cancel();
                if let Ok(guard) = app.lock() {
                    let _ = SyncStream::shutdown(&*guard, Shutdown::Both);
                }
                let _ = relay_thread.join();
                Err(Error::network(format!(
                    "upstream TLS handshake failed: {e}"
                )))
            }
        }
    }
}

struct DuplexIo(Arc<std::sync::Mutex<forward::MemDuplex>>);

impl Clone for DuplexIo {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl CRead for DuplexIo {
    fn read(&mut self, buf: &mut [u8]) -> std::result::Result<usize, CError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| CError::with_message(CErrorKind::Other, "duplex lock poisoned"))?;
            match guard.read(buf) {
                Ok(0) => return Err(CError::eof()),
                Ok(n) => return Ok(n),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    drop(guard);
                    if Instant::now() >= deadline {
                        return Err(CError::with_message(
                            CErrorKind::Other,
                            "upstream TLS read timed out",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(CError::with_message(CErrorKind::Other, e.to_string())),
            }
        }
    }
}

impl CWrite for DuplexIo {
    fn write(&mut self, buf: &[u8]) -> std::result::Result<usize, CError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| CError::with_message(CErrorKind::Other, "duplex lock poisoned"))?;
            match guard.write(buf) {
                Ok(n) => return Ok(n),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    drop(guard);
                    if Instant::now() >= deadline {
                        return Err(CError::with_message(
                            CErrorKind::Other,
                            "upstream TLS write timed out",
                        ));
                    }
                    continue;
                }
                Err(e) => return Err(CError::with_message(CErrorKind::Other, e.to_string())),
            }
        }
    }
    fn flush(&mut self) -> std::result::Result<(), CError> {
        Ok(())
    }
}

struct UpstreamReader<'a, R: CRead, W: CWrite> {
    tls: &'a mut courierust::courierust_tls::TlsStream<R, W>,
}

impl<R: CRead, W: CWrite> Read for UpstreamReader<'_, R, W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match CRead::read(&mut *self.tls, buf) {
                Ok(0) => return Ok(0),
                Ok(n) => return Ok(n),
                Err(e) if matches!(e.kind, CErrorKind::Timeout | CErrorKind::WouldBlock) => {
                    continue;
                }
                Err(e) if matches!(e.kind, CErrorKind::UnexpectedEof) => return Ok(0),
                Err(e) => return Err(std::io::Error::other(e.to_string())),
            }
        }
    }
}

fn read_head<R: Read>(
    stream: &mut R,
    limit: usize,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return if head.is_empty() {
                    Ok(None)
                } else {
                    Err("truncated request head".into())
                };
            }
            Ok(_) => head.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
        if head.len() > limit {
            return Err("request head exceeds limit".into());
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(Some(head));
        }
    }
}

fn read_decrypted_head<R: BufRead>(stream: &mut R, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::with_capacity(512);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = stream
            .take((limit - head.len()) as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::network(format!("decrypted request read failed: {e}")))?;
        if n == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            return Err(Error::protocol("truncated decrypted request head"));
        }
        if !line.ends_with(b"\r\n") {
            return Err(Error::protocol("invalid request line ending"));
        }
        head.extend_from_slice(&line);
        if head.len() > limit {
            return Err(Error::protocol("decrypted request head exceeds limit"));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(Some(head));
        }
    }
}

fn parse_request_head(
    head: &[u8],
) -> std::result::Result<(Method, &str, Version, HeaderMap), String> {
    let text =
        std::str::from_utf8(head).map_err(|_| "request head is not valid ASCII".to_string())?;
    if !text.ends_with("\r\n\r\n") || text.split("\r\n").any(|s| s.contains(['\r', '\n'])) {
        return Err("invalid request line ending".into());
    }
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "empty request".to_string())?
        .trim_end_matches('\r');
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty()
        || target.is_empty()
        || !target.bytes().all(|b| b.is_ascii_graphic())
        || parts.next().is_some()
    {
        return Err("malformed request line".to_string());
    }
    let version = match version {
        "HTTP/1.1" => Version::HTTP_11,
        "HTTP/1.0" => Version::HTTP_10,
        other => return Err(format!("unsupported HTTP version '{other}'")),
    };
    let method =
        Method::from_bytes(method.as_bytes()).map_err(|_| "invalid HTTP method".to_string())?;
    let mut headers = HeaderMap::new();
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err("malformed header".to_string());
        };
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| "invalid header name".to_string())?;
        let value = HeaderValue::from_bytes(value.trim_matches([' ', '\t']).as_bytes())
            .map_err(|_| "invalid header value".to_string())?;
        if matches!(
            name.as_str(),
            "host" | "content-length" | "transfer-encoding" | "proxy-authorization" | "connection"
        ) && headers.contains_key(name.as_str())
        {
            return Err("ambiguous request headers".into());
        }
        headers.append(name, value);
    }
    if let Some(te) = headers.get("transfer-encoding")
        && (headers.contains_key("content-length")
            || !te.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Err("ambiguous request framing".into());
    }
    Ok((method, target, version, headers))
}

fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let (host, port) = authority.rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host = if let Some(ip) = host.strip_prefix('[') {
        ip.strip_suffix(']')?
            .parse::<std::net::Ipv6Addr>()
            .ok()?
            .to_string()
    } else {
        if host.contains(':') {
            return None;
        }
        canonical_host(host)?
    };
    let port: u16 = port.parse().ok()?;
    (port != 0).then_some((host, port))
}

fn matches_authority(headers: &HeaderMap, host: &str, port: u16) -> bool {
    let Some(value) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let authority = parse_authority(value).or_else(|| parse_authority(&format!("{value}:443")));
    authority.is_some_and(|(h, p)| h == host && p == port)
}

fn target_in_scope(target: &str, host: &str, port: u16) -> bool {
    if target.contains(['#', '\\']) {
        return false;
    }
    if target.starts_with('/') || target == "*" {
        return true;
    }
    let Some(rest) = target.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    parse_authority(authority)
        .or_else(|| parse_authority(&format!("{authority}:443")))
        .is_some_and(|(h, p)| h == host && p == port)
}

fn origin_form(target: &str) -> String {
    let Some(rest) = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
    else {
        return target.to_string();
    };
    let path = match rest.find(['/', '?']) {
        Some(index) => &rest[index..],
        None => "",
    };
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    }
}

fn write_simple_response(
    stream: &mut TcpStream,
    status: StatusCode,
    message: &str,
) -> std::io::Result<()> {
    let body = message.as_bytes();
    let headers = simple_headers(body.len(), false)?;
    let mut out = Vec::new();
    h1::write_response_head(&mut out, status, Version::HTTP_11, &headers)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    out.extend_from_slice(body);
    stream.write_all(&out)?;
    stream.flush()
}

fn write_response_simple<R: Write>(
    stream: &mut R,
    status: StatusCode,
    _reason: &str,
    message: &str,
) -> Result<()> {
    let body = message.as_bytes();
    let headers = simple_headers(body.len(), false).map_err(|e| Error::network(e.to_string()))?;
    let mut out = Vec::new();
    h1::write_response_head(&mut out, status, Version::HTTP_11, &headers)
        .map_err(|e| Error::network(e.to_string()))?;
    out.extend_from_slice(body);
    stream
        .write_all(&out)
        .and_then(|()| stream.flush())
        .map_err(|e| Error::network(format!("MITM response write failed: {e}")))
}

fn simple_headers(body_len: usize, keep_alive: bool) -> std::io::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        HeaderName::from_static("content-length"),
        HeaderValue::from_bytes(body_len.to_string().as_bytes())
            .map_err(|e| std::io::Error::other(e.to_string()))?,
    );
    headers.insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_static(if keep_alive { "keep-alive" } else { "close" }),
    );
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Corduit;
    use crate::engine::config::{
        Config, InboundType, OutboundConfig, OutboundType, RuleConfig, RuleType,
    };
    use crate::protocol::cert::{CertificateAuthority, IssuedCertificate};
    use crate::protocol::tls::{ClientConfig as EngineTlsConfig, TlsConnector as EngineConnector};
    use std::net::TcpListener;

    #[test]
    fn authority_and_head_parsing() {
        assert_eq!(
            parse_authority("example.com:443"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443"),
            Some(("2001:db8::1".into(), 8443))
        );
        assert!(parse_authority("example.com").is_none());
        assert!(parse_authority("example.com:0").is_none());
        assert_eq!(origin_form("https://example.com/a?b=1"), "/a?b=1");
        assert_eq!(origin_form("https://example.com"), "/");
        assert_eq!(origin_form("/local"), "/local");
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let (method, target, version, headers) = parse_request_head(head).unwrap();
        assert_eq!(method.as_str(), "CONNECT");
        assert_eq!(target, "example.com:443");
        assert_eq!(version, Version::HTTP_11);
        assert_eq!(headers.get("host").unwrap().as_bytes(), b"example.com:443");
        assert!(parse_request_head(b"BAD\r\n\r\n").is_err());
        assert!(parse_request_head(b"GET / HTTP/9.9\r\n\r\n").is_err());
    }

    #[test]
    fn scoped_authorities_and_unambiguous_framing() {
        for bad in [
            "user@host:443",
            "host/path:443",
            "[example.org]:443",
            "::1:443",
            "host:+443",
        ] {
            assert!(parse_authority(bad).is_none(), "{bad}");
        }
        assert!(target_in_scope(
            "https://EXAMPLE.org./a?q=1",
            "example.org",
            443
        ));
        for bad in [
            "http://example.org/",
            "https://other.org/",
            "https://example.org:80/",
            "/foo#bar",
        ] {
            assert!(!target_in_scope(bad, "example.org", 443));
        }
        for bad in [
            "Host: b",
            "Content-Length: 1\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: gzip",
            "Host : a",
            "Connection: a\r\nConnection: b",
        ] {
            assert!(
                parse_request_head(
                    format!("POST / HTTP/1.1\r\nHost: a\r\n{bad}\r\n\r\n").as_bytes()
                )
                .is_err()
            );
        }
        let mut huge = &[b'a'; 8192][..];
        assert!(read_decrypted_head(&mut huge, 100).is_err());
        assert_eq!(huge.len(), 8192 - 101);
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("ca.key");
        write_private_file(&key, b"existing").unwrap();
        assert!(write_private_file(&key, b"overwrite").is_err());
        assert_eq!(std::fs::read(&key).unwrap(), b"existing");
        let other = dir.path().join("new.key");
        assert!(persist_authority(&key, &other, b"cert", b"new key").is_err());
        assert!(!other.exists());
        assert_eq!(std::fs::read(key).unwrap(), b"existing");
    }

    #[test]
    fn chunked_body_normalizes_extensions_and_enforces_limits() {
        let mut reader = &b"01;ok=1\r\nx\r\n0\r\nExtra: y\r\n\r\n"[..];
        let mut out = Vec::new();
        assert_eq!(copy_chunked_framed(&mut reader, &mut out, 1).unwrap(), 1);
        assert_eq!(out, b"1\r\nx\r\n0\r\n\r\n");
        let input = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let mut reader = BufReader::new(&input[..]);
        let mut out = Vec::new();
        assert_eq!(copy_chunked_framed(&mut reader, &mut out, 1024).unwrap(), 9);
        assert_eq!(out, input);
        let mut reader = BufReader::new(&b"a\r\nshort"[..]);
        let mut out = Vec::new();
        assert!(copy_chunked_framed(&mut reader, &mut out, 1024).is_err());
        let mut reader = BufReader::new(&b"10\r\n0123456789abcdef\r\n0\r\n\r\n"[..]);
        let mut out = Vec::new();
        assert!(copy_chunked_framed(&mut reader, &mut out, 8).is_err());
    }

    #[test]
    fn terminates_client_tls_decrypts_and_reencrypts_upstream() {
        roundtrip(false);
    }

    #[test]
    fn wasm_rewrites_request_and_response_inside_verified_tls() {
        roundtrip(true);
    }

    fn roundtrip(with_policy: bool) {
        let (ca, key_der) = CertificateAuthority::generate_with_key("MITM Test CA").unwrap();
        let (origin_ca, _) = CertificateAuthority::generate_with_key("Origin Test CA").unwrap();
        let origin_cert: IssuedCertificate = origin_ca
            .issue_server("localhost", &["localhost".into()], &[])
            .unwrap();
        let origin_identity = origin_cert.identity.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_thread = std::thread::spawn(move || {
            let (tcp, _) = origin_listener.accept().unwrap();
            let acceptor = courierust::courierust_tls::TlsAcceptor::new(
                courierust::courierust_tls::ServerConfig {
                    identity: origin_identity,
                    alpn: vec![b"http/1.1".to_vec()],
                    min_version: courierust::courierust_tls::TlsVersion::Tls12,
                    max_version: courierust::courierust_tls::TlsVersion::Tls13,
                    session_ticket_key: None,
                    client_auth: None,
                },
            );
            let raw = Arc::new(tcp);
            let tls = acceptor.accept(raw.clone(), raw.clone()).unwrap();
            let mut stream = ClientTlsStream::new(tls, raw);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&request);
            if with_policy {
                assert!(text.starts_with("GET /revised?q=1 HTTP/1.1\r\n"));
                assert!(
                    text.to_ascii_lowercase()
                        .contains("user-agent: local-check\r\n")
                );
            } else {
                assert!(text.starts_with("GET /hello?q=1 HTTP/1.1\r\n"));
            }
            assert!(text.to_ascii_lowercase().contains("host: localhost"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: local-origin\r\nContent-Length: 15\r\nConnection: close\r\n\r\nsecret-response",
                )
                .unwrap();
            stream.flush().unwrap();
        });
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = probe.local_addr().unwrap().port();
        drop(probe);
        let mut options = HashMap::new();
        options.insert(
            "upstream-ca-cert".into(),
            nextjson::Value::String(origin_ca.certificate_pem()),
        );
        options.insert(
            "allowed-hosts".into(),
            nextjson::Value::Array(vec![nextjson::Value::String("localhost".into())]),
        );
        options.insert(
            "ca-cert".to_string(),
            nextjson::Value::String(ca.certificate_pem()),
        );
        options.insert(
            "ca-key".to_string(),
            nextjson::Value::String(crate::protocol::cert::pkcs8_pem(&key_der)),
        );
        let config = Config {
            inbounds: vec![InboundConfig {
                inbound_type: InboundType::Mitm,
                tag: "inspection".into(),
                listen: "127.0.0.1".into(),
                port: proxy_port,
                options,
            }],
            outbounds: vec![OutboundConfig {
                outbound_type: OutboundType::Direct,
                tag: "DIRECT".into(),
                server: None,
                port: None,
                options: Default::default(),
            }],
            rules: vec![RuleConfig {
                rule_type: RuleType::Match,
                payload: String::new(),
                outbound: "DIRECT".into(),
                process_name: None,
                no_resolve: false,
                rules: Vec::new(),
            }],
            ..Config::default()
        };
        let mut restricted = config.clone();
        restricted.inbounds[0].options.remove("upstream-ca-cert");
        assert!(
            load_authority(&restricted.inbounds[0])
                .unwrap()
                .1
                .is_empty()
        );
        restricted.inbounds[0].listen = "0.0.0.0".into();
        assert!(restricted.validate().is_err());
        let engine = Corduit::new(config).unwrap();
        if with_policy {
            let wasm = policy::tests::fixture(
                r#"{"action":"forward","path":"/revised","headers":{"user-agent":"local-check"}}"#,
                r#"{"action":"forward","headers":{"server":null,"cache-control":"no-store"}}"#,
            );
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install("inspection", "localhost", origin_addr.port(), &wasm)
                .unwrap();
        }
        engine.start().unwrap();
        let mut denied = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        denied
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        denied
            .write_all(b"CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n")
            .unwrap();
        assert!(
            read_head(&mut denied, MAX_HEAD)
                .unwrap()
                .unwrap()
                .starts_with(b"HTTP/1.1 403")
        );
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .write_all(
                format!(
                    "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
                    origin_addr.port(),
                    origin_addr.port()
                )
                .as_bytes(),
            )
            .unwrap();
        client.flush().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            client.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
        let mut connector = EngineConnector::new(EngineTlsConfig {
            server_name: Some("localhost".into()),
            alpn: vec!["http/1.1".into()],
            skip_cert_verify: false,
            enable_sni: true,
        })
        .unwrap();
        connector.trust_fixture(ca.certificate_der());
        let mut tls = connector.connect(client, "localhost").unwrap();
        tls.write_all(
            format!(
                "GET /hello?q=1 HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n\r\n",
                origin_addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        tls.flush().unwrap();
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => response.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => panic!("client read failed: {e}"),
            }
        }
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200"), "got: {response:?}");
        assert!(response.ends_with("secret-response"), "got: {response:?}");
        assert_eq!(response.contains("local-origin"), !with_policy);
        assert_eq!(
            response
                .to_ascii_lowercase()
                .contains("cache-control: no-store\r\n"),
            with_policy
        );
        origin_thread.join().unwrap();
        engine.stop().unwrap();
    }
}
