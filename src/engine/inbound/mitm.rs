//! Local TLS man-in-the-middle proxy inbound.
//!
//! Clients issue HTTP CONNECT; the inbound terminates TLS with a leaf
//! certificate signed by a local CA, decrypts HTTP/1.1 or opted-in HTTP/2, routes each
//! request through the rule engine and selected outbound, then re-encrypts to
//! the origin over verified TLS. Separately bound HTTP origins accept explicit
//! cleartext proxy requests. Request targets and headers stay out of logs.

mod body;
mod h2;
mod plain;
mod policy;
mod rewrite;
#[cfg(test)]
mod tun_tests;
pub(super) use plain::Cleartext;
pub use policy::MitmScripts;
pub use rewrite::{HttpModule, HttpModuleReport};

use crate::common::cancel::CancellationToken;
use crate::common::listener::{Accepted, ConnectionListener, Slot};
use crate::common::stream::{BoxStream, SyncStream};
use crate::engine::config::InboundConfig;
use crate::engine::config::inspection::{allowed_hosts, canonical_host, tls_host};
use crate::engine::connection_tracker::{ConnectionHandle, TrackedConnection};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::auth::InboundAuth;
use crate::engine::inbound::forward::{self, origin_form};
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
    core: TunInspection,
    server: Mutex<Option<ConnectionListener>>,
}

/// The SOCKS bridge and the inspection listener share a handle only for
/// the lifetime of one listener set. Reload never reuses an old authority.
#[derive(Clone, Default)]
pub(super) struct TunInspection(Arc<Mutex<Option<Arc<MitmCore>>>>);

pub(super) struct TunOrigin {
    core: Arc<MitmCore>,
    host: String,
    port: u16,
    offer_h2: bool,
}

impl TunInspection {
    pub(super) fn enabled(&self, port: u16) -> bool {
        self.0
            .lock()
            .as_ref()
            .is_some_and(|core| core.scripts.tcp_port(&core.tag, port))
    }

    pub(super) fn origin(
        &self,
        scope: &Cleartext,
        domain: Option<&str>,
        port: u16,
        observed: &crate::flow::sniff::Observation,
    ) -> Option<TunOrigin> {
        if observed.protocol != Some(crate::flow::ObservedProtocol::Https) {
            return None;
        }
        let host = canonical_host(observed.name.as_deref()?)?;
        let core = self.0.lock().clone()?;
        if domain.is_some_and(|name| canonical_host(name).as_deref() != Some(&host))
            || !scope.allows(&host)
            || core
                .allowed_hosts
                .as_ref()
                .is_some_and(|list| !list.contains(&host))
        {
            return None;
        }
        let offer_h2 = core.scripts.tcp_protocols(&core.tag, &host, port)? && observed.alpn.h2;
        if !offer_h2 && !observed.alpn.http11 {
            return None;
        }
        Some(TunOrigin {
            core,
            host,
            port,
            offer_h2,
        })
    }
}

impl TunOrigin {
    pub(super) fn serve(
        self,
        client: Accepted,
        request: RouteRequest<'_>,
        bridge: crate::flow::tun_bridge::TcpHint,
    ) -> Result<()> {
        let Self {
            core,
            host,
            port,
            offer_h2,
        } = self;
        let ctx = MitmContext {
            scripts: &core.scripts,
            router: &core.router,
            outbounds: &core.outbound_manager,
            tag: &core.tag,
            request,
            channel: Channel::TunTls(&core.upstream_roots),
            host,
            port,
            user: None,
            slot: client.slot,
        };
        core.serve_tls(client.stream, ctx, offer_h2, Some(bridge))
            .map_err(Error::network)
    }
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
        self.core.0.lock().take();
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
    pub(super) fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        auth: Arc<InboundAuth>,
        ready: Arc<parking_lot::RwLock<bool>>,
        scripts: Arc<MitmScripts>,
        core: TunInspection,
    ) -> Self {
        Self {
            scripts,
            config,
            router,
            outbound_manager,
            auth,
            ready,
            core,
            server: Mutex::new(None),
        }
    }

    #[allow(dead_code)]
    pub fn ca_certificate_pem(&self) -> Option<String> {
        self.core
            .0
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
        *self.core.0.lock() = Some(active);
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
            peer,
        } = accepted;
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let head = read_head(&mut stream, MAX_HEAD)?
            .ok_or_else(|| "connection closed before request".to_string())?;
        let (method, target, version, headers) = parse_request_head(&head)?;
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
        let tunnel = method == Method::CONNECT;
        let origin = if tunnel {
            parse_authority(target)
        } else {
            cleartext_target(target)
        };
        let Some((host, port)) = origin else {
            let _ =
                write_simple_response(&mut stream, StatusCode::BAD_REQUEST, "Invalid proxy target");
            return Ok(());
        };
        if self
            .allowed_hosts
            .as_ref()
            .is_some_and(|list| !list.contains(&host))
            || (host.contains('_')
                && (self.allowed_hosts.is_none()
                    || !self.scripts.bound_https(&self.tag, &host, port)))
        {
            let _ = write_simple_response(
                &mut stream,
                StatusCode::FORBIDDEN,
                "Host outside inspection scope",
            );
            return Ok(());
        }
        if !tunnel {
            let owner = self.router.tcp_identity(None, peer, &stream);
            let ctx = self.context(
                (peer, &owner),
                host,
                port,
                user,
                slot,
                Channel::Proxy(&self.auth),
            );
            let mut reader = BufReader::new(&stream);
            return ctx
                .serve(
                    &mut reader,
                    &stream,
                    Some((method, target, version, headers)),
                    None,
                )
                .map_err(|e| e.to_string());
        }
        if !matches_authority(&headers, &host, port, 443)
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
        if self.scripts.tunnel_only(&self.tag, &host, port) {
            // No certificate is issued and no client bytes are consumed here.
            // The original listener identity must survive outbound selection.
            drop(head);
            return super::http::relay_connect(
                Accepted { stream, slot, peer },
                &self.router,
                &self.outbound_manager,
                InboundContext {
                    name: Some(&self.tag),
                    inbound_type: Some("TLS-MITM"),
                    user: user.as_deref(),
                    port: Some(self.listen_port),
                },
                (host, port),
                headers,
                None,
            );
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .and_then(|()| stream.flush())
            .map_err(|e| format!("failed to answer CONNECT: {e}"))?;
        let owner = self.router.tcp_identity(None, peer, &stream);
        let ctx = self.context(
            (peer, &owner),
            host,
            port,
            user,
            slot,
            Channel::Tls(&self.upstream_roots),
        );
        let offer_h2 = self.scripts.offers_h2(&self.tag, &ctx.host, ctx.port);
        self.serve_tls(stream, ctx, offer_h2, None)
    }

    fn serve_tls(
        &self,
        stream: TcpStream,
        ctx: MitmContext<'_>,
        offer_h2: bool,
        bridge: Option<crate::flow::tun_bridge::TcpHint>,
    ) -> std::result::Result<(), String> {
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        let identity = self.identity_for(&ctx.host).map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::new(ServerConfig {
            identity,
            alpn: inspection_alpn(offer_h2),
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            session_ticket_key: None,
            client_auth: None,
        });
        let raw = Arc::new(stream);
        let Some(_watch) = ctx.slot.watch_socket(&raw) else {
            return Ok(());
        };
        let signal = super::http::h2::Signal::default();
        let tls = acceptor
            .accept(signal.reader(&raw), raw.clone())
            .map_err(|e| format!("client TLS handshake failed: {e}"))?;
        // The completed handshake also covers fragmented ClientHello records.
        if (ctx.tun_tls() || ctx.host.contains('_') || tls.server_name().is_some())
            && tls.server_name().and_then(tls_host).as_deref() != Some(ctx.host.as_str())
        {
            return Err("Inspection target and TLS host differ".into());
        }
        if tls.alpn() == Some(b"h2") {
            // A TUN rejection callback tears down the whole TCP flow. HTTP/2
            // rejections apply only to the stream which selected that route.
            return super::http::h2::serve_tls(
                &raw,
                &ctx.slot,
                tls,
                &signal,
                |req, budget, cancel| h2::handle(&ctx, req, budget, cancel),
            )
            .map_err(|e| e.to_string());
        }
        let mut decrypted = BufReader::new(ClientTlsStream::new(tls, raw.clone()));
        ctx.serve(&mut decrypted, &raw, None, bridge)
            .map_err(|e| e.to_string())
    }

    fn context<'a>(
        &'a self,
        (peer, owner): (std::net::SocketAddr, &'a crate::engine::process::Identity),
        host: String,
        port: u16,
        user: Option<String>,
        slot: Slot,
        channel: Channel<'a>,
    ) -> MitmContext<'a> {
        MitmContext {
            scripts: &self.scripts,
            router: &self.router,
            outbounds: &self.outbound_manager,
            tag: &self.tag,
            request: RouteRequest {
                dst_ip: host.parse().ok(),
                dst_port: Some(port),
                src_ip: Some(peer.ip().to_canonical()),
                src_port: Some(peer.port()),
                inbound: InboundContext {
                    name: Some(&self.tag),
                    inbound_type: Some("TLS-MITM"),
                    port: Some(self.listen_port),
                    user: None,
                },
                ..RouteRequest::default()
            }
            .with_owner(owner),
            channel,
            host,
            port,
            user,
            slot,
        }
    }
}

enum Channel<'a> {
    Tls(&'a [Vec<u8>]),
    TunTls(&'a [Vec<u8>]),
    Proxy(&'a InboundAuth),
    // SOCKS and CONNECT already authenticated the client before entering HTTP.
    Tunnel,
}

struct MitmContext<'a> {
    scripts: &'a MitmScripts,
    router: &'a Router,
    outbounds: &'a OutboundManager,
    tag: &'a str,
    request: RouteRequest<'a>,
    channel: Channel<'a>,
    host: String,
    port: u16,
    user: Option<String>,
    slot: Slot,
}

fn inspection_alpn(h2: bool) -> Vec<Vec<u8>> {
    if h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    }
}

trait OriginIo: CRead + CWrite {}
impl<T: CRead + CWrite> OriginIo for T {}

struct UpstreamConn {
    _stream_cancel: Option<crate::common::cancel::CancelRegistration>,
    h2: bool,
    cancel: CancellationToken,
    io: Box<dyn OriginIo>,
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

impl Write for UpstreamConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.io
            .write(buf)
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.io
            .flush()
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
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
        let size = forward::read_chunk_size(reader, &mut line, 8 * 1024)?;
        if size == 0 {
            // Consume trailers locally. Never forward late framing or routing fields.
            forward::discard_chunk_trailers(reader, &mut line, MAX_HEAD)?;
            writer.write_all(b"0\r\n\r\n")?;
            return Ok(total);
        }
        total = total
            .checked_add(size)
            .ok_or_else(|| Error::protocol("chunked body size overflow"))?;
        if total > limit {
            return Err(Error::protocol("chunked body exceeds limit"));
        }
        write!(writer, "{size:x}\r\n")?;
        forward::copy_body(reader, writer, size)?;
        forward::read_chunk_end(reader)?;
        writer.write_all(b"\r\n")?;
    }
}

/// Buffer only a matching transform. The same cap applies before and after decompression.
fn policy_body(
    reader: &mut impl BufRead,
    headers: &HeaderMap,
    chunked: bool,
    length: Option<u64>,
) -> Result<Vec<u8>> {
    let limit = crate::engine::http_module::BODY_LIMIT;
    match body::probe(reader, headers, chunked, length, limit)? {
        body::Prepared::Transform(bytes) => Ok(bytes),
        _ => Err(Error::protocol("HTTP policy body exceeds limit")),
    }
}

fn clear_body_metadata(headers: &mut HeaderMap) {
    for key in [
        "content-encoding",
        "content-length",
        "transfer-encoding",
        "trailer",
        "etag",
        "content-md5",
        "content-digest",
        "repr-digest",
        "digest",
        "accept-ranges",
        "last-modified",
    ] {
        headers.remove(key);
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

type RequestHead<'a> = (Method, &'a str, Version, HeaderMap);

impl MitmContext<'_> {
    fn tls(&self) -> bool {
        matches!(self.channel, Channel::Tls(_) | Channel::TunTls(_))
    }

    fn tun_tls(&self) -> bool {
        matches!(self.channel, Channel::TunTls(_))
    }

    fn serve<S: Read + Write>(
        mut self,
        stream: &mut BufReader<S>,
        socket: &TcpStream,
        mut first: Option<RequestHead<'_>>,
        bridge: Option<crate::flow::tun_bridge::TcpHint>,
    ) -> Result<()> {
        let mut reject = bridge.and_then(|hint| hint.reject);
        let mut session = policy::ResponseSession::default();
        loop {
            let head;
            let (method, target, version, mut headers) = if let Some(parsed) = first.take() {
                parsed
            } else {
                let Some(next) = read_buffered_head(stream, MAX_HEAD)? else {
                    return Ok(());
                };
                head = next;
                let parsed = match parse_request_head(&head) {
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
                // CONNECT authenticates a tunnel. Plain HTTP authenticates every request.
                if let Channel::Proxy(auth) = self.channel {
                    let Ok(user) = auth.authenticate_http(&parsed.3) else {
                        write_response_simple(
                            stream.get_mut(),
                            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                            "Proxy Authentication Required",
                            "Proxy authentication required",
                        )?;
                        return Ok(());
                    };
                    self.user = user;
                }
                parsed
            };
            let in_scope = match self.channel {
                Channel::Tls(_) | Channel::TunTls(_) => {
                    target_in_scope(target, &self.host, self.port)
                }
                Channel::Tunnel => {
                    target.starts_with('/')
                        && !target.starts_with("//")
                        && !target.contains(['#', '\\'])
                        && !headers.contains_key("upgrade")
                }
                Channel::Proxy(_) => {
                    cleartext_target(target)
                        .is_some_and(|(host, port)| host == self.host && port == self.port)
                        && !headers.contains_key("upgrade")
                }
            };
            if !matches_authority(
                &headers,
                &self.host,
                self.port,
                if self.tls() { 443 } else { 80 },
            ) || method == Method::CONNECT
                || !in_scope
            {
                let _ = write_response_simple(
                    stream.get_mut(),
                    StatusCode::BAD_REQUEST,
                    "Bad Request",
                    "Host or request target differs from the inspected origin",
                );
                return Ok(());
            }
            let mut exchange =
                policy::Exchange::new(&self, &method, origin_form(target).into_owned(), &headers);
            exchange.attach_session(&mut session, &headers);
            if (!self.tls() || self.tun_tls() || self.host.contains('_')) && !exchange.active() {
                write_response_simple(
                    stream.get_mut(),
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "No matching HTTP binding",
                )?;
                return Ok(());
            }
            headers.remove("proxy-authorization");
            let mut framing = match h1::body_length(&headers, Some(&method), None) {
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
                Ok(h1::BodyLen::Chunked) => forward::StreamRequestFraming::Chunked {
                    content_digest: false,
                },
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
            let mut body = None;
            let mut request_slot = None;
            let known_length = match framing {
                forward::StreamRequestFraming::Length(n) if body::identity(&headers) => Some(n),
                _ => None,
            };
            if known_length.is_some_and(|n| exchange.upload_exceeds_limit(n)) {
                write_response_simple(
                    stream.get_mut(),
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Payload Too Large",
                    "HTTP policy body exceeds limit",
                )?;
                return Ok(());
            }
            if exchange.accepts_body(false, known_length) {
                let Some(slot) = exchange.body_slot() else {
                    write_response_simple(
                        stream.get_mut(),
                        StatusCode::BAD_GATEWAY,
                        "Bad Gateway",
                        "HTTP policy busy",
                    )?;
                    return Ok(());
                };
                request_slot = Some(slot);
                use forward::StreamRequestFraming::*;
                let (chunked, length) = match framing {
                    None { .. } => (false, 0),
                    Length(n) => (false, n),
                    Chunked { .. } => (true, 0),
                };
                // A known oversized policy input can be rejected before
                // inviting the client to transmit it with 100 Continue.
                if length > crate::engine::http_module::BODY_LIMIT as u64 {
                    write_response_simple(
                        stream.get_mut(),
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Payload Too Large",
                        "HTTP policy body exceeds limit",
                    )?;
                    return Ok(());
                }
                if expect_continue && (chunked || length != 0) {
                    stream
                        .get_mut()
                        .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                    stream.get_mut().flush()?;
                }
                match body::probe(
                    stream,
                    &headers,
                    chunked,
                    Some(length),
                    exchange.upload_limit(),
                ) {
                    Ok(body::Prepared::Transform(text)) => body = Some(text),
                    Ok(_) => {
                        write_response_simple(
                            stream.get_mut(),
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "Payload Too Large",
                            "HTTP policy body exceeds limit",
                        )?;
                        return Ok(());
                    }
                    Err(_) => {
                        write_response_simple(
                            stream.get_mut(),
                            StatusCode::BAD_REQUEST,
                            "Bad Request",
                            "Invalid HTTP policy body",
                        )?;
                        return Ok(());
                    }
                }
                clear_body_metadata(&mut headers);
            }
            let upload = !matches!(
                framing,
                forward::StreamRequestFraming::None { .. }
                    | forward::StreamRequestFraming::Length(0)
            );
            if let Some(reply) = exchange.process_message(&mut headers, None, body.as_mut(), upload)
            {
                exchange.respond(stream.get_mut(), &reply)?;
                return Ok(());
            }
            if let Some(text) = &body {
                framing = forward::StreamRequestFraming::Length(text.len() as u64);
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
            let url = forward::routing_url(self.tls(), &self.host, self.port, &exchange.path);
            let http = forward::http_context(method.as_str(), url.as_deref(), &headers);
            let decision = self.route(http);
            if decision.reject_drop {
                drop(body);
                drop(request_slot);
                if let Some(reject) = reject.take() {
                    reject(crate::flow::tun_bridge::TcpRejection::Silent);
                } else {
                    forward::silent_drop(socket, &self.slot);
                }
                return Ok(());
            }
            let mut upstream = match self.open_upstream(decision, None) {
                Ok(Some(upstream)) => upstream,
                Ok(None) => {
                    forward::write_tiny_gif(stream.get_mut(), method == Method::HEAD)?;
                    return Ok(());
                }
                Err(Error::Routing { .. }) => {
                    if let Some(reject) = reject.take() {
                        reject(crate::flow::tun_bridge::TcpRejection::Reset);
                        return Ok(());
                    }
                    write_response_simple(
                        stream.get_mut(),
                        StatusCode::FORBIDDEN,
                        "Forbidden",
                        "Rejected by policy",
                    )?;
                    return Ok(());
                }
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
            upstream.write_all(&request_head)?;
            upstream.flush()?;
            if expect_continue
                && body.is_none()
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
            if let Some(text) = body {
                upstream.write_all(&text)?;
            } else {
                match framing {
                    forward::StreamRequestFraming::None { .. } => (),
                    forward::StreamRequestFraming::Length(length) => {
                        copy_exact(stream, &mut upstream, length, MAX_STREAM_BODY)?;
                    }
                    forward::StreamRequestFraming::Chunked { .. } => {
                        copy_chunked_framed(stream, &mut upstream, MAX_STREAM_BODY)?;
                    }
                }
            }
            upstream.flush()?;
            // Signal end-of-request on the in-memory duplex transport.
            if let Ok(guard) = upstream.app.lock() {
                let _ = SyncStream::shutdown(&*guard, Shutdown::Write);
            }
            drop(request_slot);
            let close = self.stream_response(
                stream.get_mut(),
                &mut upstream,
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
        upstream: &mut UpstreamConn,
        is_head: bool,
        request_keep_alive: bool,
        exchange: &mut policy::Exchange<'_>,
    ) -> Result<bool> {
        let mut reader = BufReader::with_capacity(16 * 1024, upstream);
        let mut informational = 0;
        loop {
            let (status, headers, mut chunked, mut content_length) =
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
            let no_body = forward::bodyless_response(is_head, status);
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
            let mut body = None;
            let mut original = None;
            let mut prefix = Vec::new();
            let _response_slot;
            let known_length = content_length.filter(|_| !chunked && body::identity(&headers));
            exchange.select_response(status, &headers);
            if !no_body && exchange.accepts_body(true, known_length) {
                let Some(slot) = exchange.body_slot() else {
                    write_response_simple(
                        client,
                        StatusCode::BAD_GATEWAY,
                        "Bad Gateway",
                        "HTTP policy busy",
                    )?;
                    return Ok(true);
                };
                _response_slot = slot;
                use body::Prepared;
                let prepared = match exchange.response_script_limit() {
                    Some(limit) => {
                        body::probe(&mut reader, &headers, chunked, content_length, limit)
                    }
                    None => policy_body(&mut reader, &headers, chunked, content_length)
                        .map(Prepared::Transform),
                };
                match prepared {
                    Ok(Prepared::Transform(text)) => {
                        body = Some(text);
                        clear_body_metadata(&mut out_headers);
                        chunked = false;
                    }
                    Ok(Prepared::Original(bytes)) => {
                        chunked = false;
                        original = Some(bytes);
                    }
                    Ok(Prepared::Resume(bytes)) => prefix = bytes,
                    Err(_) => {
                        write_response_simple(
                            client,
                            StatusCode::BAD_GATEWAY,
                            "Bad Gateway",
                            "Invalid HTTP policy body",
                        )?;
                        return Ok(true);
                    }
                }
            }
            if exchange.handled(client, &mut out_headers, Some(status), body.as_mut())? {
                return Ok(true);
            }
            let body = body.or(original);
            if let Some(text) = &body {
                content_length = Some(text.len() as u64);
            }
            // The proxy deliberately requests Connection: close upstream.
            // A framed response can still keep the private client session
            // open. Each request gets a new origin connection and route.
            let close = !request_keep_alive
                || (upstream_close && !exchange.stateful())
                || (close_delimited && body.is_none());
            if no_body {
                content_length = forward::bodyless_length(status, content_length);
            }
            if !no_body && chunked {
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
            let mut reader = std::io::Cursor::new(prefix).chain(&mut reader);
            let body_bytes = if let Some(text) = body {
                client.write_all(&text)?;
                text.len() as u64
            } else if no_body {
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
            exchange.response_sent();
            tracing::debug!(
                target: "corduit::mitm",
                status = status.as_u16(),
                bytes = body_bytes,
                tls = self.tls(),
                "inspected HTTP response"
            );
            return Ok(close);
        }
    }

    fn route(
        &self,
        http: crate::engine::routing::HttpContext<'_>,
    ) -> crate::engine::routing::RouteDecision {
        let mut request = self.request;
        if !matches!(self.channel, Channel::Tunnel | Channel::TunTls(_)) {
            request.inbound.user = self.user.as_deref();
            request.domain = request.dst_ip.is_none().then_some(self.host.as_str());
        }
        // A TUN flow can carry a DNS Host over a literal destination. Preserve
        // the IP for address rules and dialing, and use the name only as a hint.
        let hint = (request.dst_ip.is_some() && self.host.parse::<IpAddr>().is_err())
            .then_some(self.host.as_str());
        self.router.route_http(&request, hint, http)
    }

    /// None means the URL policy selected a local transparent image.
    fn open_upstream(
        &self,
        decision: crate::engine::routing::RouteDecision,
        h2_stream: Option<&CancellationToken>,
    ) -> Result<Option<UpstreamConn>> {
        let host = &self.host;
        let port = self.port;
        let target_ip = self.request.dst_ip;
        let outbound_tag = decision.outbound;
        let outbound = self
            .outbounds
            .get_proxy(&outbound_tag)
            .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;
        if outbound.is_reject() {
            if decision.reject_tinygif {
                return Ok(None);
            }
            return Err(Error::routing("Rejected by policy"));
        }
        let target = match target_ip {
            Some(ip) => TargetAddr::Ip((ip, port).into()),
            None => TargetAddr::Domain(self.request.domain.unwrap_or(host).to_owned(), port),
        };
        let (app, relay_side) = forward::mem_duplex(256 * 1024);
        let app = Arc::new(std::sync::Mutex::new(app));
        let tracker = self.outbounds.connection_tracker();
        let tracked = tracker.track(TrackedConnection::new_with_ip(
            self.request.inbound.name.unwrap_or(self.tag).to_owned(),
            outbound_tag,
            host.clone(),
            target_ip.map(|ip| ip.to_string()),
            port,
            if self.tls() { "HTTPS" } else { "HTTP" }.into(),
            "tcp".into(),
            self.request.inbound.inbound_type.unwrap_or("HTTP").into(),
            target.to_string(),
        ));
        let cancel = tracked.cancellation_token();
        let handle = ConnectionHandle::new(tracker, tracked.clone());
        let stream_cancel = h2_stream.and_then(|stream| {
            let cancel = cancel.clone();
            stream.on_cancel_scoped(move || cancel.cancel())
        });
        if cancel.is_cancelled() {
            return Err(Error::network("Inspected stream cancelled"));
        }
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

        let io = DuplexIo(app.clone());
        let (Channel::Tls(upstream_roots) | Channel::TunTls(upstream_roots)) = self.channel else {
            return Ok(Some(UpstreamConn {
                _stream_cancel: stream_cancel,
                h2: false,
                cancel,
                io: Box::new(io),
                app,
                relay: Some(relay_thread),
            }));
        };
        let mut roots = crate::common::roots::system_root_store().clone();
        for root in upstream_roots {
            roots.add_der(root.clone());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let connector = TlsConnector::new(TlsClientConfig {
            roots,
            verify: true,
            alpn: inspection_alpn(h2_stream.is_some()),
            now,
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            identity: None,
            profile: None,
        });
        match connector.connect(host, io.clone(), io) {
            Ok(tls) => Ok(Some(UpstreamConn {
                _stream_cancel: stream_cancel,
                h2: tls.alpn() == Some(b"h2"),
                cancel,
                io: Box::new(tls),
                app,
                relay: Some(relay_thread),
            })),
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
                            "upstream read timed out",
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
                            "upstream write timed out",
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

impl Read for UpstreamConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.io.read(buf) {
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

// The bytes after the first head may be the start of a TLS ClientHello or
// a request body. Consume only the head, without one syscall per byte.
fn read_head(stream: &mut TcpStream, limit: usize) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut head = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let start = head.len();
        if start >= limit {
            return Err("request head exceeds limit".into());
        }
        if Instant::now() >= deadline {
            return Err("request head timed out".into());
        }
        head.resize((start + 2048).min(limit), 0);
        let count = match stream.peek(&mut head[start..]) {
            Ok(0) => {
                return if start == 0 {
                    Ok(None)
                } else {
                    Err("truncated request head".into())
                };
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                head.truncate(start);
                continue;
            }
            Err(e) => return Err(e.to_string()),
        };
        let from = start.saturating_sub(3);
        let end = head[from..start + count]
            .windows(4)
            .position(|s| s == b"\r\n\r\n");
        head.truncate(end.map_or(start + count, |i| from + i + 4));
        stream
            .read_exact(&mut head[start..])
            .map_err(|e| e.to_string())?;
        if end.is_some() {
            return Ok(Some(head));
        }
    }
}

fn read_buffered_head<R: BufRead>(stream: &mut R, limit: usize) -> Result<Option<Vec<u8>>> {
    let mut head = Vec::with_capacity(512);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = stream
            .take((limit - head.len()) as u64 + 1)
            .read_until(b'\n', &mut line)
            .map_err(|e| Error::network(format!("HTTP request read failed: {e}")))?;
        if n == 0 {
            if head.is_empty() {
                return Ok(None);
            }
            return Err(Error::protocol("truncated request head"));
        }
        if !line.ends_with(b"\r\n") {
            return Err(Error::protocol("invalid request line ending"));
        }
        head.extend_from_slice(&line);
        if head.len() > limit {
            return Err(Error::protocol("request head exceeds limit"));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(Some(head));
        }
    }
}

fn parse_request_head(head: &[u8]) -> std::result::Result<RequestHead<'_>, String> {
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
            "content-length" | "transfer-encoding" | "connection"
        ) && headers.contains_key(name.as_str())
        {
            return Err("ambiguous request headers".into());
        }
        headers.append(name, value);
    }
    if forward::ambiguous_headers(&headers) {
        return Err("ambiguous request headers".into());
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
    let (host, port) = forward::authority(authority, None)?;
    Some((tls_host(host)?, port))
}

fn cleartext_target(target: &str) -> Option<(String, u16)> {
    let (authority, path) = forward::split_authority_path(target.strip_prefix("http://")?);
    if target.contains(['#', '\\']) || path.starts_with("//") {
        return None;
    }
    let (host, port) = forward::authority(authority, Some(80))?;
    Some((canonical_host(host)?, port))
}

fn same_origin(authority: &str, host: &str, port: u16, default_port: u16) -> bool {
    forward::authority(authority, Some(default_port))
        .is_some_and(|(h, p)| p == port && tls_host(h).as_deref() == Some(host))
}

fn matches_authority(headers: &HeaderMap, host: &str, port: u16, default_port: u16) -> bool {
    let Some(value) = headers.get("host").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    same_origin(value, host, port, default_port)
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
    let (authority, _) = forward::split_authority_path(rest);
    same_origin(authority, host, port, 443)
}

fn write_simple_response(
    stream: &mut impl Write,
    status: StatusCode,
    message: &str,
) -> std::io::Result<()> {
    let body = message.as_bytes();
    let mut headers = simple_headers(body.len(), false)?;
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        headers.insert(
            HeaderName::from_static("proxy-authenticate"),
            HeaderValue::from_static("Basic realm=\"corduit\""),
        );
    }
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
    write_simple_response(stream, status, message)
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
        Config, InboundType, OutboundConfig, OutboundType, parse_clash_rule,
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
            "User-Agent: one\r\nuser-agent: two",
            "Proxy-Authorization: one\r\nProxy-Authorization: two",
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
        assert!(read_buffered_head(&mut huge, 100).is_err());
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
    fn initial_head_preserves_following_bytes_at_chunk_boundaries() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for length in 2047..=2052 {
            let mut bytes = vec![b'a'; length - 4];
            bytes.extend_from_slice(b"\r\n\r\n\x16\x03\x01");
            client.write_all(&bytes).unwrap();
            assert_eq!(
                read_head(&mut stream, MAX_HEAD).unwrap().unwrap(),
                bytes[..length]
            );
            let mut rest = [0; 3];
            stream.read_exact(&mut rest).unwrap();
            assert_eq!(rest, [0x16, 3, 1]);
        }
        client.write_all(b"abcd\r\n\r\n").unwrap();
        assert!(read_head(&mut stream, 7).is_err());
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
    fn policy_buffer_bounds_decoded_data_and_keeps_the_next_request() {
        use flate2::{Compression, write::GzEncoder};
        let mut headers = HeaderMap::new();
        let mut reader = &b"3\r\nabc\r\n0\r\nx-late: ignored\r\n\r\nnext"[..];
        assert_eq!(
            policy_body(&mut reader, &headers, true, None).unwrap(),
            b"abc"
        );
        assert_eq!(reader, b"next");
        assert!(policy_body(&mut &b"3\r\nab"[..], &headers, true, None).is_err());
        assert!(policy_body(&mut &b""[..], &headers, false, Some(1 << 21)).is_err());
        headers.insert(
            HeaderName::from_static("content-encoding"),
            HeaderValue::from_static("gzip"),
        );
        for size in [99, crate::engine::http_module::BODY_LIMIT + 1] {
            let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
            gzip.write_all(&vec![b'A'; size]).unwrap();
            let bytes = gzip.finish().unwrap();
            let text = policy_body(
                &mut bytes.as_slice(),
                &headers,
                false,
                Some(bytes.len() as u64),
            );
            assert_eq!(text.is_ok(), size == 99);
        }
    }

    #[test]
    fn tinygif_rejection_inside_verified_tls_does_not_dial_the_origin() {
        let _mode =
            crate::engine::routing::tests::ModeGuard::pin(crate::engine::routing::proxy_mode::RULE);
        roundtrip(Policy::TinyGif);
    }

    #[test]
    fn silent_rejection_inside_verified_tls_sends_no_response_and_never_dials() {
        let _mode =
            crate::engine::routing::tests::ModeGuard::pin(crate::engine::routing::proxy_mode::RULE);
        roundtrip(Policy::Drop);
    }

    #[test]
    fn qx_echo_responds_locally_and_only_analysis_waits_for_the_upload() {
        use crate::engine::http_module::{BODY_LIMIT, HttpModule};
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = origin.local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config = Config {
            inbounds: vec![InboundConfig {
                inbound_type: InboundType::Mitm,
                tag: "echo".into(),
                listen: "127.0.0.1".into(),
                port: proxy.port(),
                options: HashMap::from([("allowed-hosts".into(), nextjson::json!(["127.0.0.1"]))]),
            }],
            outbounds: vec![OutboundConfig {
                outbound_type: OutboundType::Direct,
                tag: "DIRECT".into(),
                server: None,
                port: None,
                options: Default::default(),
            }],
            rules: vec![parse_clash_rule("MATCH,DIRECT").unwrap()],
            ..Config::default()
        };
        let engine = Corduit::new(config).unwrap();
        let path = "https://assets.test/local.js";
        let fail = "https://assets.test/fail.js";
        let text = format!(
            r#"^http://{addr}/instant url script-echo-response {path}
^http://{addr}/instant url script-request-body {fail}
^http://{addr}/analyze url script-analyze-echo-response {path}
^http://{addr}/fail url script-echo-response {fail}
[Script]
first = type=http-request,pattern=^http://{addr}/first,script-path={path}
filter = type=http-request,pattern=^http://{addr}/(first|limited),script-path={path},requires-body=1,max-size=3
[General]
force-http-engine-hosts = %APPEND% {addr}"#
        );
        let wasm = HashMap::from([
            (
                path.into(),
                policy::tests::fixture(
                    r#"{"action":"respond","status":200,"body":"immediate"}"#,
                    r#"{"action":"respond","status":200,"body":"analyzed"}"#,
                ),
            ),
            (
                fail.into(),
                policy::tests::fixture(r#"{"action":"forward"}"#, "invalid"),
            ),
        ]);
        let bind = |allowed| {
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_cleartext_module(
                    "echo",
                    &["127.0.0.1".into()],
                    addr.port(),
                    HttpModule::parse(&text).unwrap(),
                    &wasm,
                    allowed,
                )
        };
        assert!(bind(false).is_err());
        bind(true).unwrap();
        engine.start().unwrap();
        for (target, length, expected) in [
            ("instant", 4, "immediate"),
            ("first", 4, "immediate"),
            ("limited", 4, "HTTP policy body exceeds limit"),
            ("analyze", 4, "analyzed"),
            ("fail", 4, "HTTP policy failed"),
            ("analyze", BODY_LIMIT + 1, "HTTP policy body exceeds limit"),
        ] {
            let mut client = TcpStream::connect(proxy).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            write!(client, "POST http://{addr}/{target} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {length}\r\nExpect: 100-continue\r\n\r\n").unwrap();
            if target == "analyze" && length <= BODY_LIMIT {
                assert_eq!(
                    read_head(&mut client, MAX_HEAD).unwrap().unwrap(),
                    b"HTTP/1.1 100 Continue\r\n\r\n"
                );
                client.write_all(b"resp").unwrap();
            }
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            let status = if length > BODY_LIMIT || target == "limited" {
                413
            } else if target == "fail" {
                502
            } else {
                200
            };
            assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
            assert!(reply.ends_with(expected), "{reply}");
        }
        // No length is available before dechunking. A four-byte upload must
        // fail at the same three-byte script limit before any origin dial.
        let mut client = TcpStream::connect(proxy).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(client, "POST http://{addr}/limited HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nre\r\n2\r\nsp\r\n0\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
        for (payload, expected) in [(b"abc".as_slice(), 200), (b"resp", 413)] {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(payload).unwrap();
            let compressed = gz.finish().unwrap();
            let mut client = TcpStream::connect(proxy).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            write!(client, "POST http://{addr}/limited HTTP/1.1\r\nHost: {addr}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", compressed.len()).unwrap();
            client.write_all(&compressed).unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).unwrap();
            assert!(
                reply.starts_with(&format!("HTTP/1.1 {expected} ")),
                "{reply}"
            );
        }
        assert_eq!(engine.proxy_manager().router().rule_hits(), [0]);
        origin.set_nonblocking(true).unwrap();
        assert_eq!(
            origin.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        engine.stop().unwrap();
    }

    #[test]
    fn refreshed_map_local_serves_binary_data_over_verified_tls_without_an_origin() {
        roundtrip(Policy::MapFile);
    }

    #[test]
    fn terminates_client_tls_decrypts_and_reencrypts_upstream() {
        roundtrip(Policy::Off);
    }

    #[test]
    fn excluded_connect_keeps_origin_tls_and_routes_under_the_inspection_listener() {
        let _mode =
            crate::engine::routing::tests::ModeGuard::pin(crate::engine::routing::proxy_mode::RULE);
        roundtrip(Policy::Tunnel);
    }

    #[test]
    fn wasm_rewrites_request_and_response_inside_verified_tls() {
        roundtrip(Policy::Wasm);
    }

    #[test]
    fn module_rewrites_request_and_response_inside_verified_tls() {
        roundtrip(Policy::Declarative);
    }

    #[test]
    fn mixed_module_reframes_chunked_bodies_and_runs_scoped_wasm() {
        roundtrip(Policy::Mixed);
    }

    #[test]
    fn qx_json_filters_reframe_both_directions_inside_verified_tls() {
        roundtrip(Policy::Json);
    }

    #[test]
    fn binary_wasm_rematches_the_new_path_and_reframes_gzip_inside_tls() {
        roundtrip(Policy::Binary);
        roundtrip(Policy::NoContent);
    }

    #[test]
    fn oversized_surge_responses_preserve_wire_content_and_still_edit_headers() {
        roundtrip(Policy::OversizedGzip);
        roundtrip(Policy::OversizedChunks);
    }

    #[test]
    fn response_state_survives_upstream_close_and_resets_on_cookie_change() {
        roundtrip(Policy::State);
    }

    #[test]
    fn response_redirect_in_verified_tls_only_returns_approved_locations() {
        roundtrip(Policy::Redirect(true));
        roundtrip(Policy::Redirect(false));
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Policy {
        Tunnel,
        Off,
        TinyGif,
        Drop,
        MapFile,
        State,
        Redirect(bool),
        Wasm,
        Declarative,
        Mixed,
        Json,
        Binary,
        NoContent,
        OversizedGzip,
        OversizedChunks,
    }

    fn roundtrip(policy: Policy) {
        let tiny_gif = policy == Policy::TinyGif;
        let silent = policy == Policy::Drop;
        let local = tiny_gif || silent || policy == Policy::MapFile;
        let tunnel = policy == Policy::Tunnel;
        let with_policy = !matches!(
            policy,
            Policy::Off | Policy::TinyGif | Policy::Drop | Policy::Tunnel
        );
        let mixed = policy == Policy::Mixed;
        let redirect = matches!(policy, Policy::Redirect(_));
        let destination = redirect.then(|| TcpListener::bind("127.0.0.1:0").unwrap());
        let json = policy == Policy::Json;
        let oversized = matches!(policy, Policy::OversizedGzip | Policy::OversizedChunks);
        let binary = oversized || matches!(policy, Policy::Binary | Policy::NoContent);
        let (ca, key_der) = CertificateAuthority::generate_with_key("MITM Test CA").unwrap();
        let (origin_ca, _) = CertificateAuthority::generate_with_key("Origin Test CA").unwrap();
        let origin_cert: IssuedCertificate = origin_ca
            .issue_server("localhost", &["localhost".into()], &[])
            .unwrap();
        let origin_identity = origin_cert.identity.clone();
        let origin_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let undialed = local.then(|| origin_listener.try_clone().unwrap());
        let origin_thread = std::thread::spawn(move || {
            if local {
                return;
            }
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
            if policy == Policy::State {
                for cookie in ["one", "one", "two"] {
                    let (tcp, _) = origin_listener.accept().unwrap();
                    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let raw = Arc::new(tcp);
                    let tls = acceptor.accept(raw.clone(), raw.clone()).unwrap();
                    let mut stream = BufReader::new(ClientTlsStream::new(tls, raw));
                    let head = read_buffered_head(&mut stream, MAX_HEAD).unwrap().unwrap();
                    let (_, target, _, headers) = parse_request_head(&head).unwrap();
                    assert_eq!(target, "/state?q=1");
                    assert_eq!(headers.get("cookie").unwrap().as_bytes(), cookie.as_bytes());
                    assert_eq!(headers.get("connection").unwrap().as_bytes(), b"close");
                    stream
                        .get_mut()
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 3\r\n\r\nraw",
                        )
                        .unwrap();
                    stream.get_mut().flush().unwrap();
                }
                return;
            }
            let (tcp, _) = origin_listener.accept().unwrap();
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
            if redirect {
                assert!(text.starts_with("GET /hello?q=1 HTTP/1.1\r\n"));
                assert!(
                    text.to_ascii_lowercase()
                        .contains("cookie: client-secret\r\n")
                );
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: origin-secret\r\nContent-Length: 15\r\nConnection: close\r\n\r\nsecret-response").unwrap();
                stream.flush().unwrap();
                return;
            } else if with_policy {
                assert!(text.starts_with("GET /revised?q=1 HTTP/1.1\r\n"));
                assert!(
                    text.to_ascii_lowercase()
                        .contains("user-agent: local-check\r\n")
                );
            } else {
                assert!(text.starts_with("GET /hello?q=1 HTTP/1.1\r\n"));
            }
            assert!(text.to_ascii_lowercase().contains("host: localhost"));
            if binary {
                assert!(text.to_ascii_lowercase().contains("content-length: 2\r\n"));
                assert!(
                    text.to_ascii_lowercase()
                        .contains("accept-encoding: identity\r\n")
                );
                let mut bytes = [0; 2];
                stream.read_exact(&mut bytes).unwrap();
                assert_eq!(bytes, [0, 255]);
                if policy == Policy::NoContent {
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nServer: local-origin\r\nConnection: close\r\n\r\n").unwrap();
                } else if policy == Policy::OversizedChunks {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: local-origin\r\nETag: keep\r\nConnection: close\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\nX-Late: ignored\r\n\r\n").unwrap();
                } else {
                    let mut encoder =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                    encoder.write_all(&[255, 0, 128]).unwrap();
                    if oversized {
                        encoder.write_all(&[42]).unwrap();
                    }
                    let encoded = encoder.finish().unwrap();
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nServer: local-origin\r\nETag: stale\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", encoded.len()).unwrap();
                    stream.write_all(&encoded).unwrap();
                }
                stream.flush().unwrap();
                return;
            }
            if json {
                let expected = br#"{"keep":true}"#;
                let mut data = [0; 13];
                assert!(text.to_ascii_lowercase().contains("content-length: 13\r\n"));
                stream.read_exact(&mut data).unwrap();
                assert_eq!(&data, expected);
                let body = br#"{"list":[{"type":42},{"type":1}]}"#;
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: local-origin\r\nETag: old\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
                stream.write_all(b"\r\n0\r\n\r\n").unwrap();
                stream.flush().unwrap();
                return;
            }
            if mixed {
                let lower = text.to_ascii_lowercase();
                assert!(lower.contains("content-length: 8\r\n"), "{text}");
                assert!(!lower.contains("transfer-encoding"));
                let mut data = [0; 8];
                stream.read_exact(&mut data).unwrap();
                assert_eq!(&data, b"new text");
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: local-origin\r\nETag: old\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\nsecret-\r\n8\r\nresponse\r\n0\r\n\r\n").unwrap();
                stream.flush().unwrap();
                return;
            }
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
        let (path, agent) = if policy == Policy::State {
            ("state", "(NOT,((USER-AGENT,*)))")
        } else if with_policy && !redirect {
            ("revised", "(USER-AGENT,local-*)")
        } else {
            ("hello", "(NOT,((USER-AGENT,*)))")
        };
        let rule = if tunnel {
            parse_clash_rule(&format!(
                "AND,((IN-TYPE,TLS-MITM),(IN-NAME,inspection),(DEST-PORT,{}),(DOMAIN,localhost)),DIRECT",
                origin_addr.port()
            )).unwrap()
        } else {
            parse_clash_rule(&format!(
            r"AND,((SRC-IP-CIDR,127.0.0.1/32),(HTTP-METHOD,GET),(URL-REGEX,^https://localhost:{}/{path}\?q=1$),{agent}),DIRECT",
            origin_addr.port()
            )).unwrap()
        };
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
            rules: vec![rule],
            ..Config::default()
        };
        let mut config = config;
        if tiny_gif || silent {
            config.outbounds.push(OutboundConfig {
                outbound_type: OutboundType::Reject,
                tag: "REJECT".into(),
                server: None,
                port: None,
                options: Default::default(),
            });
            let policy = if silent {
                "REJECT-DROP"
            } else {
                "REJECT-TINYGIF"
            };
            config.rules.insert(
                0,
                parse_clash_rule(&format!(
                    r"URL-REGEX,^https://localhost:\d+/hello\?q=1$,{policy},extended-matching"
                ))
                .unwrap(),
            );
        }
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
        if tunnel {
            let module = crate::engine::http_module::HttpModule::parse(
                "[MITM]\nhostname = %INSERT% -<simple-hostname>:0",
            )
            .unwrap();
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_tunnel(
                    "inspection",
                    &["localhost".into()],
                    origin_addr.port(),
                    &module,
                )
                .unwrap();
        } else if let Policy::Redirect(approved) = policy {
            let id = "https://example.org/filter.js";
            let address = destination.as_ref().unwrap().local_addr().unwrap();
            let origin = format!("https://{address}");
            let allowed = if approved {
                origin.as_str()
            } else {
                "https://other.test"
            };
            let plan = crate::engine::http_module::HttpModule::parse(r#"[Script]
link = type=http-response,pattern=^https://localhost:\d+/hello\?q=1$,requires-body=1,script-path=https://example.org/filter.js
[MITM]
hostname = localhost:0"#).unwrap().with_response_redirect(id,&[allowed]).unwrap();
            let wasm = policy::tests::fixture_on(
                *b"redi",
                "invalid",
                &format!(r#"{{"action":"redirect","location":"{origin}/next"}}"#),
            );
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_module(
                    "inspection",
                    &["localhost".into()],
                    origin_addr.port(),
                    plan,
                    &HashMap::from([(id.into(), wasm)]),
                    true,
                )
                .unwrap();
        } else if policy == Policy::State {
            let plan = crate::engine::http_module::HttpModule::parse(r#"[Script]
state = type=http-response,pattern=^https://localhost:\d+/state\?q=1$,requires-body=1,script-path=https://example.org/filter.js
[MITM]
hostname = localhost:0"#).unwrap().with_response_state();
            let wasm = policy::tests::fixture_on(
                *b"memo",
                r#"{"action":"forward","body":"cold","state":"memo"}"#,
                r#"{"action":"forward","body":"warm"}"#,
            );
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_module(
                    "inspection",
                    &["localhost".into()],
                    origin_addr.port(),
                    plan,
                    &HashMap::from([("https://example.org/filter.js".into(), wasm)]),
                    true,
                )
                .unwrap();
        } else if policy == Policy::MapFile {
            let text = r#"[Map Local]
^https://localhost:\d+/hello\?q=1$ data=https://assets.invalid/mock.png
[MITM]
hostname = localhost:0"#;
            let plan = || crate::engine::http_module::HttpModule::parse(text).unwrap();
            let snapshot = |bytes| {
                plan()
                    .with_files(HashMap::from([(
                        "https://assets.invalid/mock.png".to_owned(),
                        bytes,
                    )]))
                    .unwrap()
            };
            let install = |module| {
                engine
                    .proxy_manager()
                    .inbound_manager()
                    .mitm_scripts()
                    .install_module(
                        "inspection",
                        &["localhost".into()],
                        origin_addr.port(),
                        module,
                        &HashMap::new(),
                        false,
                    )
            };
            install(snapshot(b"old".to_vec())).unwrap();
            install(snapshot(vec![0, 255, 128, 1])).unwrap();
            assert!(install(plan()).is_err());
        } else if json {
            let text = r#"hostname=localhost
^https://localhost:\d+/hello url jsonjq-request-body 'del(.ad)'
^https://localhost:\d+/revised url jsonjq-response-body '.list |= map(select(.type!=42)) | .ad=false'
[URL Rewrite]
^https://localhost:\d+/hello /revised header
[Header Rewrite]
http-request ^https://localhost: header-add User-Agent local-check
http-response ^https://localhost: header-del Server
http-response ^https://localhost: header-add Cache-Control no-store"#;
            let plan = crate::engine::http_module::HttpModule::parse(text).unwrap();
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_module(
                    "inspection",
                    &["localhost".into()],
                    origin_addr.port(),
                    plan,
                    &HashMap::new(),
                    false,
                )
                .unwrap();
        } else if mixed || binary {
            let text = if binary {
                r#"[Script]
request = type=http-request, pattern=^https://localhost:\d+/hello, script-path=https://example.org/filter.js, requires-body=1, binary-body-mode=1, max-size=3
response = type=http-response, pattern=^https://localhost:\d+/revised\?q=1$, script-path=https://example.org/filter.js, requires-body=1, binary-body-mode=1, max-size=3
[Header Rewrite]
http-response ^https://localhost:\d+/revised header-del Server
http-response ^https://localhost:\d+/revised header-add Cache-Control no-store
[MITM]
hostname = localhost:0"#
            } else {
                r#"[URL Rewrite]
^https://localhost:\d+/hello /revised header
[Header Rewrite]
http-request ^https://localhost: header-add User-Agent local-check
http-response ^https://localhost: header-del Server
[Body Rewrite]
http-request ^https://localhost: old new
http-response ^https://localhost: secret public
[Script]
test = type=http-response, pattern=^https://localhost:, script-path=https://example.org/filter.js, requires-body=true
[MITM]
hostname = %APPEND% localhost:0"#
            };
            let plan = crate::engine::http_module::HttpModule::parse(text).unwrap();
            let wasm = if binary {
                policy::tests::fixture(
                    r#"{"action":"forward","path":"/revised","headers":{"user-agent":"local-check"},"body_base64":"AP8="}"#,
                    r#"{"action":"forward","body_base64":"/4A="}"#,
                )
            } else {
                policy::tests::fixture(
                    "invalid",
                    r#"{"action":"forward","body":"reviewed","headers":{"cache-control":"no-store"}}"#,
                )
            };
            let replacements = HashMap::from([("https://example.org/filter.js".to_owned(), wasm)]);
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_module(
                    "inspection",
                    &["localhost".into()],
                    origin_addr.port(),
                    plan,
                    &replacements,
                    true,
                )
                .unwrap();
        } else if policy == Policy::Declarative {
            let text = r#"[URL Rewrite]
^https://localhost:\d+/hello /revised header
[Header Rewrite]
http-request ^https://localhost:\d+/hello header-add User-Agent local-check
http-response ^https://localhost:\d+/revised header-del Server
http-response ^https://localhost:\d+/revised header-add Cache-Control no-store
[MITM]
hostname = %APPEND% localhost:0"#;
            let module = HttpModule::compile(text, "localhost", origin_addr.port(), false).unwrap();
            engine
                .proxy_manager()
                .inbound_manager()
                .mitm_scripts()
                .install_http("inspection", module)
                .unwrap();
        } else if with_policy {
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
        // The opaque client trusts only the private origin CA. An inspection
        // certificate, even with the right subject, must fail this handshake.
        connector.trust_fixture(if tunnel {
            origin_ca.certificate_der()
        } else {
            ca.certificate_der()
        });
        let socket = client.try_clone().unwrap();
        let mut tls = connector.connect(client, "localhost").unwrap();
        if policy == Policy::State {
            let mut client = BufReader::new(tls);
            for (cookie, connection, expected) in [
                ("one", "keep-alive", b"cold"),
                ("one", "keep-alive", b"warm"),
                ("two", "close", b"cold"),
            ] {
                write!(client.get_mut(), "GET /state?q=1 HTTP/1.1\r\nHost: localhost:{}\r\nCookie: {cookie}\r\nConnection: {connection}\r\n\r\n", origin_addr.port()).unwrap();
                client.get_mut().flush().unwrap();
                let (status, headers, chunked, len) =
                    read_response_head_stream(&mut client).unwrap();
                assert_eq!(status, StatusCode::OK);
                assert_eq!(
                    headers.get("connection").unwrap().as_bytes(),
                    connection.as_bytes()
                );
                assert!(!chunked && len == Some(4));
                let mut body = [0; 4];
                client.read_exact(&mut body).unwrap();
                assert_eq!(&body, expected);
            }
            assert_eq!(engine.proxy_manager().router().rule_hits(), [3]);
            origin_thread.join().unwrap();
            engine.stop().unwrap();
            return;
        }
        let body = if redirect {
            "Cookie: client-secret\r\n\r\n"
        } else if json {
            "Content-Type: application/json\r\nContent-Length: 20\r\n\r\n{\"ad\":1,\"keep\":true}"
        } else if mixed {
            "Transfer-Encoding: chunked\r\n\r\n3\r\nold\r\n5\r\n text\r\n0\r\n\r\n"
        } else if binary {
            "Content-Length: 3\r\n\r\n"
        } else {
            "\r\n"
        };
        tls.write_all(
            format!(
                "GET /hello?q=1 HTTP/1.1\r\nHost: localhost:{}\r\nConnection: close\r\n{body}",
                origin_addr.port()
            )
            .as_bytes(),
        )
        .unwrap();
        if binary {
            tls.write_all(&[255, 128, 0]).unwrap();
        }
        tls.flush().unwrap();
        if silent {
            socket
                .set_read_timeout(Some(Duration::from_millis(350)))
                .unwrap();
            // TLS 1.3 post-handshake records may still be queued. Only the
            // decrypted stream can distinguish them from an HTTP response.
            assert!(matches!(
                tls.read(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ));
            assert_eq!(engine.proxy_manager().router().rule_hits(), [1, 0]);
            socket.shutdown(Shutdown::Both).unwrap();
        }
        let mut response = Vec::new();
        let mut chunk = [0u8; 4096];
        if !silent {
            loop {
                match tls.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => response.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                    Err(e) => panic!("client read failed: {e}"),
                }
            }
        }
        if let Some(listener) = destination {
            let text = std::str::from_utf8(&response).unwrap().to_ascii_lowercase();
            assert!(!text.contains("client-secret"));
            if policy == Policy::Redirect(true) {
                assert!(text.starts_with("http/1.1 302"), "{text}");
                assert!(text.contains(&format!(
                    "\r\nlocation: https://{}/next\r\n",
                    listener.local_addr().unwrap()
                )));
                assert!(text.contains("\r\nreferrer-policy: no-referrer\r\n"));
                assert!(text.contains("\r\ncache-control: no-store\r\n"));
                assert!(text.contains("\r\ncontent-length: 0\r\n"));
                assert!(!text.contains("set-cookie:") && !text.contains("origin-secret"));
                assert!(text.ends_with("\r\n\r\n"));
            } else {
                assert!(text.starts_with("http/1.1 200"), "{text}");
                assert!(!text.contains("location:"));
                assert!(text.contains("\r\nset-cookie: origin-secret\r\n"));
                assert!(text.ends_with("\r\n\r\nsecret-response"));
            }
            assert_eq!(engine.proxy_manager().router().rule_hits(), [1]);
            origin_thread.join().unwrap();
            engine.stop().unwrap();
            listener.set_nonblocking(true).unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            return;
        }
        if let Some(listener) = undialed {
            assert!(silent || response.starts_with(b"HTTP/1.1 200"));
            if silent {
                assert!(response.is_empty());
            } else if tiny_gif {
                assert!(response.ends_with(crate::engine::http_module::TINY_GIF));
                assert_eq!(engine.proxy_manager().router().rule_hits(), [1, 0]);
            } else {
                assert!(response.ends_with(b"\r\n\r\n\x00\xff\x80\x01"));
                let head = std::str::from_utf8(&response[..response.len() - 4])
                    .unwrap()
                    .to_ascii_lowercase();
                assert!(head.contains("content-type: image/png\r\n"));
                assert!(head.contains("content-length: 4\r\n"));
                assert_eq!(engine.proxy_manager().router().rule_hits(), [0]);
            }
            listener.set_nonblocking(true).unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            origin_thread.join().unwrap();
            engine.stop().unwrap();
            return;
        }
        if policy == Policy::Binary {
            assert!(response.ends_with(b"\r\n\r\n\xff\x80"), "{response:?}");
        }
        if policy == Policy::OversizedGzip {
            let start = response.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(&response[start..])
                .read_to_end(&mut decoded)
                .unwrap();
            assert_eq!(decoded, [255, 0, 128, 42]);
        }
        let response = String::from_utf8_lossy(&response);
        let status = if policy == Policy::NoContent {
            "HTTP/1.1 204"
        } else {
            "HTTP/1.1 200"
        };
        assert!(response.starts_with(status), "got: {response:?}");
        if oversized {
            let lower = response.to_ascii_lowercase();
            if policy == Policy::OversizedChunks {
                assert!(
                    lower.contains("transfer-encoding: chunked\r\n")
                        && lower.contains("etag: keep\r\n")
                );
                assert!(lower.ends_with("\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"));
            } else {
                assert!(
                    lower.contains("content-encoding: gzip\r\n")
                        && lower.contains("etag: stale\r\n")
                );
            }
        } else if binary {
            let lower = response.to_ascii_lowercase();
            assert!(!lower.contains("content-encoding:") && !lower.contains("etag:"));
            if policy == Policy::NoContent {
                assert!(response.ends_with("\r\n\r\n") && !lower.contains("content-length:"));
            } else {
                assert!(lower.contains("content-length: 2\r\n"));
            }
        } else if mixed || json {
            let expected = if json {
                r#"{"list":[{"type":1}],"ad":false}"#
            } else {
                "reviewed"
            };
            assert!(
                response.ends_with(&format!("\r\n\r\n{expected}")),
                "{response}"
            );
            let lower = response.to_ascii_lowercase();
            assert!(lower.contains(&format!("content-length: {}\r\n", expected.len())));
            assert!(!lower.contains("transfer-encoding") && !lower.contains("etag:"));
        } else {
            assert!(response.ends_with("secret-response"), "got: {response:?}");
        }
        assert_eq!(response.contains("local-origin"), !with_policy);
        assert_eq!(engine.proxy_manager().router().rule_hits(), [1]);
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
