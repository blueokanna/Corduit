//! HTTP proxy inbound on courierust's server engine.
//!
//! This module owns the **single** HTTP proxy implementation of the
//! workspace: [`HttpProxyHandler`] is a [`Handler`], so both listeners in the
//! engine — [`HttpInbound`] (the `http` inbound) and
//! [`MixedInbound`](super::mixed::MixedInbound) (the `mixed` inbound, which
//! owns its accept loop to sniff SOCKS5) — run exactly the same request path
//! through [`serve_proxy_connection`]:
//!
//! * a plain proxy request (absolute-form URI, or origin-form with `Host`)
//!   reaches [`Handler::handle`] through courierust's HTTP/1.1 (and h2c)
//!   engine and is forwarded with correct re-framing ([`super::forward`]);
//! * a `CONNECT` request is answered `200` and the connection is relayed
//!   through the matched outbound.
//!
//! Framing, keep-alive, chunked bodies, the oversized-body `413` and the
//! hop-by-hop handling all come from courierust's server — there is no
//! hand-written HTTP parser here.
//!
//! # Why `CONNECT` is answered before the server engine sees it
//!
//! RFC 9110 §9.3.6 gives `CONNECT` an *authority-form* request target
//! (`host:port`). courierust's request-line parser accepts origin-form,
//! asterisk-form and absolute-form only, and answers `400` to anything else,
//! so the engine never reaches a handler for a `CONNECT` request. The
//! listener therefore peeks the first bytes of every connection without
//! consuming them: a `CONNECT` prologue is served by the bounded path below
//! (head parsed with courierust's own H/1 codec, then a raw relay), and
//! everything else is handed to [`serve_connection`] with the peeked bytes
//! untouched.
//!
//! Inbound authentication is enforced on every request **and** every
//! `CONNECT` tunnel (CWE-306) before anything is proxied.

use crate::common::listener::{Accepted, ConnectionListener, Slot};
use crate::common::stream::SyncStream;
use crate::engine::config::InboundConfig;
use crate::engine::connection_tracker::{ConnectionHandle, ConnectionTracker, TrackedConnection};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::auth::InboundAuth;
use crate::engine::inbound::forward::{self, origin_form, split_authority_path};
use crate::engine::inbound::{InboundListener, bind_tcp_listener, sniff};
use crate::engine::outbound::{OutboundManager, OutboundProxy, TargetAddr};
use crate::engine::routing::{InboundContext, RouteRequest, Router};
use courierust::courierust_body::Body;
use courierust::courierust_h1 as h1;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
};
use courierust::courierust_io::{BufReader, SliceReader};
use courierust::courierust_server::{ConnectionInfo, Handler, ServerConfig, serve_connection};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Cap for a single request head (status line + header list).
pub(crate) const PROXY_MAX_HEAD: usize = 64 * 1024;
/// Cap for a single request body: what a proxy must be able to carry. A
/// larger body is answered `413` by the server before the handler runs.
pub(crate) const PROXY_MAX_BODY: usize = 64 * 1024 * 1024;
/// Read timeout for a proxy connection (request head and body).
pub(crate) const PROXY_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// Budget for the first bytes of a connection (the protocol prologue).
pub(crate) const PROXY_PROLOGUE_TIMEOUT: Duration = Duration::from_secs(30);
/// Includes open tunnels after their handshakes have finished.
pub(crate) const PROXY_MAX_CONNECTIONS: usize = 2048;

/// The server configuration both proxy listeners run with.
pub(crate) fn proxy_server_config() -> ServerConfig {
    ServerConfig {
        read_timeout: Some(PROXY_READ_TIMEOUT),
        max_header_list: PROXY_MAX_HEAD,
        max_body: PROXY_MAX_BODY,
        http2: true,
        tls: None,
        handshake_timeout: None,
        idle_timeout: Some(Duration::from_secs(120)),
        max_connections: PROXY_MAX_CONNECTIONS,
        ..ServerConfig::default()
    }
}

/// Serve one accepted proxy connection.
///
/// The first bytes decide which engine runs: `CONNECT` needs the proxy to
/// answer a request form courierust's parser refuses, everything else is the
/// server's business.
pub(crate) fn serve_proxy_connection(
    Accepted { stream, slot, peer }: Accepted,
    handler: &HttpProxyHandler,
    config: &ServerConfig,
) -> std::result::Result<(), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(PROXY_PROLOGUE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROXY_PROLOGUE_TIMEOUT));

    match peek_connect_head(&stream)? {
        Some(head_len) => {
            let _ = stream.set_read_timeout(Some(PROXY_READ_TIMEOUT));
            let _ = stream.set_write_timeout(Some(PROXY_READ_TIMEOUT));
            serve_connect(stream, slot, handler, head_len, peer)
        }
        None => serve_connection(stream, handler, config).map_err(|e| e.to_string()),
    }
}

/// The `CONNECT` method with its separating space — the shortest prologue
/// that identifies one.
const CONNECT_PREFIX: &[u8] = b"CONNECT ";

/// Peek the connection's head without consuming a byte.
///
/// Returns the head length (through the blank line) when the request is a
/// `CONNECT`, or `None` as soon as the prologue proves it is something else
/// — the server engine then reads the same bytes from the start, including
/// anything the client pipelined behind them.
fn peek_connect_head(stream: &TcpStream) -> std::result::Result<Option<usize>, String> {
    let mut probe = vec![0u8; 2048];
    let deadline = Instant::now() + PROXY_PROLOGUE_TIMEOUT;
    let mut backoff = Duration::from_millis(2);
    loop {
        let available = match stream.peek(&mut probe) {
            Ok(0) => return Ok(None), // the peer closed before saying anything
            Ok(n) => n,
            Err(e) => return Err(format!("failed to peek the request head: {e}")),
        };
        let prefix = &probe[..available];
        if prefix.starts_with(CONNECT_PREFIX) {
            if let Some(end) = find_subsequence(prefix, b"\r\n\r\n") {
                return Ok(Some(end + 4));
            }
        } else if available >= CONNECT_PREFIX.len() {
            return Ok(None);
        }
        if available == PROXY_MAX_HEAD {
            return Err("CONNECT request head exceeds the configured limit".to_string());
        }
        if Instant::now() > deadline {
            return Err("timed out waiting for the request head".to_string());
        }
        if available == probe.len() {
            probe.resize((available * 2).min(PROXY_MAX_HEAD), 0);
            continue;
        }
        // A client that trickles its prologue must not turn this into a
        // busy loop: back off to at most one poll per 50 ms.
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(50));
    }
}

/// Answer a `CONNECT` request and relay the connection.
///
/// The head is the only thing consumed, so payload the client pipelined
/// behind it (a TLS `ClientHello`, typically) reaches the relay untouched.
fn serve_connect(
    mut stream: TcpStream,
    slot: Slot,
    handler: &HttpProxyHandler,
    head_len: usize,
    peer: SocketAddr,
) -> std::result::Result<(), String> {
    let mut head = vec![0u8; head_len];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("failed to read the CONNECT head: {e}"))?;
    let (authority, headers) = match parse_connect_head(&head) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::warn!("Malformed CONNECT request: {e}");
            return write_text(&mut stream, StatusCode::BAD_REQUEST, "Bad Request");
        }
    };

    let Ok(user) = handler.auth.authenticate_http(&headers) else {
        tracing::info!("Rejecting unauthenticated CONNECT request");
        return write_head(
            &mut stream,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            &[
                ("proxy-authenticate", "Basic realm=\"corduit\""),
                ("content-length", "0"),
            ],
        );
    };
    let Some((host, port)) = parse_authority(authority) else {
        tracing::warn!("Invalid CONNECT target: {authority}");
        return write_text(
            &mut stream,
            StatusCode::BAD_REQUEST,
            "Invalid CONNECT request",
        );
    };

    drop(head);
    let destination = host.parse::<IpAddr>().ok();
    let inspect = destination.is_some_and(|ip| handler.router.should_sniff(ip));
    let hint = if inspect {
        write_head(&mut stream, StatusCode::OK, &[])?;
        sniff::peek_name(&stream)
    } else {
        None
    };
    let outbound_tag = handler
        .router
        .route_http(
            &handler.route_request(&host, destination, port, Some(peer), user.as_deref()),
            hint.as_deref(),
            forward::http_context("CONNECT", None, &headers),
        )
        .outbound;
    drop(headers);
    let Some(outbound) = handler.outbound_manager.get_proxy(&outbound_tag) else {
        tracing::error!("Outbound '{outbound_tag}' not found");
        if inspect {
            return Ok(());
        }
        return write_text(
            &mut stream,
            StatusCode::BAD_GATEWAY,
            &format!("Outbound '{outbound_tag}' not found"),
        );
    };

    if outbound.is_reject() {
        if inspect {
            return Ok(());
        }
        return write_text(&mut stream, StatusCode::FORBIDDEN, "Rejected by policy");
    }
    tracing::info!("CONNECT {host}:{port} -> {outbound_tag}");
    if !inspect {
        write_head(&mut stream, StatusCode::OK, &[])?;
    }

    ConnectRelay {
        outbound,
        outbound_tag,
        host,
        port,
        tag: &handler.tag,
    }
    .relay(stream, slot, handler.outbound_manager.connection_tracker());
    Ok(())
}

/// Parse a `CONNECT` request head: the authority-form request line plus the
/// header list.
///
/// The request line is split here rather than handed to
/// [`h1::parse_request_line`] because that parser accepts origin-, asterisk-
/// and absolute-form targets only — the reason this fast path exists at all.
/// Everything after the request line (the header block) is courierust's
/// parser.
fn parse_connect_head(head: &[u8]) -> std::result::Result<(&str, HeaderMap), String> {
    let line_end = head
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| "malformed request line".to_string())?;
    let line = trim_ows(&head[..line_end]);

    let mut parts = line.split(|&b| b == b' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method != b"CONNECT" || target.is_empty() || parts.next().is_some() {
        return Err("malformed CONNECT request line".to_string());
    }
    let version = h1::parse_version(version).map_err(|e| format!("malformed version: {e}"))?;
    if version != Version::HTTP_11 && version != Version::HTTP_10 {
        return Err("CONNECT requires HTTP/1.x".to_string());
    }
    let authority =
        std::str::from_utf8(target).map_err(|_| "non-ASCII CONNECT target".to_string())?;
    if crate::common::text::has_line_breaking_byte(authority) {
        return Err("control character in the CONNECT target".to_string());
    }

    let mut reader = BufReader::new(SliceReader::new(&head[line_end + 1..]), head.len());
    let headers = h1::read_headers(&mut reader).map_err(|e| format!("malformed headers: {e}"))?;
    if forward::ambiguous_headers(&headers) {
        return Err("ambiguous CONNECT headers".into());
    }
    Ok((authority, headers))
}

/// Trim trailing CR/LF and optional whitespace from a line.
fn trim_ows(line: &[u8]) -> &[u8] {
    let mut end = line.len();
    while end > 0 && matches!(line[end - 1], b'\r' | b'\n' | b' ' | b'\t') {
        end -= 1;
    }
    &line[..end]
}

/// Write a response head (no body).
fn write_head(
    stream: &mut TcpStream,
    status: StatusCode,
    headers: &[(&'static str, &str)],
) -> std::result::Result<(), String> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_static(name),
            HeaderValue::from_bytes(value.as_bytes())
                .map_err(|e| format!("invalid response header: {e}"))?,
        );
    }
    let mut out = Vec::with_capacity(128);
    h1::write_response_head(&mut out, status, Version::HTTP_11, &map)
        .map_err(|e| format!("failed to serialize the response head: {e}"))?;
    stream
        .write_all(&out)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to write the response head: {e}"))
}

/// Answer with a plain-text body and close.
fn write_text(
    stream: &mut TcpStream,
    status: StatusCode,
    message: &str,
) -> std::result::Result<(), String> {
    let length = message.len().to_string();
    write_head(
        stream,
        status,
        &[
            ("content-type", "text/plain; charset=utf-8"),
            ("content-length", &length),
            ("connection", "close"),
        ],
    )?;
    stream
        .write_all(message.as_bytes())
        .map_err(|e| format!("failed to write the response body: {e}"))
}

/// Route one `CONNECT` tunnel and track it through the final socket close.
struct ConnectRelay<'a> {
    outbound: Arc<dyn OutboundProxy>,
    outbound_tag: String,
    host: String,
    port: u16,
    tag: &'a str,
}

impl ConnectRelay<'_> {
    fn relay(&self, client: TcpStream, slot: Slot, tracker: Arc<ConnectionTracker>) {
        let ip = self.host.parse::<IpAddr>().ok();
        let tracked = tracker.track(TrackedConnection::new_with_ip(
            self.tag.to_owned(),
            self.outbound_tag.clone(),
            self.host.clone(),
            ip.map(|address| address.to_string()),
            self.port,
            "HTTPS".to_string(),
            "tcp".to_string(),
            "HTTP-CONNECT".to_string(),
            format!("{}:{}", self.host, self.port),
        ));

        let target = match ip {
            Some(address) => TargetAddr::new_ip((address, self.port).into()),
            None => TargetAddr::new_domain(self.host.clone(), self.port),
        };
        let result = crate::engine::outbound::relay_inbound(
            self.outbound.as_ref(),
            client,
            slot,
            &target,
            tracker,
            tracked,
            None,
        );
        if let Err(e) = result {
            tracing::warn!(
                "CONNECT relay via '{}' to {}:{} failed: {}",
                self.outbound_tag,
                self.host,
                self.port,
                e
            );
        }
    }
}

/// A single upstream request owns its relay. A framed response can finish
/// before the origin sends FIN, including when it ignores Connection: close.
struct HttpExchange(ConnectionHandle);

impl Drop for HttpExchange {
    fn drop(&mut self) {
        self.0.connection().cancellation_token().cancel();
    }
}

/// The HTTP proxy surface: authenticate, route, then forward.
///
/// Shared by HTTP listeners and the HTTP side of mixed listeners.
pub(crate) struct HttpProxyHandler {
    tag: String,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
    /// Port this inbound listens on, for `in-port` rules and the connection
    /// list. Captured at bind time, so a config that asked for port 0 reports
    /// the port the OS actually gave it.
    listen_port: u16,
}

impl HttpProxyHandler {
    /// Build the handler for one listener.
    pub(crate) fn new(
        tag: String,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        auth: Arc<InboundAuth>,
        listen_port: u16,
    ) -> Self {
        Self {
            tag,
            router,
            outbound_manager,
            auth,
            listen_port,
        }
    }

    /// The port the mixed listener serves both protocols on.
    pub(crate) fn listen_port(&self) -> u16 {
        self.listen_port
    }

    pub(crate) fn tag(&self) -> &str {
        &self.tag
    }

    fn route_request<'a>(
        &'a self,
        host: &'a str,
        destination: Option<IpAddr>,
        port: u16,
        peer: Option<SocketAddr>,
        user: Option<&'a str>,
    ) -> RouteRequest<'a> {
        RouteRequest {
            domain: destination.is_none().then_some(host),
            dst_ip: destination,
            dst_port: Some(port),
            src_ip: peer.map(|peer| peer.ip().to_canonical()),
            src_port: peer.map(|peer| peer.port()),
            inbound: InboundContext {
                name: Some(&self.tag),
                inbound_type: Some("HTTP"),
                user,
                port: Some(self.listen_port),
            },
            ..RouteRequest::default()
        }
    }

    /// Forward a plain proxy request and return the origin's response.
    fn forward(
        &self,
        req: Request<Body>,
        peer: Option<SocketAddr>,
        user: Option<&str>,
    ) -> Result<Response<Body>> {
        let Some((host, port)) = parse_http_target(&req) else {
            return Ok(error_response(
                StatusCode::BAD_REQUEST,
                "Invalid request target",
            ));
        };

        let destination = host.parse::<IpAddr>().ok();
        let path = origin_form(req.uri.as_str());
        let url = forward::routing_url(false, &host, port, &path);
        let outbound_tag = self
            .router
            .route_http(
                &self.route_request(&host, destination, port, peer, user),
                None,
                forward::http_context(req.method.as_str(), url.as_deref(), &req.headers),
            )
            .outbound;
        tracing::debug!(%host, port, %outbound_tag, "HTTP route");

        let outbound = self
            .outbound_manager
            .get_proxy(&outbound_tag)
            .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;

        if outbound.is_reject() {
            return Ok(error_response(
                StatusCode::BAD_GATEWAY,
                "Rejected by policy",
            ));
        }
        let method = req.method.clone();
        let is_head = method == Method::HEAD;

        let target = match destination {
            Some(address) => TargetAddr::new_ip((address, port).into()),
            None => TargetAddr::new_domain(host.clone(), port),
        };
        let tracker = self.outbound_manager.connection_tracker();
        let tracked = tracker.track(TrackedConnection::new_with_ip(
            self.tag.clone(),
            outbound_tag,
            host.clone(),
            destination.map(|ip| ip.to_string()),
            port,
            "HTTP".to_owned(),
            "tcp".to_owned(),
            "HTTP".to_owned(),
            target.to_string(),
        ));
        let _exchange = HttpExchange(ConnectionHandle::new(tracker, tracked.clone()));
        let (mut client_side, server_side) = forward::mem_duplex(64 * 1024);
        std::thread::Builder::new()
            .name("corduit-http-relay".into())
            .stack_size(crate::common::stream::RELAY_THREAD_STACK)
            .spawn(move || {
                if let Err(error) = outbound.relay_tcp_with_connection(
                    Box::new(server_side),
                    target,
                    Some(tracked.clone()),
                ) && !tracked.cancellation_token().is_cancelled()
                {
                    tracing::debug!(%error, "HTTP relay failed");
                }
            })
            .map_err(|e| Error::network(format!("Failed to spawn relay thread: {e}")))?;
        let body = req.body.as_bytes().unwrap_or_default();

        forward::send_request(
            &mut client_side,
            &method,
            &path,
            &req.headers,
            &host,
            port,
            body,
        )?;

        client_side
            .shutdown(Shutdown::Write)
            .map_err(|e| Error::network(format!("Failed to shutdown write: {e}")))?;

        forward::read_http_response(&mut client_side, is_head)
    }

    fn handle_request(&self, req: Request<Body>, peer: Option<SocketAddr>) -> Response<Body> {
        let Ok(user) = self.auth.authenticate_http(&req.headers) else {
            tracing::info!("Rejecting unauthenticated HTTP request");
            return proxy_auth_required();
        };

        match self.forward(req, peer, user.as_deref()) {
            Ok(resp) => resp,
            Err(e) => {
                tracing::error!("HTTP proxy error: {}", e);
                error_response(StatusCode::BAD_GATEWAY, &format!("Proxy error: {e}"))
            }
        }
    }
}

impl Handler for HttpProxyHandler {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        self.handle_request(req, None)
    }

    fn handle_connected(&self, info: &ConnectionInfo, req: Request<Body>) -> Response<Body> {
        let peer = (info.peer.port() != 0 && !info.peer.ip().is_unspecified()).then_some(info.peer);
        self.handle_request(req, peer)
    }
}

/// HTTP proxy inbound listener.
pub struct HttpInbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    auth: Arc<InboundAuth>,
    ready: Arc<parking_lot::RwLock<bool>>,
    server: Mutex<Option<ConnectionListener>>,
}

impl InboundListener for HttpInbound {
    fn start(&self) -> Result<()> {
        self.start_listener()
    }

    fn stop(&self) -> Result<()> {
        self.stop_listener()
    }

    fn tag(&self) -> &str {
        &self.config.tag
    }
}

impl HttpInbound {
    /// Build the inbound. No socket is bound until [`start`](Self::start).
    pub fn new(
        config: InboundConfig,
        router: Arc<Router>,
        outbound_manager: Arc<OutboundManager>,
        auth: Arc<InboundAuth>,
        ready: Arc<parking_lot::RwLock<bool>>,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            auth,
            ready,
            server: Mutex::new(None),
        }
    }

    fn start_listener(&self) -> Result<()> {
        let mut slot = self.server.lock();
        if slot.is_some() {
            return Ok(());
        }
        let ready = Arc::clone(&self.ready);

        let (listener, addr) = bind_tcp_listener(&self.config.listen, self.config.port, "HTTP")?;
        let handler = Arc::new(HttpProxyHandler::new(
            self.config.tag.clone(),
            Arc::clone(&self.router),
            Arc::clone(&self.outbound_manager),
            Arc::clone(&self.auth),
            addr.port(),
        ));
        let server_config = Arc::new(proxy_server_config());

        let mut server = ConnectionListener::new(listener, addr, PROXY_MAX_CONNECTIONS);
        server
            .start_owned("corduit-http-conn", move |client| {
                if !*ready.read() {
                    return;
                }
                let peer = client.peer;
                if let Err(e) = serve_proxy_connection(client, &handler, &server_config) {
                    tracing::debug!("HTTP connection from {peer} ended: {e}");
                }
            })
            .map_err(|e| Error::network(format!("Failed to serve HTTP inbound on {addr}: {e}")))?;

        *slot = Some(server);
        tracing::info!("HTTP inbound listening on {addr}");
        Ok(())
    }

    fn stop_listener(&self) -> Result<()> {
        tracing::info!(
            "Stopping HTTP inbound on {}:{}",
            self.config.listen,
            self.config.port
        );
        let mut server = self.server.lock().take();
        if let Some(server) = server.as_mut() {
            server.stop();
        }
        Ok(())
    }
}

/// `407 Proxy Authentication Required`, with the challenge a client needs to
/// retry with credentials.
fn proxy_auth_required() -> Response<Body> {
    let mut resp = Response::with_status(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    resp.headers.insert(
        HeaderName::from_static("proxy-authenticate"),
        HeaderValue::from_static("Basic realm=\"corduit\""),
    );
    resp.headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.body = Body::from(b"Proxy authentication required".to_vec());
    resp
}

/// Build a plain-text response.
pub(crate) fn error_response(status: StatusCode, message: &str) -> Response<Body> {
    let mut resp = Response::with_status(status);
    resp.headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.body = Body::from(message.as_bytes().to_vec());
    resp
}

/// Parse a CONNECT authority (`host:port` or `[v6]:port`).
pub(crate) fn parse_authority(authority: &str) -> Option<(String, u16)> {
    split_host_port(authority, 443)
}

/// This relay writes plaintext HTTP. Require CONNECT for HTTPS to avoid
/// sending a secure request in the clear, even on a nonstandard port.
fn parse_http_target(req: &Request<Body>) -> Option<(String, u16)> {
    let target = req.uri.as_str();
    if target.contains(['#', '\\']) || forward::ambiguous_headers(&req.headers) {
        return None;
    }
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, _path) = split_authority_path(rest);
        return split_host_port(authority, 80);
    }
    if (target.starts_with('/') || target == "*")
        && let Some(host_header) = req.headers.get("host").and_then(|v| v.to_str().ok())
    {
        return split_host_port(host_header.trim(), 80);
    }
    None
}

fn split_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    forward::authority(authority, Some(default_port)).map(|(host, port)| (host.to_owned(), port))
}

/// Find the first occurrence of `needle` in `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    #[test]
    fn oversized_connect_head_is_rejected_without_waiting_for_timeout() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let worker = std::thread::spawn(move || {
            client
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = vec![b'x'; PROXY_MAX_HEAD];
            head[..CONNECT_PREFIX.len()].copy_from_slice(CONNECT_PREFIX);
            client.write_all(&head).unwrap();
            client
        });
        let started = Instant::now();
        assert!(peek_connect_head(&server).unwrap_err().contains("limit"));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(worker.join().unwrap());
    }

    use super::*;

    #[test]
    fn parses_connect_authority_forms() {
        assert_eq!(
            parse_authority("example.com:443"),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            parse_authority("example.com"),
            Some(("example.com".to_string(), 443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443"),
            Some(("2001:db8::1".to_string(), 8443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]"),
            Some(("2001:db8::1".to_string(), 443))
        );
        assert_eq!(parse_authority("2001:db8::1"), None);
        assert_eq!(parse_authority(""), None);
        for bad in [
            "[::1]tail",
            "[example.org]",
            "host:+443",
            "host:0",
            ":80",
            "host@other",
            "host#x",
            "host/path",
            "/host:443",
            "//host:443",
        ] {
            assert_eq!(parse_authority(bad), None, "{bad}");
            assert_eq!(split_host_port(bad, 80), None, "{bad}");
        }
        assert_eq!(
            forward::routing_url(false, "::1", 80, "/?q=1").as_deref(),
            Some("http://[::1]/?q=1")
        );
        assert_eq!(
            forward::routing_url(true, "::1", 8443, "/").as_deref(),
            Some("https://[::1]:8443/")
        );
    }

    #[test]
    fn parses_absolute_and_origin_form_targets() {
        assert_eq!(origin_form("http://example.com"), "/");
        assert_eq!(origin_form("http://[::1]:8080?x=1"), "/?x=1");
        assert_eq!(origin_form("http://example.com/p%2F?q=1"), "/p%2F?q=1");
        assert_eq!(origin_form("/a?b=1"), "/a?b=1");
        let abs = Request::new(Method::GET, "http://example.com:8080/a?b=1");
        assert_eq!(
            parse_http_target(&abs),
            Some(("example.com".to_string(), 8080))
        );

        let mut origin = Request::new(Method::GET, "/a?b=1");
        origin.headers.insert(
            HeaderName::from_static("host"),
            HeaderValue::from_static("example.com"),
        );
        assert_eq!(
            parse_http_target(&origin),
            Some(("example.com".to_string(), 80))
        );

        let bare = Request::new(Method::GET, "/a");
        assert_eq!(parse_http_target(&bare), None);
        origin.headers.append(
            HeaderName::from_static("host"),
            HeaderValue::from_static("other.test"),
        );
        assert_eq!(parse_http_target(&origin), None);
        for bad in [
            "https://example.org:8443/a",
            "http://example.org/a#fragment",
            "http://example.org/a\\b",
            "http://[::1]bad/a",
        ] {
            assert_eq!(parse_http_target(&Request::new(Method::GET, bad)), None);
        }
    }

    #[test]
    fn parses_a_connect_head_with_the_codec() {
        let head = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic x\r\n\r\n";
        let (authority, headers) = parse_connect_head(head).expect("head parses");
        assert_eq!(authority, "example.com:443");
        assert_eq!(
            headers.get("host").and_then(|v| v.to_str().ok()),
            Some("example.com:443")
        );
        assert!(headers.contains_key("proxy-authorization"));
    }

    #[test]
    fn refuses_malformed_connect_heads() {
        assert!(parse_connect_head(b"GET / HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_head(b"CONNECT a:1 HTTP/1.1 extra\r\n\r\n").is_err());
        assert!(parse_connect_head(b"CONNECT a:1 HTTP/1.1\r\n\r\n").is_ok());
        assert!(parse_connect_head(b"CONNECT a:1 HTTP/1.1\r\n").is_err());
        assert!(parse_connect_head(b"CONNECT \x00a HTTP/1.1\r\n\r\n").is_err());
        for name in ["Host", "User-Agent", "Proxy-Authorization"] {
            let head = format!("CONNECT a:1 HTTP/1.1\r\n{name}: a\r\n{name}: b\r\n\r\n");
            assert!(parse_connect_head(head.as_bytes()).is_err(), "{name}");
        }
    }

    #[test]
    fn finds_the_head_terminator() {
        // "CONNECT a:443 HTTP/1.1" is 22 bytes: the blank line starts at 22.
        assert_eq!(
            find_subsequence(b"CONNECT a:443 HTTP/1.1\r\n\r\n", b"\r\n\r\n"),
            Some(22)
        );
        assert_eq!(find_subsequence(b"partial", b"\r\n\r\n"), None);
    }
}
