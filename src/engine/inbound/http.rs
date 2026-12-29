//! HTTP proxy inbound on courierust's server engine.
//!
//! This module owns the **single** HTTP proxy implementation of the
//! workspace. Both listeners use [`HttpProxyHandler`] in the
//! engine — [`HttpInbound`] (the `http` inbound) and
//! [`MixedInbound`](super::mixed::MixedInbound) (the `mixed` inbound, which
//! owns its accept loop to sniff SOCKS5) — run exactly the same request path
//! through [`serve_proxy_connection`]:
//!
//! * a plain proxy request (absolute-form URI, or origin-form with `Host`)
//!   reaches the connection handler through courierust's HTTP/1.1 server
//!   or its HTTP/2 codec and is re-framed by [`super::forward`];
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
//! listener therefore peeks the first bytes without consuming them. A
//! `CONNECT` uses the bounded path below, the HTTP/2 preface selects the
//! stream driver and HTTP/1.x goes to [`serve_connection`].
//!
//! Inbound authentication is enforced on every request **and** every
//! `CONNECT` tunnel (CWE-306) before anything is proxied.

use crate::common::listener::{Accepted, ConnectionListener, Slot, SocketHandshake};
use crate::common::stream::SyncStream;
use crate::engine::config::InboundConfig;
use crate::engine::connection_tracker::{ConnectionHandle, ConnectionTracker, TrackedConnection};
use crate::engine::error::{Error, Result};
use crate::engine::inbound::ProxyAccess;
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
use courierust::courierust_server::{ServerConfig, TunnelPlan, TunnelReply, serve_connection};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub(super) mod h2;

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
        // The synchronous response callback cannot withhold a single h2c
        // reply. Dispatch prior knowledge and Upgrade through h2::serve.
        http2: false,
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
    handler: &Arc<HttpProxyHandler>,
    config: &ServerConfig,
) -> std::result::Result<(), String> {
    let prologue = peek_prologue(
        &slot
            .handshake(&stream, PROXY_PROLOGUE_TIMEOUT)
            .map_err(|e| e.to_string())?,
    )?;
    if let Prologue::Connect(head_len) = prologue {
        let _ = stream.set_read_timeout(Some(PROXY_READ_TIMEOUT));
        let _ = stream.set_write_timeout(Some(PROXY_READ_TIMEOUT));
        return serve_connect(stream, slot, handler, head_len, peer);
    }
    let connection = |stream| HttpConnection {
        socket: Arc::new(stream),
        proxy: handler.clone(),
        slot: Arc::new(slot),
        peer,
        owner: Default::default(),
    };
    if matches!(prologue, Prologue::H2) {
        h2::serve(&connection(stream), None).map_err(|e| e.to_string())
    } else {
        let handle = connection(stream.try_clone().map_err(|e| e.to_string())?);
        serve_connection(stream, &handle, config).map_err(|e| e.to_string())
    }
}

#[derive(Clone)]
struct HttpConnection {
    socket: Arc<TcpStream>,
    proxy: Arc<HttpProxyHandler>,
    slot: Arc<Slot>,
    peer: SocketAddr,
    owner: crate::engine::process::ConnectionOwner,
}

impl courierust::courierust_server::Handler for HttpConnection {
    fn handle(&self, req: Request<Body>) -> Response<Body> {
        self.proxy
            .handle_request(req, self, PROXY_MAX_BODY)
            .unwrap_or_else(|| {
                forward::silent_drop(&self.socket, &self.slot);
                // The HTTP/1 transport has already been shut down.
                Response::with_status(StatusCode::FORBIDDEN)
            })
    }

    fn tunnel(&self, req: &Request<Body>) -> TunnelReply {
        match h2::upgrade(self, req) {
            TunnelReply::Pass if req.method == Method::HEAD => (),
            reply => return reply,
        }
        let Some(request) = buffered_request(req) else {
            return TunnelReply::Refuse(error_response(
                StatusCode::BAD_REQUEST,
                "Invalid HEAD body",
            ));
        };
        let mut response = self.handle(request);
        if !matches!(response.body, Body::Empty)
            || matches!(response.status.as_u16(), 204 | 205 | 304)
        {
            return TunnelReply::Refuse(response);
        }
        // Courierust's HTTP/1 writer replaces an empty response's Content-Length
        // with zero. Send the origin's HEAD metadata through its head-only
        // writer and close this connection. Never allocate the advertised size.
        response.headers.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("close"),
        );
        TunnelReply::Accept(TunnelPlan {
            status: response.status,
            headers: response.headers,
            service: Arc::new(|_| {}),
        })
    }
}

// Handler::tunnel borrows the request. Share the existing body allocation.
fn buffered_request(req: &Request<Body>) -> Option<Request<Body>> {
    Some(Request {
        method: req.method.clone(),
        uri: req.uri.clone(),
        headers: req.headers.clone(),
        version: req.version,
        body: match &req.body {
            Body::Empty => Body::Empty,
            Body::Bytes(bytes) => Body::Bytes(bytes.clone()),
            _ => return None,
        },
    })
}

/// The `CONNECT` method with its separating space — the shortest prologue
/// that identifies one.
const CONNECT_PREFIX: &[u8] = b"CONNECT ";

#[derive(Debug)]
enum Prologue {
    Connect(usize),
    H2,
    Http,
}

/// Eight bytes distinguish both special cases. The h2 driver consumes and
/// validates the entire preface even when it arrives in fragments.
fn peek_prologue(stream: &SocketHandshake<'_>) -> std::result::Result<Prologue, String> {
    let mut probe = vec![0u8; 2048];
    let mut backoff = Duration::from_millis(2);
    loop {
        let available = match stream.peek(&mut probe) {
            Ok(0) => return Ok(Prologue::Http),
            Ok(n) => n,
            Err(e) => return Err(format!("failed to peek the request head: {e}")),
        };
        let prefix = &probe[..available];
        if prefix.starts_with(CONNECT_PREFIX) {
            if let Some(end) = find_subsequence(prefix, b"\r\n\r\n") {
                return Ok(Prologue::Connect(end + 4));
            }
        } else if prefix.starts_with(b"PRI * HT") {
            return Ok(Prologue::H2);
        } else if available >= CONNECT_PREFIX.len() {
            return Ok(Prologue::Http);
        }
        if available == PROXY_MAX_HEAD {
            return Err("CONNECT request head exceeds the configured limit".to_string());
        }
        if available == probe.len() {
            probe.resize((available * 2).min(PROXY_MAX_HEAD), 0);
            continue;
        }
        // A client that trickles its prologue must not turn this into a
        // busy loop: back off to at most one poll per 50 ms.
        stream.wait_for_more(backoff).map_err(|e| e.to_string())?;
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
    let (destination, headers) = match parse_connect_head(&head) {
        Ok(parsed) => parsed,
        Err(e) => {
            tracing::warn!("Malformed CONNECT request: {e}");
            return write_text(&mut stream, StatusCode::BAD_REQUEST, "Bad Request");
        }
    };

    let Ok(user) = handler.access.auth.authenticate_http(&headers) else {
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
    drop(head);
    relay_connect(
        Accepted { stream, slot, peer },
        &handler.router,
        &handler.outbound_manager,
        handler.inbound(user.as_deref()),
        destination,
        headers,
        #[cfg(feature = "tls-mitm")]
        handler.access.cleartext.as_ref(),
    )
}

/// Relay only after the listener has checked the request framing, credentials
/// and destination. An inspection exclusion still goes through normal routing.
pub(super) fn relay_connect(
    Accepted {
        mut stream,
        slot,
        peer,
    }: Accepted,
    router: &Router,
    manager: &OutboundManager,
    inbound: InboundContext<'_>,
    (host, port): (String, u16),
    headers: HeaderMap,
    #[cfg(feature = "tls-mitm")] cleartext: Option<&super::mitm::Cleartext>,
) -> std::result::Result<(), String> {
    let destination = host.parse::<IpAddr>().ok();
    let selection = router.tcp_sniffer(
        peer.ip(),
        None,
        destination,
        destination.is_none().then_some(host.as_str()),
        false,
        port,
    );
    let inspect = selection.tcp();
    #[cfg(feature = "tls-mitm")]
    let policy = cleartext.and_then(|scope| scope.origin(&host, port).map(|name| (scope, name)));
    #[cfg(feature = "tls-mitm")]
    let inspect = inspect || policy.is_some();
    let mut observation = if inspect {
        write_head(&mut stream, StatusCode::OK, &[])?;
        sniff::peek(&stream).unwrap_or_default()
    } else {
        Default::default()
    };
    let owner = router.tcp_identity(None, peer, &stream);
    let request = RouteRequest {
        domain: destination.is_none().then_some(host.as_str()),
        dst_ip: destination,
        dst_port: Some(port),
        src_ip: Some(peer.ip().to_canonical()),
        src_port: Some(peer.port()),
        inbound,
        ..RouteRequest::default()
    }
    .with_owner(&owner);
    #[cfg(feature = "tls-mitm")]
    if let Some((scope, name)) = policy
        && observation.http_head.is_some()
    {
        return scope
            .tunnel(
                Accepted { stream, slot, peer },
                name,
                request,
                router,
                manager,
                None,
            )
            .map_err(|e| e.to_string());
    }
    let current = if selection.tcp() {
        router.tcp_sniffer(peer.ip(), None, destination, request.domain, false, port)
    } else {
        selection
    };
    let replacement = router.apply_sniffer(selection.intersect(current), &mut observation);
    let decision = router.route_sniffed(
        &request,
        &observation,
        Some(forward::http_context("CONNECT", None, &headers)),
        replacement.as_deref(),
        manager,
    );
    let outbound_tag = decision.outbound;
    drop(headers);
    let Some(outbound) = manager.get_proxy(&outbound_tag) else {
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
        if decision.reject_drop {
            forward::silent_drop(&stream, &slot);
            return Ok(());
        }
        if inspect && decision.reject_tinygif {
            return forward::tunnel_tiny_gif(&mut stream, &observation).map_err(|e| e.to_string());
        }
        if inspect {
            return Ok(());
        }
        return write_text(&mut stream, StatusCode::FORBIDDEN, "Rejected by policy");
    }
    let host = replacement.unwrap_or(host);
    tracing::info!("CONNECT {host}:{port} -> {outbound_tag}");
    if !inspect {
        write_head(&mut stream, StatusCode::OK, &[])?;
    }

    ConnectRelay {
        outbound,
        outbound_tag,
        host,
        port,
        tag: inbound.name.unwrap_or_default(),
    }
    .relay(
        Accepted { stream, slot, peer },
        manager.connection_tracker(),
    );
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
fn parse_connect_head(head: &[u8]) -> std::result::Result<((String, u16), HeaderMap), String> {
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
    if forward::ambiguous_headers(&headers)
        || headers.contains_key("content-length")
        || headers.contains_key("transfer-encoding")
    {
        return Err("ambiguous CONNECT headers".into());
    }
    let (host, port) = parse_authority(authority).ok_or("invalid CONNECT authority")?;
    // HTTP/1.0 may omit Host. When present, it must identify the same
    // endpoint, including the port. Compare IPv6 addresses by value.
    if let Some(value) = headers.get("host") {
        let (name, requested) = value
            .to_str()
            .ok()
            .and_then(|s| forward::authority(s, Some(443)))
            .ok_or("invalid CONNECT Host")?;
        let same = if host.contains(':') {
            host.parse::<std::net::Ipv6Addr>().ok() == name.parse::<std::net::Ipv6Addr>().ok()
        } else {
            host.strip_suffix('.')
                .unwrap_or(&host)
                .eq_ignore_ascii_case(name.strip_suffix('.').unwrap_or(name))
        };
        if !same || requested != port {
            return Err("CONNECT Host does not match target".into());
        }
    } else if version == Version::HTTP_11 {
        return Err("missing CONNECT Host".into());
    }
    Ok(((host, port), headers))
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
    fn relay(&self, client: Accepted, tracker: Arc<ConnectionTracker>) {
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
    access: Arc<ProxyAccess>,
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
        access: Arc<ProxyAccess>,
        listen_port: u16,
    ) -> Self {
        Self {
            tag,
            router,
            outbound_manager,
            access,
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

    fn inbound<'a>(&'a self, user: Option<&'a str>) -> InboundContext<'a> {
        InboundContext {
            name: Some(&self.tag),
            inbound_type: Some("HTTP"),
            user,
            port: Some(self.listen_port),
        }
    }

    fn route_request<'a>(
        &'a self,
        host: &'a str,
        destination: Option<IpAddr>,
        port: u16,
        client: &'a HttpConnection,
        user: Option<&'a str>,
    ) -> RouteRequest<'a> {
        // Authentication precedes the OS lookup. HTTP keep-alive and HTTP/2
        // share the socket identity, while routing each request separately.
        let request = RouteRequest {
            domain: destination.is_none().then_some(host),
            dst_ip: destination,
            dst_port: Some(port),
            src_ip: Some(client.peer.ip().to_canonical()),
            src_port: Some(client.peer.port()),
            inbound: self.inbound(user),
            ..RouteRequest::default()
        };
        match self.router.cached_identity(
            None,
            request.network,
            client.peer,
            || client.socket.local_addr().ok(),
            &client.owner,
        ) {
            Some(owner) => request.with_owner(owner),
            None => request,
        }
    }

    /// Forward a plain proxy request and return the origin's response.
    fn forward(
        &self,
        req: Request<Body>,
        client: &HttpConnection,
        user: Option<&str>,
        response_budget: usize,
    ) -> Result<Option<Response<Body>>> {
        let Some((host, port)) = parse_http_target(&req) else {
            return Ok(Some(error_response(
                StatusCode::BAD_REQUEST,
                "Invalid request target",
            )));
        };

        let method = req.method.clone();
        #[cfg(feature = "tls-mitm")]
        let mut req = req;
        let destination = host.parse::<IpAddr>().ok();
        let path = origin_form(req.uri.as_str());
        #[cfg(feature = "tls-mitm")]
        let origin = self
            .access
            .cleartext
            .as_ref()
            .and_then(|scope| scope.origin(&host, port).map(|name| (scope, name)));
        #[cfg(feature = "tls-mitm")]
        let mut policy = origin
            .as_ref()
            .and_then(|(scope, name)| scope.buffered(name, port, &method, &path, &req.headers));
        #[cfg(feature = "tls-mitm")]
        if let Some(policy) = &mut policy
            && let Some(reply) = policy.request(&mut req.headers, &mut req.body)?
        {
            return Ok(Some(reply));
        }
        #[cfg(feature = "tls-mitm")]
        let path = policy.as_ref().map_or(path.as_ref(), |p| p.path());
        #[cfg(not(feature = "tls-mitm"))]
        let path = path.as_ref();
        let url = forward::routing_url(false, &host, port, path);
        let decision = self.router.route_http(
            &self.route_request(&host, destination, port, client, user),
            None,
            forward::http_context(req.method.as_str(), url.as_deref(), &req.headers),
        );
        let outbound_tag = decision.outbound;
        tracing::debug!(%host, port, %outbound_tag, "HTTP route");

        let outbound = self
            .outbound_manager
            .get_proxy(&outbound_tag)
            .ok_or_else(|| Error::config(format!("Outbound '{outbound_tag}' not found")))?;

        if outbound.is_reject() {
            if decision.reject_drop {
                return Ok(None);
            }
            if decision.reject_tinygif {
                return Ok(Some(forward::tiny_gif(req.method == Method::HEAD)));
            }
            return Ok(Some(error_response(
                StatusCode::BAD_GATEWAY,
                "Rejected by policy",
            )));
        }
        let is_head = method == Method::HEAD;
        let body = req.body.as_bytes().unwrap_or_default();
        let head =
            forward::build_request_head(&method, path, &req.headers, &host, port, body.len());
        if head.len() > PROXY_MAX_HEAD {
            return Ok(Some(error_response(
                StatusCode::BAD_REQUEST,
                "Forwarded HTTP request head exceeds limit",
            )));
        }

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
        forward::send_request(&mut client_side, &head, body)?;
        drop(head);
        drop(req);

        client_side
            .shutdown(Shutdown::Write)
            .map_err(|e| Error::network(format!("Failed to shutdown write: {e}")))?;

        #[cfg(feature = "tls-mitm")]
        let limit = |length| {
            policy.as_ref().map_or(response_budget, |p| {
                p.response_limit(response_budget, length)
            })
        };
        #[cfg(not(feature = "tls-mitm"))]
        let limit = |_| response_budget;
        let response = forward::read_http_response(&mut client_side, is_head, limit)?;
        #[cfg(feature = "tls-mitm")]
        if let Some(policy) = &mut policy {
            return policy.response(response).map(Some);
        }
        Ok(Some(response))
    }

    fn handle_request(
        &self,
        req: Request<Body>,
        client: &HttpConnection,
        response_budget: usize,
    ) -> Option<Response<Body>> {
        let Ok(user) = self.access.auth.authenticate_http(&req.headers) else {
            tracing::info!("Rejecting unauthenticated HTTP request");
            return Some(proxy_auth_required());
        };

        match self.forward(req, client, user.as_deref(), response_budget) {
            Ok(resp) => resp,
            Err(e) => {
                tracing::error!("HTTP proxy error: {}", e);
                Some(error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("Proxy error: {e}"),
                ))
            }
        }
    }
}

/// HTTP proxy inbound listener.
pub struct HttpInbound {
    config: InboundConfig,
    router: Arc<Router>,
    outbound_manager: Arc<OutboundManager>,
    access: Arc<ProxyAccess>,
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
        access: Arc<ProxyAccess>,
        ready: Arc<parking_lot::RwLock<bool>>,
    ) -> Self {
        Self {
            config,
            router,
            outbound_manager,
            access,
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
            Arc::clone(&self.access),
            addr.port(),
        ));
        let server_config = Arc::new(proxy_server_config());

        let mut server = ConnectionListener::new(listener, addr, PROXY_MAX_CONNECTIONS);
        server
            .start_with_handshake("corduit-http-conn", move |client| {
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
    use std::time::Instant;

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
        let accepted = Accepted::for_test(server);
        let handshake = accepted
            .slot
            .handshake(&accepted.stream, PROXY_PROLOGUE_TIMEOUT)
            .unwrap();
        assert!(peek_prologue(&handshake).unwrap_err().contains("limit"));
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
        assert_eq!(authority, ("example.com".into(), 443));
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
        assert!(parse_connect_head(b"CONNECT a:1 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_head(b"CONNECT a:1 HTTP/1.0\r\n\r\n").is_ok());
        assert!(parse_connect_head(b"CONNECT a:443 HTTP/1.1\r\nHost: A.\r\n\r\n").is_ok());
        assert!(
            parse_connect_head(b"CONNECT [::1]:80 HTTP/1.1\r\nHost: [0::1]:80\r\n\r\n").is_ok()
        );
        assert!(
            parse_connect_head(b"CONNECT [::1]:80 HTTP/1.1\r\nHost: [::2]:80\r\n\r\n").is_err()
        );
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
