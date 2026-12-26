//! Courierust HTTP transport. With a profile or a captured physical network,
//! resolve each origin in Corduit and pass the connected socket to Courierust.
//! Its pooled client resolves hostnames through the OS, so it is used only
//! when there is no DNS override. CONNECT leaves resolution to the proxy.

use super::socket::DialContext;
use courierust::courierust_body::Body;
use courierust::courierust_client::h1::H1Connection;
use courierust::courierust_client::{Client, ClientConfig, TlsSettings};
use courierust::courierust_error::{Error as CourierError, ErrorKind as CourierErrorKind};
use courierust::courierust_http::uri::Url;
use courierust::courierust_http::{HeaderMap, Method, Request, Response};
use courierust::courierust_tls::{TlsConnector, TlsVersion};
use std::fmt;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::roots::{TlsCache, system_root_store};

/// Upper bound for a single response body (64 MiB). Subscription files and
/// rule sets are small; this only guards against a hostile server streaming
/// unbounded data.
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Maximum redirect hops before giving up.
const MAX_REDIRECTS: u8 = 8;

/// Cap for an HTTP response head (status line + headers).
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Cap for a CONNECT response head from a proxy.
const MAX_CONNECT_HEAD_BYTES: usize = 8192;

/// Error type for the HTTP client.
#[derive(Debug)]
pub enum HttpError {
    /// The URL could not be parsed or uses an unsupported scheme.
    InvalidUrl(String),
    /// Host resolution failed.
    Dns(String),
    /// TCP connection failed.
    Connect(String),
    /// TLS handshake failed.
    Tls(String),
    /// The proxy CONNECT tunnel could not be established.
    Proxy(String),
    /// The HTTP request could not be sent.
    Request(String),
    /// The response was malformed or could not be read.
    InvalidResponse(String),
    /// The server did not respond within the configured timeout.
    Timeout,
    /// The response body exceeded the configured limit.
    BodyTooLarge,
    /// Too many redirects were encountered.
    TooManyRedirects,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidUrl(e) => write!(f, "invalid URL: {e}"),
            HttpError::Dns(e) => write!(f, "DNS resolution failed: {e}"),
            HttpError::Connect(e) => write!(f, "connection failed: {e}"),
            HttpError::Tls(e) => write!(f, "TLS handshake failed: {e}"),
            HttpError::Proxy(e) => write!(f, "proxy error: {e}"),
            HttpError::Request(e) => write!(f, "request failed: {e}"),
            HttpError::InvalidResponse(e) => write!(f, "invalid response: {e}"),
            HttpError::Timeout => write!(f, "request timed out"),
            HttpError::BodyTooLarge => write!(f, "response body too large"),
            HttpError::TooManyRedirects => write!(f, "too many redirects"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<CourierError> for HttpError {
    fn from(e: CourierError) -> Self {
        match e.kind {
            CourierErrorKind::Timeout => HttpError::Timeout,
            CourierErrorKind::UnexpectedEof => {
                HttpError::InvalidResponse(format!("connection closed: {e}"))
            }
            CourierErrorKind::Overflow => HttpError::BodyTooLarge,
            other => HttpError::Request(format!("{other:?}: {e}")),
        }
    }
}

/// A fully-read HTTP response.
#[derive(Debug)]
pub struct HttpResponse {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl HttpResponse {
    /// The numeric status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// `true` for 2xx status codes.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Response headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Raw response body bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.body
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.body
    }

    /// Consume the response and return the body as `String`.
    pub fn text(self) -> Result<String, HttpError> {
        String::from_utf8(self.body)
            .map_err(|e| HttpError::InvalidResponse(format!("body is not UTF-8: {e}")))
    }
}

/// A minimal HTTP client.
///
/// `Debug` is hand-written because courierust's `Client` does not implement
/// it (it is an `Arc` wrapper around pool state).
pub struct HttpClient {
    timeout: Duration,
    proxy: Option<SocketAddr>,
    client: TlsCache<Client>,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("timeout", &self.timeout)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl Default for HttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient {
    /// Create a client with a 30 second timeout, TLS from the system root
    /// store, and no proxy.
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            proxy: None,
            client: TlsCache::new(),
        }
    }

    pub(crate) fn download(
        url: &str,
        max_body: usize,
        timeout: Duration,
        dial: &DialContext,
    ) -> Result<HttpResponse, HttpError> {
        let dial = dial.snapshot();
        socket_get(
            url,
            timeout,
            max_body.min(MAX_BODY_BYTES),
            |origin, deadline| {
                dial.connect_host(&origin.host, origin.port, remaining(deadline)?)
                    .map_err(|error| HttpError::Connect(error.to_string()))
            },
        )
    }

    /// Set the per-request timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.client = TlsCache::new();
        self.timeout = timeout;
        self
    }

    /// Route requests through a plain HTTP proxy (CONNECT tunneling).
    pub fn with_proxy(mut self, proxy: SocketAddr) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Perform a GET request, following up to `MAX_REDIRECTS` redirects.
    pub fn get(&self, url: &str) -> Result<HttpResponse, HttpError> {
        self.get_bytes(url)
    }

    /// Perform a GET request, following up to `MAX_REDIRECTS` redirects.
    pub fn get_bytes(&self, url: &str) -> Result<HttpResponse, HttpError> {
        if let Some(proxy) = self.proxy {
            return socket_get(url, self.timeout, MAX_BODY_BYTES, |origin, deadline| {
                let mut tcp = super::socket::connect(&proxy, remaining(deadline)?)
                    .map_err(|e| HttpError::Proxy(format!("connect to {proxy}: {e}")))?;
                establish_connect_tunnel(&mut tcp, &origin.host, origin.port, deadline)?;
                Ok(tcp)
            });
        }
        let dial = DialContext::current().snapshot();
        if dial.needs_socket_transport() {
            return Self::download(url, MAX_BODY_BYTES, self.timeout, &dial);
        }
        follow_redirects(url, self.timeout, |current, deadline| {
            let client = self.client.current(|now| build_client(self.timeout, now));
            let request = Request::new(Method::GET, current.path_and_query.clone());
            let response = client.execute_built(
                &current.to_string(),
                request,
                Default::default(),
                Some(remaining(deadline)?),
            )?;
            collect_response(response, MAX_BODY_BYTES)
        })
    }
}

/// Parse an HTTP authority with an optional default port. Callers apply any
/// additional hostname or listener restrictions after parsing.
pub(crate) fn authority(value: &str, default_port: Option<u16>) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?)
        };
        (host, port)
    } else {
        let (host, port) = value
            .split_once(':')
            .map_or((value, None), |(h, p)| (h, Some(p)));
        if host.is_empty()
            || host.contains(['[', ']', '@', '/', '?', '#', '\\'])
            || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return None;
        }
        (host, port)
    };
    let port = match port {
        None => default_port?,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        _ => return None,
    };
    (port != 0).then_some((host, port))
}

pub(crate) fn routing_url(tls: bool, host: &str, port: u16, path: &str) -> Option<String> {
    use std::fmt::Write;
    if !path.starts_with('/') {
        return None;
    }
    let mut url = String::with_capacity(host.len() + path.len() + 16);
    url.push_str(if tls { "https://" } else { "http://" });
    let ipv6 = host.contains(':');
    if ipv6 {
        url.push('[');
    }
    url.push_str(host);
    if ipv6 {
        url.push(']');
    }
    if port != if tls { 443 } else { 80 } {
        write!(url, ":{port}").ok()?;
    }
    url.push_str(path);
    Some(url)
}

pub(crate) fn parse_url(input: &str) -> Result<Url, HttpError> {
    if input.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\') {
        return Err(HttpError::InvalidUrl("unsafe URL character".into()));
    }
    let url = Url::parse(input).map_err(|_| HttpError::InvalidUrl("invalid HTTP URL".into()))?;
    if url.userinfo.is_some() || url.port == 0 || url.host.is_empty() {
        return Err(HttpError::InvalidUrl("invalid HTTP authority".into()));
    }
    Ok(url)
}

fn remaining(deadline: Instant) -> Result<Duration, HttpError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(HttpError::Timeout)
}

fn build_client(timeout: Duration, now: i64) -> Client {
    let tls = TlsSettings {
        roots: system_root_store().clone(),
        verify: true,
        alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        now,
        min_version: TlsVersion::Tls12,
        max_version: TlsVersion::Tls13,
        identity: None,
        profile: None,
    };
    Client::with_config(ClientConfig {
        http2: true,
        max_redirects: 0,
        max_body: MAX_BODY_BYTES,
        max_header_list: MAX_HEAD_BYTES,
        connect_timeout: Some(timeout),
        read_timeout: Some(timeout),
        handshake_timeout: Some(timeout),
        tls: Some(tls),
        ..Default::default()
    })
}

pub(crate) fn shared_tls_connector() -> Arc<TlsConnector> {
    static CONNECTOR: TlsCache<Arc<TlsConnector>> = TlsCache::new();
    CONNECTOR.current(|now| {
        Arc::new(TlsConnector::new(
            courierust::courierust_tls::ClientConfig {
                roots: system_root_store().clone(),
                verify: true,
                alpn: vec![b"http/1.1".to_vec()],
                now,
                min_version: TlsVersion::Tls12,
                max_version: TlsVersion::Tls13,
                identity: None,
                profile: None,
            },
        ))
    })
}

fn collect_response(resp: Response<Body>, max_body: usize) -> Result<HttpResponse, HttpError> {
    let status = resp.status.as_u16();
    let body = resp
        .body
        .collect_limited(max_body)
        .map_err(HttpError::from)?;

    Ok(HttpResponse {
        status,
        headers: resp.headers,
        body: body.into_vec(),
    })
}

fn socket_get(
    url: &str,
    timeout: Duration,
    max_body: usize,
    dial: impl Fn(&Url, Instant) -> Result<TcpStream, HttpError>,
) -> Result<HttpResponse, HttpError> {
    follow_redirects(url, timeout, |current, deadline| {
        let stream = dial(current, deadline)?;
        let request = Request::new(Method::GET, current.path_and_query.clone());
        send_once(current, stream, deadline, max_body, &request)
    })
}

/// Send exactly one request. Authenticated writes must never follow redirects.
pub(crate) fn send_once(
    current: &Url,
    stream: TcpStream,
    deadline: Instant,
    max_body: usize,
    request: &Request<Body>,
) -> Result<HttpResponse, HttpError> {
    let tls = (current.scheme == "https").then(shared_tls_connector);
    send_connected(current, stream, deadline, max_body, request, tls.as_deref())
}

/// Use the caller's trust store for a single HTTP/1 exchange. A mismatch
/// between transport and scheme must never downgrade an HTTPS request.
pub(crate) fn send_connected(
    current: &Url,
    stream: TcpStream,
    deadline: Instant,
    max_body: usize,
    request: &Request<Body>,
    tls: Option<&TlsConnector>,
) -> Result<HttpResponse, HttpError> {
    if (current.scheme == "https") != tls.is_some() {
        return Err(HttpError::InvalidUrl(
            "scheme and transport disagree".into(),
        ));
    }
    let timeout = remaining(deadline)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| HttpError::Connect(e.to_string()))?;
    let config = ClientConfig {
        max_body,
        max_header_list: MAX_HEAD_BYTES,
        read_timeout: Some(timeout),
        handshake_timeout: Some(timeout),
        ..ClientConfig::default()
    };
    let mut connection = H1Connection::from_socket(stream, tls, &current.host, &config)?;
    connection.set_read_deadline(Some(remaining(deadline)?))?;
    let response = collect_response(
        connection.send(request, &config, &current.authority(), false)?,
        max_body,
    )?;
    remaining(deadline)?;
    Ok(response)
}

fn follow_redirects(
    url: &str,
    timeout: Duration,
    mut send: impl FnMut(&Url, Instant) -> Result<HttpResponse, HttpError>,
) -> Result<HttpResponse, HttpError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(HttpError::Timeout)?;
    let mut current = parse_url(url)?;
    for _ in 0..=MAX_REDIRECTS {
        remaining(deadline)?;
        let response = send(&current, deadline)?;
        remaining(deadline)?;
        let redirect = matches!(response.status, 301 | 302 | 303 | 307 | 308);
        if !redirect {
            return Ok(response);
        }
        let location = response
            .headers
            .get("location")
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| {
                HttpError::InvalidResponse(format!(
                    "{} response without a Location header",
                    response.status
                ))
            })?;
        let next = resolve_location(&current, location)?;
        if current.scheme == "https" && next.scheme != "https" {
            return Err(HttpError::InvalidUrl(
                "HTTPS redirect to insecure origin".into(),
            ));
        }
        current = next;
    }
    Err(HttpError::TooManyRedirects)
}

/// Resolve a `Location` header against the URL it arrived with — the four
/// reference forms an HTTP redirect actually uses (RFC 3986 §5.3).
fn resolve_location(base: &Url, location: &str) -> Result<Url, HttpError> {
    let location = location.trim();
    if location.is_empty() {
        return Err(HttpError::InvalidUrl("empty Location header".into()));
    }
    let first = location.split(['/', '?', '#']).next().unwrap_or_default();
    let absolute = if first.contains(':') {
        location.to_string()
    } else if let Some(scheme_relative) = location.strip_prefix("//") {
        format!("{}://{scheme_relative}", base.scheme)
    } else if location.starts_with('#') {
        return Ok(base.clone());
    } else if location.starts_with('?') {
        format!(
            "{}://{}{}{location}",
            base.scheme,
            base.authority(),
            base.path_and_query.path()
        )
    } else if location.starts_with('/') {
        format!("{}://{}{}", base.scheme, base.authority(), location)
    } else {
        let path = base.path_and_query.path();
        let dir = match path.rfind('/') {
            Some(index) => &path[..=index],
            None => "/",
        };
        format!("{}://{}{dir}{location}", base.scheme, base.authority())
    };
    let mut target = parse_url(&absolute)?;
    let path = target.path_and_query.path();
    if path.split('/').any(|part| matches!(part, "." | "..")) {
        let mut segments = Vec::new();
        for part in path.split('/').skip(1) {
            match part {
                "." => (),
                ".." => {
                    segments.pop();
                }
                segment => segments.push(segment),
            }
        }
        if path.ends_with("/.") || path.ends_with("/..") {
            segments.push("");
        }
        let suffix = &target.path_and_query.as_str()[path.len()..];
        let normalized = format!("/{}{suffix}", segments.join("/"));
        target.path_and_query =
            courierust::courierust_http::uri::PathAndQuery::from_bytes(normalized.as_bytes())?;
    }
    Ok(target)
}

/// Establish a CONNECT tunnel through a plain HTTP proxy. On success the
/// socket is connected to `host:port` through the proxy.
pub(crate) fn establish_connect_tunnel(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<(), HttpError> {
    use std::io::{Read as _, Write as _};

    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|e| HttpError::Proxy(e.to_string()))?;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| HttpError::Proxy(format!("send CONNECT: {e}")))?;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|e| HttpError::Proxy(e.to_string()))?;
        let n = stream
            .read(&mut chunk)
            .map_err(|e| HttpError::Proxy(format!("read CONNECT response: {e}")))?;
        if n == 0 {
            return Err(HttpError::Proxy(
                "proxy closed connection during CONNECT".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_CONNECT_HEAD_BYTES {
            return Err(HttpError::Proxy("oversized CONNECT response head".into()));
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let status_line = buf
        .split(|b| *b == b'\n')
        .next()
        .ok_or_else(|| HttpError::Proxy("empty CONNECT response".into()))?;
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let (status, _) = courierust::courierust_h1::parse_status_line(status_line)
        .map_err(|_| HttpError::Proxy("malformed CONNECT status".into()))?;
    let status_code = status.as_u16();
    if status_code != 200 {
        return Err(HttpError::Proxy(format!(
            "CONNECT failed with status {status_code}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use courierust::courierust_http::StatusCode;

    fn reply(body: &'static [u8], limit: usize, stall: bool) -> Result<HttpResponse, HttpError> {
        framed_reply("Connection: close", body, limit, stall)
    }

    fn framed_reply(
        headers: &'static str,
        body: &'static [u8],
        limit: usize,
        stall: bool,
    ) -> Result<HttpResponse, HttpError> {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            assert!(head.starts_with(b"GET /a?x=1 HTTP/1.1\r\n"));
            assert!(
                String::from_utf8(head)
                    .unwrap()
                    .to_ascii_lowercase()
                    .contains("host: profile.invalid:80\r\n")
            );
            let mut response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n").into_bytes();
            response.extend_from_slice(body);
            stream.write_all(&response).unwrap();
            if stall {
                let _ = wait.recv_timeout(Duration::from_secs(5));
            }
        });
        let result = socket_get(
            "http://profile.invalid/a?x=1",
            Duration::from_millis(500),
            limit,
            |_, _| Ok(TcpStream::connect(address).unwrap()),
        );
        drop(done);
        peer.join().unwrap();
        result
    }

    #[test]
    fn close_delimited_body_keeps_the_final_short_read() {
        assert_eq!(
            reply(b"complete body", 128, false).unwrap().bytes(),
            b"complete body"
        );
        assert!(matches!(
            reply(b"too large", 3, false),
            Err(HttpError::BodyTooLarge)
        ));
    }

    #[test]
    fn close_delimited_body_timeout_never_returns_partial_success() {
        assert!(reply(b"{", 128, true).is_err());
    }

    #[test]
    fn recognizes_redirect_codes() {
        assert!(StatusCode::MOVED_PERMANENTLY.is_redirection());
        assert!(StatusCode::FOUND.is_redirection());
        assert!(StatusCode::TEMPORARY_REDIRECT.is_redirection());
        assert!(!StatusCode::OK.is_redirection());
        assert!(!StatusCode::NOT_FOUND.is_redirection());
    }

    #[test]
    fn rejects_unsupported_schemes() {
        for input in [
            "ftp://host/",
            "ws://host/",
            "http://a:0/",
            "https://user:password@a/",
            "http://host/\r\nX:Y",
            "http://host\\a",
        ] {
            assert!(parse_url(input).is_err());
        }
    }

    #[test]
    fn http_response_helpers() {
        let resp = HttpResponse {
            status: 204,
            headers: HeaderMap::new(),
            body: Vec::new(),
        };
        assert!(resp.is_success());
        let resp = HttpResponse {
            status: 404,
            headers: HeaderMap::new(),
            body: b"missing".to_vec(),
        };
        assert!(!resp.is_success());
        assert_eq!(resp.bytes(), b"missing");
        assert_eq!(resp.text().unwrap(), "missing");
    }

    #[test]
    fn courier_url_is_used_for_parsing() {
        let u = Url::parse("https://example.com/a/b?q=1").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.path_and_query.as_str(), "/a/b?q=1");
        assert_eq!(u.authority(), "example.com:443");
    }

    #[test]
    fn location_resolution_covers_the_redirect_forms() {
        let base = Url::parse("https://example.com/a/b?q=1").unwrap();

        let absolute = resolve_location(&base, "http://other.example/x").unwrap();
        assert_eq!(absolute.scheme, "http");
        assert_eq!(absolute.host, "other.example");

        let scheme_relative = resolve_location(&base, "//cdn.example/y").unwrap();
        assert_eq!(scheme_relative.scheme, "https");
        assert_eq!(scheme_relative.host, "cdn.example");

        let root_relative = resolve_location(&base, "/new").unwrap();
        assert_eq!(root_relative.host, "example.com");
        assert_eq!(root_relative.path_and_query.as_str(), "/new");

        let path_relative = resolve_location(&base, "c").unwrap();
        assert_eq!(path_relative.path_and_query.as_str(), "/a/c");

        assert!(resolve_location(&base, "   ").is_err());
        let query = resolve_location(&base, "?return=https://a.test/").unwrap();
        assert_eq!(query.path_and_query.as_str(), "/a/b?return=https://a.test/");
        let relative = resolve_location(&base, "../x/./y?q=../a").unwrap();
        assert_eq!(relative.path_and_query.as_str(), "/x/y?q=../a");
        assert!(resolve_location(&base, "//user@host/a").is_err());
    }

    #[test]
    fn redirects_share_one_deadline_and_cannot_downgrade_tls() {
        use courierust::courierust_http::{HeaderName, HeaderValue};
        let mut deadline = None;
        let mut calls = 0;
        let result = follow_redirects(
            "https://first.test/start",
            Duration::from_secs(2),
            |url, limit| {
                assert_eq!(*deadline.get_or_insert(limit), limit);
                let location = match calls {
                    0 => "//cdn.test/path",
                    1 => {
                        assert_eq!(url.host, "cdn.test");
                        "http://other.test/"
                    }
                    _ => panic!("insecure redirect followed"),
                };
                calls += 1;
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static("location"),
                    HeaderValue::from_static(location),
                );
                Ok(HttpResponse {
                    status: 307,
                    headers,
                    body: vec![],
                })
            },
        );
        assert_eq!(calls, 2);
        assert!(matches!(result, Err(HttpError::InvalidUrl(_))));
    }

    #[test]
    fn fixed_length_and_chunked_limits_apply_to_the_complete_body() {
        for (header, data) in [
            ("Content-Length: 4", b"data".as_slice()),
            (
                "Transfer-Encoding: chunked",
                b"2\r\nda\r\n2\r\nta\r\n0\r\n\r\n",
            ),
        ] {
            assert_eq!(
                framed_reply(header, data, 4, false).unwrap().bytes(),
                b"data"
            );
            assert!(matches!(
                framed_reply(header, data, 3, false),
                Err(HttpError::BodyTooLarge)
            ));
        }
    }

    #[test]
    fn proxy_rejects_bad_connect_responses() {
        // Drive the CONNECT parser against a real listener.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                use std::io::Write as _;
                let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                let _ = sock.flush();
            }
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let err = establish_connect_tunnel(
            &mut stream,
            "example.com",
            443,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(matches!(err, HttpError::Proxy(_)));
    }
}
