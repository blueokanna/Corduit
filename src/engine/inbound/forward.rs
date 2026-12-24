//! Correct HTTP/1.1 forwarding helpers shared by the HTTP and mixed inbounds.
//!
//! The courierust-based inbound hands us a fully *materialized* request: the
//! H/1 codec has already de-framed `Transfer-Encoding: chunked` and
//! `Content-Length` bodies into a bounded byte buffer. When we re-serialize
//! the request for the origin (through the outbound relay chain) we must
//! therefore **not** copy the client's original framing headers. Doing so
//! would make the origin re-interpret the decoded bytes as chunked data —
//! HTTP request smuggling (CWE-444) / protocol desync.
//!
//! What this module does:
//! - strips hop-by-hop headers (RFC 7230 §6.1) plus any header named by the
//!   client's `Connection` header,
//! - guarantees a `Host` header,
//! - re-frames a materialized body with an explicit `Content-Length`,
//! - parses the origin's raw response into a `courierust` `Response` (status
//!   line + headers + de-chunked, size-bounded body) so the inbound re-frames
//!   it correctly for the client instead of wrapping the raw upstream bytes
//!   as a nested HTTP response.
//!
//! The synchronous engine bounds every read through the stream read timeout;
//! `WouldBlock`/`TimedOut` mean "idle" and the loops below retry until the
//! overall deadline instead of treating a transient timeout as fatal.

use crate::engine::error::{Error, Result};
use courierust::courierust_body::Body;
use courierust::courierust_http::{
    HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Version,
};
use std::collections::{HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

pub(super) fn split_authority_path(rest: &str) -> (&str, &str) {
    rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()))
}

/// Parse the wire authority once. Only the caller can decide whether a port
/// may be omitted and whether a host needs additional scope checks.
pub(super) fn authority(value: &str, default_port: Option<u16>) -> Option<(&str, u16)> {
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

/// Route and send the same path, including a query without an explicit slash.
pub(super) fn origin_form(target: &str) -> std::borrow::Cow<'_, str> {
    let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    else {
        return target.into();
    };
    match split_authority_path(rest).1 {
        "" => "/".into(),
        query if query.starts_with('?') => format!("/{query}").into(),
        path => path.into(),
    }
}

/// Match the authority actually dialed, even if a client supplied a different Host.
pub(super) fn routing_url(tls: bool, host: &str, port: u16, path: &str) -> Option<String> {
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

/// A routing decision and the next hop must agree on these singleton fields.
pub(super) fn ambiguous_headers(headers: &HeaderMap) -> bool {
    ["host", "user-agent", "proxy-authorization"]
        .iter()
        .any(|name| headers.get_all(name).nth(1).is_some())
}

pub(super) fn http_context<'a>(
    method: &'a str,
    url: Option<&'a str>,
    headers: &'a HeaderMap,
) -> crate::engine::routing::HttpContext<'a> {
    crate::engine::routing::HttpContext {
        method,
        url,
        user_agent: headers.get("user-agent").and_then(|v| v.to_str().ok()),
    }
}

#[cfg(feature = "tls-mitm")]
pub(crate) fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// Framing for a streamed request body (used by the TLS MITM inbound).
#[cfg(feature = "tls-mitm")]
#[derive(Clone, Copy)]
pub(crate) enum StreamRequestFraming {
    None { had_content_length: bool },
    Length(u64),
    Chunked,
}

/// Upper bound for a single forwarded response body (64 MiB). Prevents a
/// hostile origin from exhausting memory with an unbounded download.
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound for a forwarded response header block.
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;
/// Overall deadline for reading one response.
const RESPONSE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);

/// Standard hop-by-hop headers (RFC 7230 §6.1) that must never be forwarded.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Serialize and send one HTTP/1.1 request over a raw relay stream.
///
/// `body` is the fully materialized request body (may be empty). The caller
/// is responsible for `shutdown()`-ing the write half afterwards so the
/// outbound relay knows the request is complete.
pub(crate) fn send_request<W: Write>(
    write: &mut W,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    host: &str,
    port: u16,
    body: &[u8],
) -> Result<()> {
    let head = build_request_head(method, path, headers, host, port, body.len());
    write
        .write_all(&head)
        .map_err(|e| Error::network(format!("Failed to write request head: {e}")))?;
    if !body.is_empty() {
        write
            .write_all(body)
            .map_err(|e| Error::network(format!("Failed to write request body: {e}")))?;
    }
    Ok(())
}

pub(super) fn connection_tokens(headers: &HeaderMap) -> HashSet<String> {
    headers
        .get_all("connection")
        .flat_map(|value| value.as_bytes().split(|b| *b == b','))
        .filter_map(|token| std::str::from_utf8(token).ok())
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Build the raw request head (request line + filtered headers + explicit
/// `Content-Length` when a body is present). No body bytes are included.
pub(crate) fn build_request_head(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    host: &str,
    port: u16,
    body_len: usize,
) -> Vec<u8> {
    // Header names named by the client's `Connection` header are also
    // hop-by-hop and must be stripped.
    let connection_named = connection_tokens(headers);

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_content_length = false;
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str()) || connection_named.contains(&lower) {
            continue;
        }
        if lower == "host" {
            continue;
        }
        if lower == "content-length" {
            has_content_length = true;
            continue;
        }
        // courierust's parser validated values (no CR/LF injection); drop
        // non-visible ASCII values defensively.
        if let Ok(value) = value.to_str() {
            out.extend_from_slice(name.as_str().as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }

    // Use the authority we actually routed. The outbound relay is single-use,
    // even if the client keeps the inbound HTTP connection alive.
    out.extend_from_slice(b"Connection: close\r\nHost: ");
    if host.contains(':') {
        out.extend_from_slice(format!("[{host}]").as_bytes());
    } else {
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(format!(":{port}\r\n").as_bytes());

    if body_len > 0 || has_content_length {
        out.extend_from_slice(b"Content-Length: ");
        out.extend_from_slice(body_len.to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    out.extend_from_slice(b"\r\n");
    out
}

/// Build a request head for a streamed body. Unlike [`build_request_head`],
/// the body length may be unknown (chunked), and the client's original
/// `Content-Length`/`Transfer-Encoding` are replaced by the requested framing.
#[cfg(feature = "tls-mitm")]
pub(crate) fn build_streaming_request_head(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    host: &str,
    port: u16,
    framing: StreamRequestFraming,
) -> Vec<u8> {
    let connection_named = connection_tokens(headers);
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || connection_named.contains(&lower)
            || lower == "host"
            || lower == "expect"
            || lower == "content-length"
            || lower == "transfer-encoding"
        {
            continue;
        }
        if let Ok(value) = value.to_str() {
            out.extend_from_slice(name.as_str().as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"Connection: close\r\nHost: ");
    if host.contains(':') {
        out.extend_from_slice(format!("[{host}]").as_bytes());
    } else {
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(format!(":{port}\r\n").as_bytes());
    match framing {
        StreamRequestFraming::None { had_content_length } => {
            if had_content_length {
                out.extend_from_slice(b"Content-Length: 0\r\n");
            }
        }
        StreamRequestFraming::Length(length) => {
            out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
        StreamRequestFraming::Chunked => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Parse a response head block (status line + headers) accumulated by a
/// streaming reader.
#[cfg(feature = "tls-mitm")]
pub(crate) fn parse_response_head(
    head: &[u8],
) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    parse_head(head)
}

/// Read and parse the origin's raw HTTP/1.x response into a courierust
/// `Response`. The body is fully buffered (bounded by
/// [`MAX_RESPONSE_BODY_BYTES`]) and de-chunked when the origin used
/// `Transfer-Encoding: chunked`. `is_head` must be true for HEAD requests
/// (responses to HEAD carry no body).
pub(crate) fn read_http_response<R: Read>(read: &mut R, is_head: bool) -> Result<Response<Body>> {
    let mut reader = BufReader::new(ResponseReader {
        stream: read,
        deadline: Instant::now() + RESPONSE_DEADLINE,
    });
    let (status, headers, chunked, content_length) = read_head(&mut reader)?;

    let no_body = is_head
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;

    let mut body = Vec::new();
    if !no_body {
        if chunked {
            read_chunked(&mut reader, &mut body)?;
        } else if let Some(length) = content_length {
            check_body_limit(length, MAX_RESPONSE_BODY_BYTES)?;
            copy_body(&mut reader, &mut body, length)?;
        } else {
            read_until_eof(&mut reader, &mut body, MAX_RESPONSE_BODY_BYTES)?;
        }
    }

    let mut resp_headers = HeaderMap::new();
    let connection_named = connection_tokens(&headers);
    for (name, value) in headers.iter() {
        let name_str = name.as_str();
        if HOP_BY_HOP.contains(&name_str)
            || connection_named.contains(name_str)
            || name_str == "content-length"
        {
            continue;
        }
        resp_headers.append(name.clone(), value.clone());
    }

    Ok(Response {
        status,
        version: Version::HTTP_11,
        headers: resp_headers,
        body: Body::from(body),
        trailers: None,
    })
}

struct ResponseReader<'a, R> {
    stream: &'a mut R,
    deadline: Instant,
}

impl<R: Read> Read for ResponseReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "response deadline"));
            }
            match self.stream.read(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
    }
}

/// Read the response head (status line + headers) and return the parsed
/// status, header map, chunked flag and content-length.
fn read_head(read: &mut impl BufRead) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    let mut head = Vec::new();
    let mut limited = read.take(MAX_RESPONSE_HEADER_BYTES as u64);
    while limited.limit() > 0 {
        let length = limited
            .read_until(b'\n', &mut head)
            .map_err(|e| Error::network(format!("Failed to read response headers: {e}")))?;
        if length == 0 {
            return Err(Error::network("Missing response header terminator"));
        }
        if let Some(block) = head.strip_suffix(b"\r\n\r\n") {
            return parse_head(block);
        }
    }
    Err(Error::network("Response headers exceed limit"))
}

/// Parse a response head block (status line + header lines) into
/// `(status, headers, chunked, content_length)`.
fn parse_head(head: &[u8]) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    let mut lines = head.split(|b| *b == b'\n');
    let status_line = lines
        .next()
        .ok_or_else(|| Error::network("Empty response head"))?;
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let status = parse_status(status_line)?;

    let mut headers = HeaderMap::new();
    let mut chunked = false;
    let mut content_length: Option<u64> = None;

    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or_else(|| Error::network("Malformed response header line"))?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        let name = std::str::from_utf8(name)
            .map_err(|_| Error::network("Malformed response header name"))?;
        let value = std::str::from_utf8(value)
            .map_err(|_| Error::network("Malformed response header value"))?
            .trim_matches([' ', '\t']);
        if name.is_empty() {
            return Err(Error::network("Malformed response header name"));
        }
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| Error::network(format!("Invalid response header name: {e}")))?;
        let header_value = HeaderValue::from_bytes(value.as_bytes())
            .map_err(|e| Error::network(format!("Invalid response header value: {e}")))?;

        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(Error::network("Unsupported or repeated transfer coding"));
                }
                chunked = true;
            }
            "content-length" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::network("Malformed Content-Length"));
                }
                let len = value
                    .parse::<u64>()
                    .map_err(|_| Error::network("Malformed Content-Length"))?;
                if let Some(existing) = content_length {
                    if existing != len {
                        return Err(Error::network("Conflicting Content-Length values"));
                    }
                } else {
                    content_length = Some(len);
                }
            }
            _ => {}
        }
        headers.append(header_name, header_value);
    }

    if chunked && content_length.is_some() {
        return Err(Error::network(
            "Response has both Transfer-Encoding and Content-Length",
        ));
    }

    Ok((status, headers, chunked, content_length))
}

/// Parse an HTTP status line (`HTTP/1.x <code> <reason>`).
fn parse_status(line: &[u8]) -> Result<StatusCode> {
    let mut parts = line.splitn(3, |b| *b == b' ');
    let version = parts
        .next()
        .ok_or_else(|| Error::network("Missing version"))?;
    let code = parts
        .next()
        .ok_or_else(|| Error::network("Missing status code"))?;
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1")
        || code.len() != 3
        || !matches!(code[0], b'1'..=b'5')
        || !code.iter().all(u8::is_ascii_digit)
        || line.contains(&b'\r')
    {
        return Err(Error::network("Invalid HTTP status line"));
    }
    let code = std::str::from_utf8(code)
        .map_err(|_| Error::network("Invalid status code"))?
        .parse::<u16>()
        .map_err(|_| Error::network("Invalid status code"))?;
    Ok(StatusCode::from_u16(code))
}

fn read_chunked(read: &mut impl BufRead, body: &mut Vec<u8>) -> Result<()> {
    let mut line = Vec::new();
    loop {
        let size = read_chunk_size(read, &mut line, 1024)?;
        if size == 0 {
            return discard_chunk_trailers(read, &mut line, MAX_RESPONSE_HEADER_BYTES);
        }
        check_body_limit(size, MAX_RESPONSE_BODY_BYTES - body.len())?;
        copy_body(read, body, size)?;
        read_chunk_end(read)?;
    }
}

pub(super) fn read_chunk_size(
    read: &mut impl BufRead,
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<u64> {
    read_framing_line(read, line, limit)?;
    let text = std::str::from_utf8(&line[..line.len() - 2])
        .map_err(|_| Error::protocol("Invalid chunk size line"))?;
    let size = text
        .split_once(';')
        .map_or(text, |(size, _)| size.trim_end_matches([' ', '\t']));
    if text.chars().any(|c| c.is_control() && c != '\t')
        || !size.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::protocol("Invalid chunk size line"));
    }
    u64::from_str_radix(size, 16).map_err(|_| Error::protocol("Invalid chunk size"))
}

pub(super) fn discard_chunk_trailers(
    read: &mut impl BufRead,
    line: &mut Vec<u8>,
    mut remaining: usize,
) -> Result<()> {
    loop {
        read_framing_line(read, line, remaining.min(8192))?;
        remaining -= line.len();
        if line == b"\r\n" {
            return Ok(());
        }
        if !line.contains(&b':') || line[..line.len() - 2].contains(&b'\r') {
            return Err(Error::protocol("Invalid chunk trailer"));
        }
    }
}

fn read_framing_line(read: &mut impl BufRead, line: &mut Vec<u8>, limit: usize) -> Result<()> {
    line.clear();
    read.take(limit as u64)
        .read_until(b'\n', line)
        .map_err(|e| Error::network(format!("Failed to read chunk framing: {e}")))?;
    if !line.ends_with(b"\r\n") {
        return Err(Error::protocol(
            "Incomplete or oversized chunk framing line",
        ));
    }
    Ok(())
}

pub(super) fn read_chunk_end(read: &mut impl Read) -> Result<()> {
    let mut crlf = [0; 2];
    read.read_exact(&mut crlf)
        .map_err(|e| Error::network(format!("Failed to read chunk terminator: {e}")))?;
    if crlf != *b"\r\n" {
        return Err(Error::protocol("Missing CRLF after chunk"));
    }
    Ok(())
}

fn check_body_limit(length: u64, limit: usize) -> Result<()> {
    if length > limit as u64 {
        return Err(Error::network("Response body exceeds limit"));
    }
    Ok(())
}

pub(super) fn copy_body(read: &mut impl Read, body: &mut impl Write, length: u64) -> Result<()> {
    let copied = io::copy(&mut read.take(length), body)
        .map_err(|e| Error::network(format!("Failed to read response body: {e}")))?;
    if copied != length {
        return Err(Error::network("Connection closed before body was complete"));
    }
    Ok(())
}

fn read_until_eof(read: &mut impl BufRead, body: &mut Vec<u8>, limit: usize) -> Result<()> {
    let copied = io::copy(&mut read.take(limit as u64), body)
        .map_err(|e| Error::network(format!("Failed to read response body: {e}")))?;
    if copied == limit as u64 {
        let extra = read
            .fill_buf()
            .map_err(|e| Error::network(format!("Failed to read response body: {e}")))?;
        if !extra.is_empty() {
            return Err(Error::network("Response body exceeds limit"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Synchronous in-memory duplex
// ---------------------------------------------------------------------------

/// Idle wait bound for [`MemDuplex`] reads/writes. Mirrors a socket read
/// timeout: a read that finds no data waits at most this long before
/// reporting `WouldBlock`, releasing the caller's stream lock so the relay
/// loop can proceed with the opposite direction.
const DUPLEX_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);
/// Bound for a blocking write when the peer never drains (socket write
/// timeout semantics).
const DUPLEX_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Shared pipe state between the two ends of a [`MemDuplex`].
#[derive(Default)]
struct DuplexState {
    /// Bytes written by end A, read by end B.
    a_to_b: VecDeque<u8>,
    /// Bytes written by end B, read by end A.
    b_to_a: VecDeque<u8>,
    /// A called `shutdown(Write)` — B observes EOF after draining.
    a_write_closed: bool,
    /// B called `shutdown(Write)` — A observes EOF after draining.
    b_write_closed: bool,
    /// A called `shutdown(Both)`.
    a_both: bool,
    /// B called `shutdown(Both)`.
    b_both: bool,
}

struct DuplexInner {
    state: Mutex<DuplexState>,
    cond: Condvar,
    capacity: usize,
}

/// One end of a synchronous bounded in-memory duplex pipe.
///
/// This is the synchronous replacement for `tokio::io::duplex` used by the
/// HTTP proxy path: the server end is handed to the outbound relay (which
/// runs on its own threads and locks it per operation), the client end is
/// used by the calling thread to send the request and read the response.
/// Reads and writes block on a condition variable with socket-style
/// timeouts so neither direction can starve the other's stream lock.
pub(crate) struct MemDuplex {
    inner: Arc<DuplexInner>,
    is_a: bool,
}

/// Create a new in-memory duplex pair with `capacity` bytes of buffering per
/// direction.
pub(crate) fn mem_duplex(capacity: usize) -> (MemDuplex, MemDuplex) {
    let inner = Arc::new(DuplexInner {
        state: Mutex::new(DuplexState::default()),
        cond: Condvar::new(),
        capacity: capacity.max(1),
    });
    (
        MemDuplex {
            inner: inner.clone(),
            is_a: true,
        },
        MemDuplex { inner, is_a: false },
    )
}

impl MemDuplex {
    fn my_read_buf<'a>(&self, state: &'a mut DuplexState) -> &'a mut VecDeque<u8> {
        if self.is_a {
            &mut state.b_to_a
        } else {
            &mut state.a_to_b
        }
    }

    fn my_write_buf<'a>(&self, state: &'a mut DuplexState) -> &'a mut VecDeque<u8> {
        if self.is_a {
            &mut state.a_to_b
        } else {
            &mut state.b_to_a
        }
    }

    fn peer_write_closed(&self, state: &DuplexState) -> bool {
        if self.is_a {
            state.b_write_closed
        } else {
            state.a_write_closed
        }
    }

    fn my_write_closed(&self, state: &DuplexState) -> bool {
        if self.is_a {
            state.a_write_closed
        } else {
            state.b_write_closed
        }
    }

    fn my_both(&self, state: &DuplexState) -> bool {
        if self.is_a {
            state.a_both
        } else {
            state.b_both
        }
    }

    fn peer_both(&self, state: &DuplexState) -> bool {
        if self.is_a {
            state.b_both
        } else {
            state.a_both
        }
    }
}

impl Read for MemDuplex {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = &self.inner;
        let state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let (mut state, _) = inner
            .cond
            .wait_timeout_while(state, DUPLEX_IDLE_TIMEOUT, |s| {
                !self.my_both(s) && !self.peer_write_closed(s) && self.my_read_buf(s).is_empty()
            })
            .unwrap_or_else(|e| e.into_inner());
        {
            let mine = self.my_read_buf(&mut state);
            if !mine.is_empty() {
                let n = mine.read(buf)?;
                inner.cond.notify_all();
                return Ok(n);
            }
        }
        if self.peer_write_closed(&state) {
            return Ok(0);
        }
        if self.my_both(&state) || self.peer_both(&state) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "duplex closed",
            ));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "duplex idle",
        ))
    }
}

impl Write for MemDuplex {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = &self.inner;
        let state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let (mut state, _) = inner
            .cond
            .wait_timeout_while(state, DUPLEX_WRITE_TIMEOUT, |s| {
                !self.my_write_closed(s)
                    && !self.peer_both(s)
                    && self.my_write_buf(s).len() >= inner.capacity
            })
            .unwrap_or_else(|e| e.into_inner());
        if self.my_write_closed(&state) || self.my_both(&state) || self.peer_both(&state) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "duplex write closed",
            ));
        }
        let mine = self.my_write_buf(&mut state);
        let n = (inner.capacity - mine.len()).min(buf.len());
        if n > 0 {
            mine.extend(&buf[..n]);
            inner.cond.notify_all();
            return Ok(n);
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "duplex write timed out",
        ))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl crate::common::stream::SyncStream for MemDuplex {
    fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_a {
            match how {
                std::net::Shutdown::Write | std::net::Shutdown::Both => state.a_write_closed = true,
                std::net::Shutdown::Read => {}
            }
            if how == std::net::Shutdown::Both {
                state.a_both = true;
            }
        } else {
            match how {
                std::net::Shutdown::Write | std::net::Shutdown::Both => state.b_write_closed = true,
                std::net::Shutdown::Read => {}
            }
            if how == std::net::Shutdown::Both {
                state.b_both = true;
            }
        }
        self.inner.cond.notify_all();
        Ok(())
    }
}

impl Drop for MemDuplex {
    fn drop(&mut self) {
        // Failed dials and REJECT can drop a stream before relay startup.
        let _ = crate::common::stream::SyncStream::shutdown(self, std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_status_and_transfer_codings_before_forwarding() {
        for head in [
            "HTTP/2 200 OK",
            "HTTP/1.1 +20 OK",
            "HTTP/1.1 200 OK\r\nContent-Length: +1",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate\r\nContent-Length: 0",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "HTTP/1.1 200 OK\r\nContent-Length : 0",
        ] {
            assert!(parse_head(head.as_bytes()).is_err(), "{head}");
        }
        assert!(
            parse_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked")
                .unwrap()
                .2
        );
        let mut wire = &b"HTTP/1.1 200 OK\r\nConnection: x\r\nConnection: Y, close\r\nx: a\r\ny: b\r\nContent-Length: 0\r\n\r\n"[..];
        let reply = read_http_response(&mut wire, false).unwrap();
        assert!(!reply.headers.contains_key("x"));
        assert!(!reply.headers.contains_key("y"));
    }

    #[test]
    fn fragmented_response_keeps_all_body_framing_in_sync() {
        struct SingleByte<'a>(&'a [u8]);
        impl Read for SingleByte<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let length = output.len().min(1);
                self.0.read(&mut output[..length])
            }
        }
        for wire in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef"[..],
            &b"HTTP/1.0 200 OK\r\n\r\nabcdef"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3 ;x=y\r\nabc\r\n3\r\ndef\r\n0\r\nX-Note: test\r\nX-Other: test\r\n\r\n"[..],
        ] {
            let mut reader = SingleByte(wire);
            let reply = read_http_response(&mut reader, false).unwrap();
            assert_eq!(reply.body.as_bytes().unwrap(), b"abcdef");
            assert!(reader.0.is_empty());
        }
    }

    #[test]
    fn close_delimited_body_distinguishes_exact_limit_from_overflow() {
        let mut body = Vec::new();
        let mut exact = &b"abcd"[..];
        read_until_eof(&mut exact, &mut body, 4).unwrap();
        assert_eq!(body, b"abcd");

        body.clear();
        let mut oversized = &b"abcde"[..];
        assert!(read_until_eof(&mut oversized, &mut body, 4).is_err());
        assert_eq!(body, b"abcd");
        assert_eq!(oversized, b"e");
    }

    #[test]
    fn writer_wakes_after_drain_and_drop_delivers_eof() {
        let (mut writer, mut reader) = mem_duplex(64);
        let data = vec![42u8; 8192];
        let (done, finished) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || writer.write_all(&data));
        let receiver = std::thread::spawn(move || {
            let mut buf = [0; 97];
            let mut bytes = 0;
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        assert!(buf[..n].iter().all(|b| *b == 42));
                        bytes += n;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(e) => panic!("{e}"),
                }
            }
            done.send(bytes).unwrap();
        });
        assert_eq!(
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            8192
        );
        sender.join().unwrap().unwrap();
        receiver.join().unwrap();
    }

    #[test]
    fn request_uses_routed_authority_and_materialized_body_length() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("host"),
            HeaderValue::from_static("unrelated.test"),
        );
        headers.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("55"),
        );
        let head = build_request_head(&Method::POST, "/", &headers, "::1", 8080, 3);
        assert_eq!(head, b"POST / HTTP/1.1\r\nConnection: close\r\nHost: [::1]:8080\r\nContent-Length: 3\r\n\r\n");
    }
}
