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

use crate::common::stream::{SharedStream, StreamHandle, SyncStream};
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

pub(super) use crate::common::http::{authority, routing_url};

/// Accepted sockets already completed TCP. Withhold application feedback
/// until the peer gives up, with a hard limit on time, bytes and concurrent
/// waiters. TUN has a separate packet discard path that needs no waiter.
pub(super) fn silent_drop(socket: &std::net::TcpStream, slot: &crate::common::listener::Slot) {
    use std::time::Duration;
    if let Some(_permit) = slot.silent_permit()
        && let Ok(waiter) = socket.try_clone().map(std::sync::Arc::new)
        && let Some(_watch) = slot.watch_socket(&waiter)
    {
        let mut socket = waiter.as_ref();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut remaining = 64 * 1024;
        let mut buf = [0u8; 2048];
        while remaining != 0 {
            let Some(timeout) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if timeout.is_zero() || socket.set_read_timeout(Some(timeout)).is_err() {
                break;
            }
            let limit = remaining.min(buf.len());
            match socket.read(&mut buf[..limit]) {
                Ok(0) => break,
                Ok(n) => remaining -= n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    // courierust's Handler returns a Response for every request. Shut down
    // the transport before handing control back to its response writer.
    let _ = socket.shutdown(std::net::Shutdown::Both);
}

pub(super) fn tiny_gif(is_head: bool) -> Response<Body> {
    use crate::engine::http_module::TINY_GIF;
    let mut response = Response::with_status(StatusCode::OK);
    response.headers.insert(
        HeaderName::from_static("content-type"),
        HeaderValue::from_static("image/gif"),
    );
    response.headers.insert(
        HeaderName::from_static("cache-control"),
        HeaderValue::from_static("no-store"),
    );
    response.headers.insert(
        HeaderName::from_static("content-length"),
        HeaderValue::from_bytes(TINY_GIF.len().to_string().as_bytes()).unwrap(),
    );
    if !is_head {
        response.body = Body::from(TINY_GIF.to_vec());
    }
    response
}

pub(super) fn write_tiny_gif(stream: &mut impl Write, is_head: bool) -> io::Result<()> {
    let mut headers = tiny_gif(true).headers;
    headers.insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_static("close"),
    );
    let mut reply = Vec::with_capacity(192);
    courierust::courierust_h1::write_response_head(
        &mut reply,
        StatusCode::OK,
        Version::HTTP_11,
        &headers,
    )
    .map_err(|e| io::Error::other(e.to_string()))?;
    if !is_head {
        reply.extend_from_slice(crate::engine::http_module::TINY_GIF);
    }
    stream.write_all(&reply)?;
    stream.flush()
}

/// Acknowledged tunnels carrying TLS or incomplete HTTP never get plaintext.
pub(super) fn tunnel_tiny_gif(
    stream: &mut std::net::TcpStream,
    observation: &crate::flow::sniff::Observation,
) -> io::Result<()> {
    if let Some((count, is_head)) = observation.http_head {
        // Consume only the header already validated by peek. Leaving the
        // whole request unread can reset the socket before the reply arrives.
        stream.read_exact(&mut vec![0; count])?;
        write_tiny_gif(stream, is_head)?;
        stream.shutdown(std::net::Shutdown::Write)?;
    }
    Ok(())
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

/// A routing decision and the next hop must agree on these singleton fields.
pub(super) fn ambiguous_headers(headers: &HeaderMap) -> bool {
    ["host", "user-agent", "proxy-authorization"]
        .iter()
        .any(|name| headers.get_all(name).nth(1).is_some())
}

/// RFC 9110 §8.6 permits only decimal digits. Some codecs accept a leading
/// plus sign when parsing an unsigned integer. Collapse equal lengths before
/// another codec or a policy can interpret the individual fields differently.
pub(super) fn content_length(headers: &mut HeaderMap) -> io::Result<Option<u64>> {
    let mut length = None;
    let mut duplicate = false;
    for value in headers.get_all("content-length") {
        let n = value
            .to_str()
            .ok()
            .filter(|s| s.as_bytes().iter().all(u8::is_ascii_digit))
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Malformed Content-Length")
            })?;
        if let Some(previous) = length.replace(n) {
            if previous != n {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Conflicting Content-Length values",
                ));
            }
            duplicate = true;
        }
    }
    if duplicate && let Some(n) = length {
        headers.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_bytes(n.to_string().as_bytes())?,
        );
    }
    Ok(length)
}

/// Applies to final responses, after informational responses have been handled.
pub(super) fn bodyless_response(head: bool, status: StatusCode) -> bool {
    head || matches!(status.as_u16(), 204 | 205 | 304)
}

/// HEAD and 304 can describe a representation larger than the body budget.
/// A 204 cannot carry a length and a 205 can only have zero content.
pub(super) fn bodyless_length(status: StatusCode, length: Option<u64>) -> Option<u64> {
    match status.as_u16() {
        204 => None,
        205 => Some(0),
        _ => length,
    }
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
    Chunked { content_digest: bool },
}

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

/// Send a checked HTTP/1.1 request head and its body over a raw relay stream.
///
/// `body` is the fully materialized request body (may be empty). The caller
/// is responsible for `shutdown()`-ing the write half afterwards so the
/// outbound relay knows the request is complete.
pub(crate) fn send_request<W: Write>(write: &mut W, head: &[u8], body: &[u8]) -> Result<()> {
    write
        .write_all(head)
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
        StreamRequestFraming::Chunked { content_digest } => {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            if content_digest {
                out.extend_from_slice(b"Trailer: Content-Digest\r\n");
            }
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
/// `Response`. The body is buffered within the caller's remaining connection
/// budget and de-chunked when the origin used
/// `Transfer-Encoding: chunked`. `is_head` must be true for HEAD requests
/// (responses to HEAD carry no body).
pub(super) fn read_http_response<R: Read>(
    read: &mut R,
    is_head: bool,
    body_limit: impl FnOnce(Option<u64>) -> usize,
) -> Result<Response<Body>> {
    read_buffered_response(read, is_head, body_limit, |_| true, false)
}

/// Reserve each addition before retaining it. A concurrent HTTP/2 exchange
/// can consume the rest of the connection budget after headers arrive.
pub(super) fn read_buffered_response<R: Read>(
    read: &mut R,
    is_head: bool,
    body_limit: impl FnOnce(Option<u64>) -> usize,
    reserve: impl FnMut(usize) -> bool,
    capture_digest: bool,
) -> Result<Response<Body>> {
    let mut reader = BufReader::new(ResponseReader {
        stream: read,
        deadline: Instant::now() + RESPONSE_DEADLINE,
    });
    // A proxy exchange ends with a final response. A 100 or 103 cannot be
    // sent as the final HEADERS frame, and this relay never switches protocols.
    let mut interim = 0;
    let (status, headers, chunked, content_length) = loop {
        let head = read_head(&mut reader)?;
        if !head.0.is_informational() {
            break head;
        }
        if head.0 == StatusCode::SWITCHING_PROTOCOLS || interim == 8 {
            return Err(Error::protocol("Unexpected informational response"));
        }
        interim += 1;
    };

    let no_body = bodyless_response(is_head, status);

    let mut body = ResponseBuffer {
        bytes: Vec::new(),
        reserve,
    };
    let mut digest = None;
    let connection_named = connection_tokens(&headers);
    if !no_body {
        // A declared identity length may exclude every optional body script.
        // For mandatory rewrites, enforce the smaller budget before buffering.
        let known =
            content_length.filter(|_| !chunked && !headers.contains_key("content-encoding"));
        let limit = body_limit(known);
        if chunked {
            digest = read_chunked(
                &mut reader,
                &mut body,
                limit,
                capture_digest && !connection_named.contains("content-digest"),
            )?;
        } else if let Some(length) = content_length {
            check_body_limit(length, limit)?;
            copy_body(&mut reader, &mut body, length)?;
        } else {
            read_until_eof(&mut reader, &mut body, limit)?;
        }
    }

    let mut resp_headers = HeaderMap::new();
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

    // A HEAD or 304 may advertise the representation length. Never allocate
    // that many bytes or use it as the framing of a no-content response.
    if no_body && let Some(length) = bodyless_length(status, content_length) {
        resp_headers.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_bytes(length.to_string().as_bytes())
                .map_err(|_| Error::protocol("Invalid response length"))?,
        );
    }
    Ok(Response {
        status,
        version: Version::HTTP_11,
        headers: resp_headers,
        body: if no_body {
            Body::Empty
        } else {
            Body::from(body.bytes)
        },
        trailers: digest.map(|value| {
            let mut trailers = HeaderMap::new();
            trailers.insert(HeaderName::from_static("content-digest"), value);
            trailers
        }),
    })
}

struct ResponseBuffer<F> {
    bytes: Vec<u8>,
    reserve: F,
}

impl<F: FnMut(usize) -> bool> Write for ResponseBuffer<F> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if !(self.reserve)(self.bytes.len() + data.len()) {
            return Err(io::Error::other("HTTP/2 connection body budget exhausted"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

        if header_name.as_str() == "transfer-encoding" {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(Error::network("Unsupported or repeated transfer coding"));
            }
            chunked = true;
        }
        headers.append(header_name, header_value);
    }

    let content_length = content_length(&mut headers).map_err(|e| Error::network(e.to_string()))?;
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

fn read_chunked(
    read: &mut impl BufRead,
    body: &mut impl Write,
    mut limit: usize,
    capture_digest: bool,
) -> Result<Option<HeaderValue>> {
    let mut line = Vec::new();
    loop {
        let size = read_chunk_size(read, &mut line, 1024)?;
        if size == 0 {
            return chunk_trailers(read, &mut line, MAX_RESPONSE_HEADER_BYTES, capture_digest);
        }
        check_body_limit(size, limit)?;
        limit -= size as usize;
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

#[cfg(feature = "tls-mitm")]
pub(super) fn discard_chunk_trailers(
    read: &mut impl BufRead,
    line: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    chunk_trailers(read, line, limit, false).map(drop)
}

// Only the inspected HTTP/2 response path can validate and relay a digest.
// All other readers consume the trailer block without promoting any fields.
fn chunk_trailers(
    read: &mut impl BufRead,
    line: &mut Vec<u8>,
    mut remaining: usize,
    capture_digest: bool,
) -> Result<Option<HeaderValue>> {
    let mut digest = None;
    loop {
        read_framing_line(read, line, remaining.min(8192))?;
        remaining -= line.len();
        if line == b"\r\n" {
            return Ok(digest);
        }
        let field = &line[..line.len() - 2];
        let Some(colon) = field.iter().position(|&b| b == b':') else {
            return Err(Error::protocol("Invalid chunk trailer"));
        };
        if field.contains(&b'\r') {
            return Err(Error::protocol("Invalid chunk trailer"));
        }
        if capture_digest {
            let name = HeaderName::from_bytes(&field[..colon])
                .map_err(|_| Error::protocol("Invalid chunk trailer name"))?;
            if name.as_str() == "content-digest" {
                let value = std::str::from_utf8(&field[colon + 1..])
                    .map_err(|_| Error::protocol("Invalid Content-Digest trailer"))?
                    .trim_matches([' ', '\t']);
                if digest.is_some() || value.len() > 256 {
                    return Err(Error::protocol("Invalid Content-Digest trailer"));
                }
                digest = Some(
                    HeaderValue::from_bytes(value.as_bytes())
                        .map_err(|_| Error::protocol("Invalid Content-Digest trailer"))?,
                );
            }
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

fn read_until_eof(read: &mut impl BufRead, body: &mut impl Write, limit: usize) -> Result<()> {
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

/// Let synchronous HTTP readers recheck their request deadline. Shared relay
/// readers are woken directly by data, half-close or cancellation.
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
/// The relay can drop the original stream after obtaining a shared handle.
/// Keep the endpoint open until its last handle is dropped.
pub(crate) struct MemDuplex(Arc<DuplexEnd>);

struct DuplexEnd {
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
    let end = |is_a| {
        MemDuplex(Arc::new(DuplexEnd {
            inner: inner.clone(),
            is_a,
        }))
    };
    (end(true), end(false))
}

impl DuplexEnd {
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

    fn read_into(&self, buf: &mut [u8], timeout: Option<std::time::Duration>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let inner = &self.inner;
        let state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let idle = |s: &mut DuplexState| {
            !self.my_both(s) && !self.peer_write_closed(s) && self.my_read_buf(s).is_empty()
        };
        let mut state = match timeout {
            Some(limit) => {
                inner
                    .cond
                    .wait_timeout_while(state, limit, idle)
                    .unwrap_or_else(|e| e.into_inner())
                    .0
            }
            None => inner
                .cond
                .wait_while(state, idle)
                .unwrap_or_else(|e| e.into_inner()),
        };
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

impl StreamHandle for DuplexEnd {
    fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_into(buf, None)
    }

    fn write_shared(&self, buf: &[u8]) -> io::Result<usize> {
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

    fn shutdown_shared(&self, how: std::net::Shutdown) -> io::Result<()> {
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

impl Drop for DuplexEnd {
    fn drop(&mut self) {
        // Failed dials and REJECT can drop a stream before relay startup.
        let _ = self.shutdown_shared(std::net::Shutdown::Both);
    }
}

impl Read for MemDuplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_into(buf, Some(DUPLEX_IDLE_TIMEOUT))
    }
}

impl Write for MemDuplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_shared(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncStream for MemDuplex {
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        self.0.shutdown_shared(how)
    }

    fn shared_handle(&self) -> Option<SharedStream> {
        Some(SharedStream::from_arc(self.0.clone()))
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
        let reply = read_http_response(&mut wire, false, |_| 0).unwrap();
        assert!(!reply.headers.contains_key("x"));
        assert!(!reply.headers.contains_key("y"));
    }

    #[test]
    fn bodyless_responses_preserve_only_valid_representation_lengths() {
        for (status, head, expected) in [
            (200, true, Some("4000000000")),
            (204, false, None),
            (205, false, Some("0")),
            (304, false, Some("4000000000")),
        ] {
            let wire = format!("HTTP/1.1 {status} Test\r\nContent-Length: 4000000000\r\n\r\n");
            let response =
                read_http_response(&mut wire.as_bytes(), head, |_| panic!("no body")).unwrap();
            assert!(matches!(response.body, Body::Empty));
            assert_eq!(
                response
                    .headers
                    .get("content-length")
                    .map(|h| h.to_str().unwrap()),
                expected
            );
        }
    }

    #[test]
    fn digest_trailer_is_opt_in_and_never_promoted_from_http1_chunks() {
        let read = |capture, headers: &str, trailers: &str| {
            let wire = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{headers}\r\n1\r\na\r\n2\r\nbc\r\n0\r\n{trailers}\r\n"
            );
            read_buffered_response(&mut wire.as_bytes(), false, |_| 3, |_| true, capture)
        };
        let fields = "coNTent-diGest:\tvalue \r\nSet-Cookie: late\r\nContent-Length: 99\r\n";
        let reply = read(true, "", fields).unwrap();
        assert!(reply.headers.is_empty());
        assert_eq!(reply.body.as_bytes().unwrap(), b"abc");
        let trailers = reply.trailers.unwrap();
        assert_eq!(trailers.len(), 1);
        assert_eq!(trailers.get("content-digest").unwrap().as_bytes(), b"value");
        assert!(read(false, "", fields).unwrap().trailers.is_none());
        assert!(
            read(true, "Connection: Content-Digest\r\n", fields)
                .unwrap()
                .trailers
                .is_none()
        );
        assert!(read(true, "", &fields.repeat(2)).is_err());
        assert!(
            read(
                true,
                "",
                &format!("Content-Digest: {}\r\n", "x".repeat(257))
            )
            .is_err()
        );
        assert!(read(true, "", "Content-Digest: a\r\nbad\r\n").is_err());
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
            let reply = read_http_response(&mut reader, false, |_| 6).unwrap();
            assert_eq!(reply.body.as_bytes().unwrap(), b"abcdef");
            assert!(reader.0.is_empty());
            assert!(read_http_response(&mut SingleByte(wire), false, |_| 5).is_err());
        }
    }

    #[test]
    fn interim_heads_never_end_the_exchange_or_change_the_body_budget() {
        let mut wire = &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </img>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..];
        let response = read_http_response(&mut wire, false, |_| 3).unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert!(!response.headers.contains_key("link"));
        assert_eq!(response.body.as_bytes().unwrap(), b"abc");
        let mut switching = &b"HTTP/1.1 101 Switching Protocols\r\n\r\n"[..];
        assert!(read_http_response(&mut switching, false, |_| 0).is_err());
        let too_many =
            "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(9) + "HTTP/1.1 204 No Content\r\n\r\n";
        assert!(read_http_response(&mut too_many.as_bytes(), false, |_| 0).is_err());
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
    fn shared_duplex_keeps_both_directions_live_until_the_last_handle_closes() {
        use std::net::Shutdown;
        use std::time::Duration;

        let (mut app, relay) = mem_duplex(4);
        let handle = relay.shared_handle().unwrap();
        drop(relay);
        let reader = handle.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut upload = [0; 4];
            tx.send(reader.read(&mut upload).map(|n| (n, upload)))
                .unwrap();
            assert_eq!(reader.read(&mut upload).unwrap(), 0);
        });
        assert_eq!(handle.write(b"reply").unwrap(), 4);
        handle.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"repl");
        app.write_all(b"ping").unwrap();
        drop(app);
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap(),
            (4, *b"ping")
        );
        worker.join().unwrap();
    }

    #[test]
    fn shared_duplex_shutdown_releases_waiting_reads_and_full_writes() {
        use std::net::Shutdown;
        use std::time::Duration;

        let (_app, relay) = mem_duplex(1);
        let handle = relay.shared_handle().unwrap();
        assert_eq!(handle.write(b"x").unwrap(), 1);
        let (tx, rx) = std::sync::mpsc::channel();
        let workers = [true, false].map(|read| {
            let stream = handle.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let result = if read {
                    stream.read(&mut [0])
                } else {
                    stream.write(b"y")
                };
                tx.send(result.unwrap_err().kind()).unwrap();
            })
        });
        handle.shutdown(Shutdown::Both).unwrap();
        for worker in workers {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                io::ErrorKind::BrokenPipe
            );
            worker.join().unwrap();
        }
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
