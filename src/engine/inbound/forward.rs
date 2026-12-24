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
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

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
    let mut pending: Vec<u8> = Vec::new();
    let mut eof = false;

    let deadline = Instant::now() + RESPONSE_DEADLINE;

    let (status, headers, chunked, content_length) =
        read_head(read, &mut pending, &mut eof, deadline)?;

    let no_body = is_head
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED;

    let body: Vec<u8> = if no_body {
        Vec::new()
    } else if chunked {
        read_chunked(read, &mut pending, &mut eof, deadline)?
    } else if let Some(length) = content_length {
        read_exact(read, &mut pending, &mut eof, deadline, length)?
    } else {
        // No framing: the origin is expected to close the connection.
        read_until_eof(read, &mut pending, &mut eof, deadline)?
    };

    // Re-frame for the client: drop framing/hop-by-hop headers; the inbound
    // emits its own Content-Length based on the buffered body.
    let mut resp_headers = HeaderMap::new();
    let connection_named = connection_tokens(&headers);
    for (name, value) in headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || connection_named.contains(&lower)
            || lower == "content-length"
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

/// Read the response head (status line + headers) and return the parsed
/// status, header map, chunked flag and content-length.
fn read_head<R: Read>(
    read: &mut R,
    pending: &mut Vec<u8>,
    eof: &mut bool,
    deadline: Instant,
) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 2048];

    // Locate the end of the header block. The status line and headers are
    // scanned from `buf` (the accumulated head), which may contain a few
    // body bytes after the `\r\n\r\n` separator.
    let parsed = loop {
        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(Error::network(format!(
                "Response headers exceeded {} bytes",
                MAX_RESPONSE_HEADER_BYTES
            )));
        }
        if let Some(end) = find_subsequence(&buf, b"\r\n\r\n") {
            let head = &buf[..end];
            let rest = &buf[end + 4..];
            let parsed = parse_head(head)?;
            break (parsed.0, parsed.1, parsed.2, parsed.3, rest.to_vec());
        }

        if Instant::now() > deadline {
            return Err(Error::network("Timed out waiting for response headers"));
        }
        let n = match read.read(&mut tmp) {
            Ok(0) => {
                *eof = true;
                if buf.is_empty() {
                    return Err(Error::network("No response received from server"));
                }
                return Err(Error::network(
                    "Malformed response: missing header terminator",
                ));
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(Error::network(format!("Failed to read response: {e}"))),
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    let (status, headers, chunked, content_length, body_pending) = parsed;
    // Preserve any bytes already read past the header block.
    pending.clear();
    pending.extend_from_slice(&body_pending);
    Ok((status, headers, chunked, content_length))
}

/// Parse a response head block (status line + header lines) into
/// `(status, headers, chunked, content_length)`.
fn parse_head(head: &[u8]) -> Result<(StatusCode, HeaderMap, bool, Option<u64>)> {
    let lines: Vec<&[u8]> = head.split(|b| *b == b'\n').collect();
    let status_line = lines
        .first()
        .ok_or_else(|| Error::network("Empty response head"))?;
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);

    // HTTP/1.x <code> <reason>
    let status = parse_status(status_line)?;

    let mut headers = HeaderMap::new();
    let mut chunked = false;
    let mut content_length: Option<u64> = None;

    for line in lines.iter().skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        // Split on the first `:` (slice::split_once is unstable).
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

/// Read a chunked response body (RFC 7230 §4.1), returning decoded bytes.
fn read_chunked<R: Read>(
    read: &mut R,
    pending: &mut Vec<u8>,
    eof: &mut bool,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = std::mem::take(pending);

    loop {
        // Read a chunk-size line.
        let size_line = loop {
            if let Some(pos) = find_subsequence(&buf, b"\r\n") {
                let line = buf.drain(..pos + 2).collect::<Vec<_>>();
                break line;
            }
            if buf.len() > 1024 {
                return Err(Error::network("Chunk size line too long"));
            }
            if Instant::now() > deadline {
                return Err(Error::network("Timed out reading chunk size"));
            }
            // Read into a growing buffer.
            let mut tmp = [0u8; 2048];
            let n = match read.read(&mut tmp) {
                Ok(0) => {
                    *eof = true;
                    return Err(Error::network("EOF in chunk size line"));
                }
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(Error::network(format!("Failed to read chunk size: {e}"))),
            };
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_str = std::str::from_utf8(
            size_line
                .strip_suffix(b"\r\n")
                .unwrap_or(&size_line)
                .split(|b| *b == b';')
                .next()
                .unwrap_or_default(),
        )
        .map_err(|_| Error::network("Invalid chunk size"))?;
        let size = usize::from_str_radix(size_str.trim(), 16)
            .map_err(|_| Error::network("Invalid chunk size"))?;

        if size == 0 {
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(pos) = find_subsequence(&buf, b"\r\n") {
                    buf.drain(..pos + 2);
                    break;
                }
                let mut tmp = [0u8; 2048];
                let n = match read.read(&mut tmp) {
                    Ok(0) => {
                        *eof = true;
                        return Err(Error::network("EOF in trailers"));
                    }
                    Ok(n) => n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(Error::network(format!("Failed to read trailers: {e}"))),
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            break;
        }

        if out.len().saturating_add(size) > MAX_RESPONSE_BODY_BYTES {
            return Err(Error::network("Response body exceeds limit"));
        }

        // Read exactly `size` data bytes + CRLF.
        let target = out.len() + size;
        while out.len() < target {
            let need = target - out.len();
            if !buf.is_empty() {
                let take = std::cmp::min(need, buf.len());
                out.extend_from_slice(&buf.drain(..take).collect::<Vec<_>>());
                continue;
            }
            let mut tmp = [0u8; 2048];
            let n = match read.read(&mut tmp) {
                Ok(0) => {
                    *eof = true;
                    return Err(Error::network("EOF in chunk data"));
                }
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(Error::network(format!("Failed to read chunk data: {e}"))),
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        // Consume the trailing CRLF after the chunk data.
        if buf.is_empty() {
            let mut crlf = [0u8; 2];
            let n = match read.read(&mut crlf) {
                Ok(0) => {
                    *eof = true;
                    return Err(Error::network("EOF in chunk CRLF"));
                }
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(Error::network(format!("Failed to read chunk CRLF: {e}"))),
            };
            let _ = n;
        } else {
            buf.drain(..std::cmp::min(2, buf.len()));
        }
    }

    *pending = buf;
    Ok(out)
}

/// Read exactly `length` bytes (using any already-buffered bytes first).
fn read_exact<R: Read>(
    read: &mut R,
    pending: &mut Vec<u8>,
    eof: &mut bool,
    deadline: Instant,
    length: u64,
) -> Result<Vec<u8>> {
    if length > MAX_RESPONSE_BODY_BYTES as u64 {
        return Err(Error::network("Response body exceeds limit"));
    }
    let mut out: Vec<u8> = Vec::with_capacity(length as usize);
    let mut buf = std::mem::take(pending);

    while (out.len() as u64) < length {
        if Instant::now() > deadline {
            return Err(Error::network("Timed out reading response body"));
        }
        let need = (length as usize) - out.len();
        if !buf.is_empty() {
            let take = std::cmp::min(need, buf.len());
            out.extend_from_slice(&buf.drain(..take).collect::<Vec<_>>());
            continue;
        }
        let mut tmp = [0u8; 2048];
        let n = match read.read(&mut tmp) {
            Ok(0) => {
                *eof = true;
                return Err(Error::network("Connection closed before body was complete"));
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(Error::network(format!("Failed to read response body: {e}"))),
        };
        buf.extend_from_slice(&tmp[..n]);
    }

    *pending = buf;
    Ok(out)
}

/// Read until EOF (close-delimited body), bounded by the size limit.
fn read_until_eof<R: Read>(
    read: &mut R,
    pending: &mut Vec<u8>,
    eof: &mut bool,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf = std::mem::take(pending);

    loop {
        if out.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(Error::network("Response body exceeds limit"));
        }
        if Instant::now() > deadline {
            return Err(Error::network("Timed out reading response body"));
        }
        if !buf.is_empty() {
            let take = std::cmp::min(MAX_RESPONSE_BODY_BYTES - out.len(), buf.len());
            out.extend_from_slice(&buf.drain(..take).collect::<Vec<_>>());
            continue;
        }
        let mut tmp = [0u8; 2048];
        let n = match read.read(&mut tmp) {
            Ok(0) => {
                *eof = true;
                break;
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(Error::network(format!("Failed to read response body: {e}"))),
        };
        buf.extend_from_slice(&tmp[..n]);
    }

    *pending = buf;
    Ok(out)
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
