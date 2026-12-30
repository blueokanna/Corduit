//! WebSocket (RFC 6455) transport over any [`SyncStream`], on the session
//! state machine from [`courierust::courierust_ws`].
//!
//! One implementation serves both directions of the engine:
//!
//! * **client** — [`WebSocket::connect`] performs the opening handshake
//!   (RFC 6455 §4.1) over an already-established stream and then drives a
//!   masking client session. This is the VMess `ws` / `tls+ws` transport;
//! * **server** — [`WebSocket::accepted`] wraps a stream whose HTTP
//!   upgrade has already been answered (the RPC server's connection
//!   thread does that with the H/1 codec).
//!
//! Framing, masking, fragmentation, UTF-8 validation, the close handshake
//! and the per-connection limits all come from `courierust_ws`; this
//! module only adapts it to the engine's synchronous [`SyncStream`] surface:
//!
//! * [`Read`] yields the payload of the next data message (text or binary,
//!   control frames handled transparently);
//! * [`Write`] sends one binary message per call — a proxy tunnel carries
//!   opaque bytes, which is exactly what a binary frame is for;
//! * [`send_text`](WebSocket::send_text) / [`read_message`](WebSocket::read_message)
//!   are the message-level API the JSON-RPC server uses.
//!
//! Idle reads surface as `WouldBlock`/`TimedOut`, so the relay's poll
//! cadence (see [`RELAY_READ_POLL`](crate::common::stream::RELAY_READ_POLL))
//! applies unchanged: a stalled read always releases the stream within one
//! poll interval.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use courierust::courierust_bytes::Bytes;
use courierust::courierust_error::ErrorKind as CourierKind;
use courierust::courierust_io::{BufReader, Read as CRead, Write as CWrite};
use courierust::courierust_ws::handshake::{accept_key, generate_key, is_token};
use courierust::courierust_ws::{
    Event, FrameWriter, MaskSource, Role, Session, SessionConfig, StreamSink,
};

use crate::common::stream::{SyncStream, handshake::Handshake, shutdown_lenient};

/// Largest single frame / message accepted from the peer (16 MiB). The
/// wire length field is 64-bit, so an unbounded value would let a peer
/// request an arbitrary allocation.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// Read buffer the session keeps in front of the transport.
const READ_BUFFER: usize = 16 * 1024;

/// Upper bound on the opening handshake response (headers only).
const MAX_HANDSHAKE_RESPONSE: usize = 16 * 1024;

/// Budget for the opening handshake, armed as a socket read/write timeout
/// so a peer that accepts the connection and then goes silent cannot park
/// the dialing worker forever.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// One message received from the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A complete UTF-8 text message.
    Text(String),
    /// A complete binary message.
    Binary(Vec<u8>),
    /// The peer's closing frame (our reply has already been sent).
    Close,
}

/// The two halves of the session share one transport: the reader must hold
/// the socket while the writer masks and sends into it.
struct SharedIo<S: SyncStream> {
    stream: Arc<Mutex<S>>,
}

impl<S: SyncStream> SharedIo<S> {
    fn with_locked<R>(&self, f: impl FnOnce(&mut S) -> io::Result<R>) -> io::Result<R> {
        let mut guard = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("websocket: transport lock poisoned"))?;
        f(&mut guard)
    }
}

impl<S: SyncStream> CRead for SharedIo<S> {
    fn read(&mut self, buf: &mut [u8]) -> courierust::Result<usize> {
        self.with_locked(|stream| Read::read(stream, buf))
            .map_err(transport_error)
    }
}

impl<S: SyncStream> CWrite for SharedIo<S> {
    fn write(&mut self, buf: &[u8]) -> courierust::Result<usize> {
        self.with_locked(|stream| Write::write(stream, buf))
            .map_err(transport_error)
    }

    fn flush(&mut self) -> courierust::Result<()> {
        self.with_locked(|stream| Write::flush(stream))
            .map_err(transport_error)
    }
}

/// Translate a transport error into courierust's error space, keeping the
/// kinds the session distinguishes (idle vs. dead peer).
fn transport_error(e: io::Error) -> courierust::Error {
    let kind = match e.kind() {
        io::ErrorKind::WouldBlock => CourierKind::WouldBlock,
        io::ErrorKind::TimedOut => CourierKind::Timeout,
        io::ErrorKind::UnexpectedEof => CourierKind::UnexpectedEof,
        _ => CourierKind::Io,
    };
    courierust::Error::with_message(kind, e.to_string())
}

/// A synchronous WebSocket connection over `S`.
///
/// The session is guarded by a mutex because [`SyncStream::shutdown`]
/// takes `&self` (the relay may half-close from the direction that reached
/// EOF while the other thread is between reads). Every lock is held for
/// one bounded operation at most.
pub struct WebSocket<S: SyncStream> {
    stream: Arc<Mutex<S>>,
    session: Mutex<Session<SharedIo<S>, StreamSink<SharedIo<S>>>>,
    /// Payload bytes of the current message not yet handed to the caller.
    pending: Bytes,
    pending_pos: usize,
    close_sent: AtomicBool,
}

impl<S: SyncStream> WebSocket<S> {
    /// Perform the client opening handshake over `stream`.
    ///
    /// `host` is the `Host` header value (the proxy server name, or the
    /// configured `ws-opts.host`), `path` the request target. `headers`
    /// are extra request headers from the outbound configuration; they are
    /// validated (token name, no CR/LF in the value) and may not override
    /// the handshake's own headers.
    pub fn connect(
        stream: S,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> io::Result<Self> {
        Self::connect_with_timeout(stream, host, path, headers, HANDSHAKE_TIMEOUT)
    }

    pub(crate) fn connect_with_timeout(
        mut stream: S,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
        budget: Duration,
    ) -> io::Result<Self> {
        validate_host(host)?;
        validate_path(path)?;
        let end = Instant::now() + budget.min(HANDSHAKE_TIMEOUT);

        let key = generate_key()
            .map_err(|e| io::Error::other(format!("websocket: no entropy for the key: {e}")))?;
        let mut request = String::with_capacity(256);
        request.push_str("GET ");
        request.push_str(path);
        request.push_str(" HTTP/1.1\r\nHost: ");
        request.push_str(host);
        request.push_str("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ");
        request.push_str(&key);
        request.push_str("\r\nSec-WebSocket-Version: 13\r\n");
        let mut protocols = None;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("upgrade")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("sec-websocket-key")
                || name.eq_ignore_ascii_case("sec-websocket-version")
            {
                continue;
            }
            if !is_token(name)
                || invalid_field(value)
                || name.eq_ignore_ascii_case("sec-websocket-extensions")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("content-length")
                || (name.eq_ignore_ascii_case("sec-websocket-protocol")
                    && (protocols.replace(value.as_str()).is_some()
                        || !tokens(value).all(is_token)))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("websocket: illegal request header {name:?}"),
                ));
            }
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");

        let mut handshake = Handshake {
            io: &mut stream,
            end,
        };
        handshake.write_all(request.as_bytes())?;
        handshake.flush()?;
        let (response, split) = read_handshake_response(&mut handshake)?;
        verify_handshake(&response[..split], &key, protocols)?;

        Ok(Self::session(
            stream,
            Role::Client,
            MAX_MESSAGE,
            &response[split..],
        ))
    }

    /// Wrap a stream whose HTTP upgrade this process has already answered.
    ///
    /// `max_message` caps one (possibly fragmented) message; the caller
    /// owns the handshake, exactly as the RPC server's HTTP layer does.
    pub fn accepted(stream: S, max_message: usize) -> Self {
        Self::session(stream, Role::Server, max_message, &[])
    }

    fn session(stream: S, role: Role, max_message: usize, prefix: &[u8]) -> Self {
        let stream = Arc::new(Mutex::new(stream));
        let reader = SharedIo {
            stream: stream.clone(),
        };
        let writer = SharedIo {
            stream: stream.clone(),
        };
        let mask = match role {
            Role::Client => MaskSource::Random,
            Role::Server => MaskSource::None,
        };
        let config = SessionConfig {
            role,
            max_frame: max_message,
            max_message,
            max_fragments: 0,
            compression: None,
            auto_pong: true,
        };
        let mut reader = BufReader::new(reader, READ_BUFFER);
        reader.seed(prefix);
        let session = Session::new(
            reader,
            FrameWriter::new(StreamSink::new(writer), mask, None),
            config,
        );
        Self {
            stream,
            session: Mutex::new(session),
            pending: Bytes::new(),
            pending_pos: 0,
            close_sent: AtomicBool::new(false),
        }
    }

    /// Receive the next complete data message, or [`Message::Close`] once
    /// the peer starts the closing handshake.
    ///
    /// Returns `WouldBlock`/`TimedOut` when the transport produced no
    /// complete message within its read timeout; all partial state is
    /// retained, so the next call resumes exactly where this one stopped.
    pub fn read_message(&mut self) -> io::Result<Message> {
        loop {
            if let Some(message) = self.read_event()? {
                return Ok(message);
            }
        }
    }

    /// A handled Ping or Pong still counts as peer activity for an idle timer.
    pub(crate) fn read_event(&mut self) -> io::Result<Option<Message>> {
        Ok(match self.next_event()? {
            Event::Text(text) => Some(Message::Text(text)),
            Event::Binary(bytes) => Some(Message::Binary(bytes.to_vec())),
            Event::Ping(_) | Event::Pong(_) => None,
            Event::Close(_) => Some(Message::Close),
        })
    }

    fn next_event(&mut self) -> io::Result<Event> {
        let mut session = self
            .session
            .lock()
            .map_err(|_| io::Error::other("websocket: session lock poisoned"))?;
        let event = session
            .poll_message()
            .map_err(session_error)?
            .ok_or(io::ErrorKind::WouldBlock)?;
        if !matches!(event, Event::Text(_) | Event::Binary(_)) {
            let _ = session.flush();
        }
        Ok(event)
    }

    /// Send one text message.
    pub fn send_text(&mut self, text: &str) -> io::Result<()> {
        self.session_mut(|session| session.send_text(text))
    }

    /// Send one binary message.
    pub fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.session_mut(|session| session.send_binary(data))
    }

    /// Send a Ping (the peer answers with a Pong carrying the same payload).
    pub fn send_ping(&mut self, payload: &[u8]) -> io::Result<()> {
        self.session_mut(|session| session.send_ping(payload))
    }

    /// Start the closing handshake with code 1000. Idempotent.
    pub fn close(&mut self) -> io::Result<()> {
        self.close_with(1000, "")
    }

    /// Start the closing handshake with an explicit code (RFC 6455 §7.4:
    /// `1001` for going away, `1011` for an internal failure the peer should
    /// be told about). Idempotent.
    pub fn close_with(&mut self, code: u16, reason: &str) -> io::Result<()> {
        if self.close_sent.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.session_mut(|session| session.close(code, reason))
    }

    fn session_mut<R>(
        &mut self,
        f: impl FnOnce(&mut Session<SharedIo<S>, StreamSink<SharedIo<S>>>) -> courierust::Result<R>,
    ) -> io::Result<R> {
        let mut session = self
            .session
            .lock()
            .map_err(|_| io::Error::other("websocket: session lock poisoned"))?;
        let out = f(&mut session).map_err(session_error)?;
        session.flush().map_err(session_error)?;
        Ok(out)
    }
}

impl<S: SyncStream> Read for WebSocket<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        for _ in 0..16 {
            if self.pending.is_empty() {
                self.pending = match self.next_event() {
                    Ok(Event::Binary(data)) => data,
                    Ok(Event::Text(text)) => Bytes::from(text.into_bytes()),
                    Ok(Event::Ping(_) | Event::Pong(_)) => continue,
                    Ok(Event::Close(_)) => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                    Err(e) => return Err(e),
                };
                if self.pending.is_empty() {
                    continue;
                }
            }
            let n = (self.pending.len() - self.pending_pos).min(buf.len());
            buf[..n].copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            if self.pending_pos == self.pending.len() {
                self.pending = Bytes::new();
                self.pending_pos = 0;
            }
            return Ok(n);
        }
        Err(crate::common::stream::yield_read())
    }
}

impl<S: SyncStream> Write for WebSocket<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.send_binary(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.session_mut(|session| session.flush())
    }
}

impl<S: SyncStream> SyncStream for WebSocket<S> {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.stream.lock().ok()?.poll_source()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        // A relay can finish an upload before the first response byte. A
        // WebSocket Close ends both directions, so it cannot signal a TCP FIN.
        if how == Shutdown::Write {
            return Ok(());
        }
        if how == Shutdown::Both
            && !self.close_sent.swap(true, Ordering::AcqRel)
            && let Ok(mut session) = self.session.lock()
        {
            let _ = session.close(1000, "");
            let _ = session.flush();
        }
        self.with_stream(|stream| shutdown_lenient(stream, how))
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.lock().ok().and_then(|s| s.peer_addr())
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.with_stream(|stream| stream.set_read_timeout(timeout))
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.with_stream(|stream| stream.set_write_timeout(timeout))
    }
}

impl<S: SyncStream> WebSocket<S> {
    fn with_stream<R>(&self, f: impl FnOnce(&mut S) -> io::Result<R>) -> io::Result<R> {
        let mut guard = self
            .stream
            .lock()
            .map_err(|_| io::Error::other("websocket: transport lock poisoned"))?;
        f(&mut guard)
    }
}

/// Map a session error onto the engine's `io` error space.
fn session_error(e: courierust::Error) -> io::Error {
    let kind = match e.kind {
        CourierKind::WouldBlock => io::ErrorKind::WouldBlock,
        CourierKind::Timeout => io::ErrorKind::TimedOut,
        CourierKind::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        CourierKind::Protocol | CourierKind::InvalidHeader | CourierKind::Overflow => {
            io::ErrorKind::InvalidData
        }
        CourierKind::Canceled => cancelled_kind(),
        CourierKind::Io | CourierKind::Other => io::ErrorKind::Other,
        _ => io::ErrorKind::Other,
    };

    io::Error::new(kind, Deferred(e))
}

/// An `io::Error` payload that renders the underlying error on demand.
///
/// `io::Error::new` wants an owned payload, and `e.to_string()` is the obvious
/// way to supply one — but that allocates a `String` (and grows a `Vec`, and
/// reallocs) on a path that runs once per failed frame write. Borrowing the
/// error instead makes producing it free, and moves the formatting to the
/// single place that can legitimately afford it: whoever prints the error.
///
/// This is the part that makes the trade-off disappear. Reporting a static
/// message per kind is cheaper but loses the cause; formatting eagerly keeps the
/// cause but pays for it on every failure. Deferring keeps both.
struct Deferred(courierust::Error);

impl std::fmt::Display for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::fmt::Debug for Deferred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

impl std::error::Error for Deferred {}

/// The `io` kind a cancelled session maps to.
///
/// It must not be [`io::ErrorKind::Interrupted`]. `std::io::Write::write_all`
/// retries `Interrupted` **without a bound**, so a cancellation reported that
/// way is not an error a relay can act on: every frame write re-enters
/// `WebSocket::write`, fails, maps, allocates and retries, with no syscall to
/// block in. That is a userspace spin at roughly one core per direction, and on
/// a phone it is measurable as heat and as every other application stalling.
fn cancelled_kind() -> io::ErrorKind {
    io::ErrorKind::ConnectionAborted
}

#[cfg(test)]
mod cancellation_kind_tests {
    use super::*;

    /// Counts the attempts `write_all` makes before it gives up.
    struct Counting {
        kind: io::ErrorKind,
        attempts: usize,
    }

    impl io::Write for Counting {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            self.attempts += 1;
            Err(io::Error::new(self.kind, "session canceled"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The mapping and the retry behaviour are one invariant, so both are
    /// asserted here: a kind is only safe for cancellation if `write_all`
    /// returns instead of retrying it.
    #[test]
    fn a_cancelled_session_is_not_retried_by_write_all() {
        let mut writer = Counting {
            kind: cancelled_kind(),
            attempts: 0,
        };
        assert!(writer.write_all(b"frame").is_err());
        assert_eq!(
            writer.attempts, 1,
            "the error has to reach the caller on the first attempt"
        );

        let mut interrupt = Counting {
            kind: io::ErrorKind::Interrupted,
            attempts: 0,
        };
        let mut bounded = 0usize;
        while bounded < 64 && interrupt.attempts < 64 {
            if interrupt.write(b"frame").is_err() {
                bounded += 1;
            }
        }
        assert_eq!(
            interrupt.attempts, 64,
            "Interrupted is retried without a bound — that is why cancellation must not map to it"
        );
    }
}

/// Validate the `Host` header value.
fn validate_host(host: &str) -> io::Result<()> {
    if host.is_empty() || crate::common::text::has_line_breaking_byte(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "websocket: illegal Host value",
        ));
    }
    Ok(())
}

/// Validate the request target.
fn validate_path(path: &str) -> io::Result<()> {
    if !path.starts_with('/') || crate::common::text::has_line_breaking_byte(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "websocket: the request path must start with '/' and hold no control byte",
        ));
    }
    Ok(())
}

/// The split point separates the HTTP head from any coalesced frame bytes.
fn read_handshake_response(stream: &mut impl Read) -> io::Result<(Vec<u8>, usize)> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while head.len() < MAX_HANDSHAKE_RESPONSE {
        let limit = chunk.len().min(MAX_HANDSHAKE_RESPONSE - head.len());
        match stream.read(&mut chunk[..limit]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "websocket: the peer closed during the handshake",
                ));
            }
            Ok(n) => {
                let scan = head.len().saturating_sub(3);
                head.extend_from_slice(&chunk[..n]);
                if let Some(i) = head[scan..].windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok((head, scan + i + 4));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "websocket: handshake response too large",
    ))
}

/// Validate the status line and the `Sec-WebSocket-Accept` value
/// (RFC 6455 §4.1: any mismatch must fail the connection).
fn verify_handshake(response: &[u8], key: &str, protocols: Option<&str>) -> io::Result<()> {
    let text = std::str::from_utf8(response).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket: the handshake response is not UTF-8",
        )
    })?;
    let expected = accept_key(key).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("websocket: cannot derive the accept value: {e}"),
        )
    })?;
    if !valid_upgrade(text, Some(&expected), protocols) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket: the handshake response does not match the request",
        ));
    }
    Ok(())
}

fn invalid_field(value: &str) -> bool {
    value.bytes().any(|b| b != b'\t' && b.is_ascii_control())
}

fn tokens(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(|s| s.trim_matches([' ', '\t']))
}

/// HTTPUpgrade also switches to `websocket` but carries raw bytes. In that
/// mode no nonce was offered and an RFC 6455 accept header is a mismatch.
pub(crate) fn valid_upgrade(head: &str, expected: Option<&str>, protocols: Option<&str>) -> bool {
    let Some(head) = head.strip_suffix("\r\n\r\n") else {
        return false;
    };
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if !status.starts_with("HTTP/1.1 101 ") || invalid_field(status) {
        return false;
    }
    let (mut switched, mut connection, mut protocol) = (false, false, false);
    let mut accept = None;
    for line in lines {
        let Some((name, raw)) = line.split_once(':') else {
            return false;
        };
        if !is_token(name) || invalid_field(raw) {
            return false;
        }
        let value = raw.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("upgrade") {
            if switched || !value.eq_ignore_ascii_case("websocket") {
                return false;
            }
            switched = true;
        } else if name.eq_ignore_ascii_case("connection") {
            for token in tokens(value) {
                if !is_token(token) || token.eq_ignore_ascii_case("close") {
                    return false;
                }
                connection |= token.eq_ignore_ascii_case("upgrade");
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            if accept.replace(value).is_some() {
                return false;
            }
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            if protocol || !protocols.is_some_and(|list| tokens(list).any(|t| t == value)) {
                return false;
            }
            protocol = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("sec-websocket-extensions")
        {
            return false;
        }
    }
    switched && connection && accept == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader as StdBufReader};
    use std::net::{TcpListener, TcpStream};

    /// Answer the opening handshake with the codec's own primitives, then
    /// echo every text message back.
    fn run_echo_server(listener: TcpListener) {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = StdBufReader::new(stream.try_clone().unwrap());
        let mut key = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("sec-websocket-key")
            {
                key = value.trim().to_string();
            }
        }
        let accept = accept_key(&key).unwrap();
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        Write::write_all(&mut &stream, response.as_bytes()).unwrap();

        let mut ws = WebSocket::accepted(stream, MAX_MESSAGE);
        loop {
            match ws.read_message() {
                Ok(Message::Text(text)) => {
                    let reply = format!("echo:{text}");
                    if ws.send_text(&reply).is_err() {
                        return;
                    }
                }
                Ok(Message::Binary(data)) => {
                    if ws.send_binary(&data).is_err() {
                        return;
                    }
                }
                Ok(Message::Close) => {
                    let _ = ws.close();
                    return;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => return,
            }
        }
    }

    fn echo_pair() -> (WebSocket<TcpStream>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || run_echo_server(listener));
        let client = WebSocket::connect(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "/ws",
            &HashMap::new(),
        )
        .unwrap();
        (client, server)
    }

    /// Read until `expected` bytes arrived, tolerating idle polls.
    fn read_expected(ws: &mut WebSocket<TcpStream>, expected: &[u8]) -> Vec<u8> {
        let mut total = Vec::new();
        for _ in 0..200 {
            if total.len() >= expected.len() {
                break;
            }
            let mut buf = [0u8; 64];
            match ws.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => total.extend_from_slice(&buf[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e) => panic!("read failed: {e}"),
            }
        }
        total
    }

    #[test]
    fn client_handshake_and_text_roundtrip() {
        let (mut client, server) = echo_pair();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        client.send_text("hello").unwrap();
        assert_eq!(read_expected(&mut client, b"echo:hello"), b"echo:hello");
        client.close().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn binary_write_is_one_masked_binary_frame() {
        let (mut client, server) = echo_pair();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        client.write_all(b"\x00\x01\x02 opaque").unwrap();
        client.flush().unwrap();
        assert_eq!(
            read_expected(&mut client, b"\x00\x01\x02 opaque"),
            b"\x00\x01\x02 opaque"
        );
        client.close().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn upload_eof_keeps_the_websocket_open_for_the_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        for stream in [&socket, &peer] {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let mut client = WebSocket::session(socket, Role::Client, MAX_MESSAGE, &[]);
        let mut server = WebSocket::accepted(peer, MAX_MESSAGE);
        client.write_all(b"request").unwrap();
        client.finish_write().unwrap();
        assert_eq!(
            server.read_message().unwrap(),
            Message::Binary(b"request".to_vec())
        );
        assert!(!client.close_sent.load(Ordering::Acquire));
        server.send_binary(b"response").unwrap();
        assert_eq!(
            client.read_message().unwrap(),
            Message::Binary(b"response".to_vec())
        );
        client.shutdown(Shutdown::Both).unwrap();
        assert_eq!(server.read_message().unwrap(), Message::Close);
    }

    #[test]
    fn upgrade_keeps_coalesced_frames_at_every_head_boundary() {
        let header = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        let frames = b"\x82\x03one\x82\x03two";
        let wire = [header.as_slice(), frames.as_slice()].concat();
        for i in 0..=wire.len() {
            let mut stream = wire[..i].chain(&wire[i..]);
            let (buf, end) = read_handshake_response(&mut stream).unwrap();
            assert_eq!(&buf[..end], header);
            verify_handshake(&buf[..end], "dGhlIHNhbXBsZSBub25jZQ==", None).unwrap();
            let mut tail = buf[end..].to_vec();
            stream.read_to_end(&mut tail).unwrap();
            assert_eq!(tail, frames);
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        drop(socket);
        let mut ws = WebSocket::session(client, Role::Client, MAX_MESSAGE, frames);
        assert_eq!(ws.read_message().unwrap(), Message::Binary(b"one".to_vec()));
        assert_eq!(ws.read_message().unwrap(), Message::Binary(b"two".to_vec()));
        let mut max = vec![b'x'; MAX_HANDSHAKE_RESPONSE - 4];
        max.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            read_handshake_response(&mut max.as_slice()).unwrap().1,
            MAX_HANDSHAKE_RESPONSE
        );
        max.insert(0, b'x');
        assert_eq!(
            read_handshake_response(&mut max.as_slice())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn upgrade_requires_unambiguous_framing_and_an_offered_protocol() {
        let base = "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: expected\r\n";
        let check = |extra: &str, protocols| {
            valid_upgrade(&format!("{base}{extra}\r\n"), Some("expected"), protocols)
        };
        assert!(check("", None));
        assert!(check("Sec-WebSocket-Protocol: v2\r\n", Some("v1, v2")));
        for bad in [
            "Sec-WebSocket-Accept: expected",
            "Upgrade: websocket",
            "Connection: close",
            "Content-Length: 0",
            "Transfer-Encoding: chunked",
            "Sec-WebSocket-Extensions: permessage-deflate",
            "Sec-WebSocket-Protocol: v3",
            "Sec-WebSocket-Protocol: v1\r\nSec-WebSocket-Protocol: v2",
            " malformed: value",
            "Broken",
            "Header: x\ny",
        ] {
            assert!(!check(&format!("{bad}\r\n"), Some("v1, v2")), "{bad}");
        }
        for version in ["HTTP/1.0", "garbage", "HTTP/2"] {
            let response = format!("{base}\r\n").replace("HTTP/1.1", version);
            assert!(!valid_upgrade(&response, Some("expected"), None));
        }
    }

    #[test]
    fn handshake_requires_the_matching_accept_value() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
                )
                .unwrap();
        });
        let err = WebSocket::connect(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "/ws",
            &HashMap::new(),
        )
        .err()
        .expect("a wrong accept value must fail the handshake");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }

    #[test]
    fn status_other_than_101_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let err = WebSocket::connect(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "/ws",
            &HashMap::new(),
        )
        .err()
        .expect("a non-101 status must fail the handshake");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
    }

    #[test]
    fn illegal_request_headers_are_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut headers = HashMap::new();
        headers.insert("X-Evil".to_string(), "a\r\nInjected: 1".to_string());
        let err = WebSocket::connect(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "/ws",
            &headers,
        )
        .err()
        .expect("CRLF in a header value must be refused before any byte is sent");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn illegal_path_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let err = WebSocket::connect(
            TcpStream::connect(addr).unwrap(),
            "localhost",
            "no-leading-slash",
            &HashMap::new(),
        )
        .err()
        .expect("a path without a leading slash must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
