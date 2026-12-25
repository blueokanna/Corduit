//! NaiveProxy outbound.
//!
//! One TCP stream per HTTP/2 CONNECT over verified TLS. The only ALPN offer
//! is `h2`. Optional Basic credentials are sent after the TLS handshake.
//! RFC 9113 §8.3.1 limits the request pseudo-headers to `:method` and `:authority`.
//!
//! As in `NaiveProxyDelegate::ParsePaddingHeaders`, the explicit padding type
//! takes precedence over the legacy `padding` header. Variant 1 frames the
//! first eight records independently in each direction. Both HTTP/2 windows
//! account for the entire DATA payload. MASQUE shares this HTTP/2 transport
//! and uses its own Capsule framing.

#[cfg(test)]
mod interop;
mod padding;

use crate::common::stream::handshake::left;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use courierust::courierust_bytes::{Bytes, BytesMut};
use courierust::courierust_h2::error::ErrorCode;
use courierust::courierust_h2::frame::{self, Frame};
use courierust::courierust_h2::settings::Settings;
use courierust::courierust_hpack::{Decoder, Encoder, HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use tracing::debug;

use crate::common::socket::connect_host;
use crate::common::stream::{BoxStream, SyncStream, is_benign_shutdown_error};
use crate::engine::config::{OutboundConfig, proxy_options::NaiveOptions};
use crate::engine::connection_tracker::TrackedConnection;
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{OutboundProxy, TargetAddr, UdpReplySink};
use crate::engine::tls::{ClientConfig, TlsConnector};

/// TCP connect + handshake + `CONNECT` verdict budget.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest `DATA` payload this client sends in one frame. The peer's
/// `SETTINGS_MAX_FRAME_SIZE` and the flow-control window bound it further.
const MAX_DATA: usize = 16 * 1024;
/// The frame size this client advertises, so the largest frame it accepts is
/// the same number (RFC 9113 §6.5.2).
const MAX_FRAME_SIZE: usize = 16 * 1024;
/// How long a write may wait for the peer to widen its flow-control window
/// before the condition is reported as a timeout.
const WRITE_BUDGET: Duration = Duration::from_secs(30);
/// Received `DATA` credit is handed back once this much has piled up: the peer
/// never stalls on a round trip, and the window updates stay rare.
const CREDIT_THRESHOLD: u32 = 32 * 1024;
/// Hard cap on undelivered `DATA`. Credit is returned as the caller consumes
/// bytes (see `H2Tunnel::read`), so a peer that respects its window can never
/// hold more than the 65535-byte initial window's worth here.
const MAX_READY_BYTES: usize = 65535;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The initial flow-control window, fixed by RFC 9113 §6.9.2 until a
/// `SETTINGS_INITIAL_WINDOW_SIZE` changes it.
const INITIAL_WINDOW: i64 = 65535;
/// A window may never exceed 2^31-1 (RFC 9113 §6.9.1).
const MAX_WINDOW: i64 = 0x7fff_ffff;
/// A browser-shaped `User-Agent`. The tunnel is the point, but a client that
/// announces itself as a proxy is a client that a passive observer can pick
/// out.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
     Chrome/120.0.0.0 Safari/537.36";

// ---------------------------------------------------------------------------
// The tunnel
// ---------------------------------------------------------------------------

/// A single-stream HTTP/2 `CONNECT` tunnel.
///
/// This is deliberately *not* the engine's h2 session codec: that one treats a
/// `CONNECT` stream as bodyless — a `DATA` frame on it is a `PROTOCOL_ERROR`
/// there — while RFC 9113 §8.3.1 makes `DATA` the tunnel itself, which is the
/// whole of what naiveproxy needs. So the session state machine, with its
/// multiplexing, priorities and stream table, is not the right tool; what *is*
/// needed is small and is written here on top of the crate's frame codec and
/// HPACK, which do the byte-level work:
///
/// * frames are read and dispatched one at a time, and only the frames a
///   one-stream tunnel can see are meaningful,
/// * both flow-control windows are tracked and obeyed, and the credit for
///   received `DATA` is handed back as the caller consumes it — a caller
///   that stops reading stops the peer instead of growing a buffer,
/// * `SETTINGS`, `PING`, `WINDOW_UPDATE`, `RST_STREAM` and `GOAWAY` are
///   answered or obeyed, so a real server sees a well-behaved peer.
///
/// Everything else in HTTP/2 (push, priorities, trailers, multiplexing) is
/// rejected or ignored exactly as RFC 9113 prescribes for a peer that does not
/// use it.
pub(super) struct H2Tunnel {
    io: BoxStream,
    decoder: Option<Decoder>,
    stream_id: u32,
    /// Socket bytes that are not yet a whole frame.
    incoming: bytes::BytesMut,
    /// Reused by the serialized HTTP/2 writer.
    outgoing: BytesMut,
    /// Decoded `DATA` the caller has not taken yet.
    ready: Vec<u8>,
    ready_pos: usize,
    /// An incomplete header block (`HEADERS` + `CONTINUATION`).
    header_block: Option<Vec<u8>>,
    /// What the peer will accept: per stream, and for the connection.
    stream_window: i64,
    conn_window: i64,
    /// The peer's current settings, and the two this client acts on.
    peer_settings: Settings,
    peer_initial_window: i64,
    /// Window credit owed to the peer: padding as it arrives, payload as the
    /// caller consumes it (see `read`).
    uncredited: u32,
    /// The response head, once seen.
    status: Option<u16>,
    connect_protocol_enabled: bool,
    require_capsules: bool,
    header_ends_stream: bool,
    local_closed: bool,
    write_failed: bool,
    handshake_end: Option<Instant>,
    read_timeout: std::cell::Cell<Option<Duration>>,
    write_timeout: std::cell::Cell<Option<Duration>>,
    blocked_until: Option<Instant>,
    padding: padding::Padding,
    peer_closed: bool,
    /// Why the peer ended the stream, for the error message.
    reset: Option<ErrorCode>,
}

impl H2Tunnel {
    /// A tunnel over a fresh transport, before anything is on the wire.
    fn bare(io: BoxStream) -> Self {
        Self {
            io,
            decoder: Some(Decoder::new(4096, MAX_HEADER_BYTES)),
            stream_id: 1,
            incoming: bytes::BytesMut::new(),
            outgoing: BytesMut::new(),
            ready: Vec::new(),
            ready_pos: 0,
            header_block: None,
            stream_window: INITIAL_WINDOW,
            conn_window: INITIAL_WINDOW,
            peer_settings: Settings::default(),
            peer_initial_window: INITIAL_WINDOW,
            uncredited: 0,
            status: None,
            connect_protocol_enabled: false,
            require_capsules: false,
            header_ends_stream: false,
            local_closed: false,
            write_failed: false,
            handshake_end: None,
            read_timeout: std::cell::Cell::new(None),
            write_timeout: std::cell::Cell::new(None),
            blocked_until: None,
            padding: padding::Padding::default(),
            peer_closed: false,
            reset: None,
        }
    }

    /// Send the connection preface, our settings and the `CONNECT` request,
    /// then read the verdict.
    fn connect(
        io: BoxStream,
        authority: &str,
        fields: &HeaderList,
        deadline: Instant,
    ) -> Result<Self> {
        Self::open(io, authority, fields, deadline, false)
    }

    pub(super) fn connect_capsules(
        io: BoxStream,
        authority: &str,
        fields: &HeaderList,
        deadline: Instant,
    ) -> Result<Self> {
        Self::open(io, authority, fields, deadline, true)
    }

    fn open(
        io: BoxStream,
        authority: &str,
        fields: &HeaderList,
        deadline: Instant,
        require_capsules: bool,
    ) -> Result<Self> {
        let mut tunnel = Self::bare(io);
        tunnel.handshake_end = Some(deadline);
        tunnel.require_capsules = require_capsules;

        // The preface and the settings that say how this client wants to be
        // spoken to. `enable_push: 0` is required of a client that does not
        // want pushes (RFC 9113 §6.5.2) — a server that pushes anyway is then a
        // protocol error rather than something to be handled.
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(frame::CLIENT_PREFACE);
        let mut settings = BytesMut::new();
        Frame::Settings {
            ack: false,
            entries: Settings {
                header_table_size: 4096,
                enable_push: 0,
                max_concurrent_streams: 1,
                initial_window_size: 65535,
                max_frame_size: MAX_FRAME_SIZE as u32,
                max_header_list_size: 64 * 1024,
                no_rfc7540_priorities: 0,
            }
            .to_vec(),
        }
        .encode(&mut settings);
        out.extend_from_slice(settings.as_slice());

        // RFC 8441 §3. A client must not send :protocol until the proxy
        // enables extended CONNECT. This also withholds the credentials.
        if require_capsules {
            tunnel.arm_handshake()?;
            tunnel.io.write_all(&out)?;
            tunnel.io.flush()?;
            out.clear();
            tunnel.read_settings(deadline)?;
            if !tunnel.connect_protocol_enabled || tunnel.peer_settings.max_concurrent_streams == 0
            {
                return Err(Error::protocol(
                    "MASQUE proxy did not enable extended CONNECT",
                ));
            }
        }

        // The connection carries a single request. Release its dynamic table
        // before waiting for a response, even on long-lived associations.
        let mut block = BytesMut::new();
        {
            let mut encoder = Encoder::new();
            if tunnel.peer_settings.header_table_size < 4096 {
                encoder.set_peer_table_size(tunnel.peer_settings.header_table_size as usize);
            }
            encoder.encode(fields, &mut block);
        }
        if block.len() > MAX_FRAME_SIZE {
            return Err(Error::config(format!(
                "HTTP/2: the CONNECT header block is {} bytes, past the {MAX_FRAME_SIZE}-byte \
                 frame a peer refuses",
                block.len()
            )));
        }
        let mut headers = BytesMut::new();
        Frame::Headers {
            stream_id: tunnel.stream_id,
            block: Bytes::from(block.as_slice().to_vec()),
            end_stream: false,
            end_headers: true,
            priority: None,
        }
        .encode(&mut headers);
        out.extend_from_slice(headers.as_slice());

        tunnel.arm_handshake()?;
        tunnel
            .io
            .write_all(&out)
            .and_then(|()| tunnel.io.flush())
            .map_err(|e| Error::network(format!("HTTP/2: cannot send CONNECT: {e}")))?;

        if !require_capsules {
            tunnel.read_settings(deadline)?;
        }
        while tunnel.status.is_none() {
            tunnel.arm_handshake()?;
            match tunnel.pump(Some(deadline)) {
                Ok(()) => {}
                Err(e) if is_would_block(&e) => continue,
                Err(e) => {
                    return Err(Error::network(format!(
                        "HTTP/2: reading the CONNECT verdict failed: {e}"
                    )));
                }
            }
            if tunnel.peer_closed && tunnel.status.is_none() {
                return Err(Error::protocol(format!(
                    "HTTP/2: {authority} ended the stream before answering the CONNECT"
                )));
            }
        }
        if tunnel.require_capsules && tunnel.accepted() && tunnel.peer_closed {
            return Err(Error::protocol(
                "HTTP/2: the server ended the capsule tunnel as soon as it opened it",
            ));
        }
        let status = tunnel.status.expect("the loop exits only with a status");
        if !tunnel.accepted() {
            let hint = match status {
                401 | 407 => " (check proxy credentials)",
                _ => "",
            };
            return Err(super::http::connect_failure(
                status,
                format!("HTTP/2: CONNECT to {authority} was refused with status {status}{hint}"),
            ));
        }
        tunnel.arm_handshake()?;
        tunnel.handshake_end = None;
        tunnel.set_read_timeout(None)?;
        tunnel.set_write_timeout(Some(WRITE_BUDGET))?;
        debug!("HTTP/2: tunnel to {authority} established");
        Ok(tunnel)
    }

    fn read_settings(&mut self, deadline: Instant) -> Result<()> {
        self.arm_handshake()?;
        match self.next_frame(Some(deadline))? {
            frame @ Frame::Settings { ack: false, .. } => self.handle(frame)?,
            _ => {
                return Err(Error::protocol(
                    "HTTP/2 requires the server SETTINGS preface",
                ));
            }
        }
        Ok(())
    }

    fn accepted(&self) -> bool {
        matches!(self.status, Some(200..=299))
    }

    fn arm_handshake(&self) -> std::io::Result<()> {
        if let Some(end) = self.handshake_end {
            let remaining = end
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| {
                    std::io::Error::new(ErrorKind::TimedOut, "HTTP/2 handshake timed out")
                })?;
            self.io.set_read_timeout(Some(remaining))?;
            self.io.set_write_timeout(Some(remaining))?;
        }
        Ok(())
    }

    /// Write one frame.
    fn send(&mut self, frame: &Frame) -> std::io::Result<()> {
        self.arm_handshake()?;
        self.outgoing.clear();
        frame.encode(&mut self.outgoing);
        self.write_frames()
    }

    fn write_frames(&mut self) -> std::io::Result<()> {
        if self.write_failed {
            return Err(std::io::Error::from(ErrorKind::BrokenPipe));
        }
        self.io
            .write_all(self.outgoing.as_slice())
            .inspect_err(|_| {
                // write_all may have emitted part of a frame before returning.
                self.write_failed = true;
                let _ = self.io.shutdown(Shutdown::Both);
            })
    }

    /// Preserve incomplete frames across relay poll intervals. A stream of
    /// control frames cannot reset the deadline or starve the writer.
    fn next_frame(&mut self, end: Option<Instant>) -> std::io::Result<Frame> {
        loop {
            let left = end
                .map(|deadline| {
                    deadline
                        .checked_duration_since(Instant::now())
                        .filter(|d| !d.is_zero())
                        .ok_or_else(|| {
                            if self.require_capsules && self.handshake_end.is_none() {
                                crate::common::stream::yield_read()
                            } else {
                                std::io::Error::from(ErrorKind::TimedOut)
                            }
                        })
                })
                .transpose()?;
            if self.incoming.len() >= frame::FRAME_HEADER_LEN {
                let mut header = [0u8; frame::FRAME_HEADER_LEN];
                header.copy_from_slice(&self.incoming[..frame::FRAME_HEADER_LEN]);
                let header = frame::decode_header(&header);
                if header.len as usize > MAX_FRAME_SIZE {
                    return Err(protocol_error(format!(
                        "a {}-byte frame is past the {MAX_FRAME_SIZE}-byte limit this client \
                         advertised",
                        header.len
                    )));
                }
                let total = frame::FRAME_HEADER_LEN + header.len as usize;
                if self.incoming.len() < total {
                    // A partial frame stays buffered: the next read resumes it.
                } else {
                    let packet = self.incoming.split_to(total);
                    return Frame::parse(
                        header,
                        &packet[frame::FRAME_HEADER_LEN..],
                        MAX_FRAME_SIZE as u32,
                    )
                    .map_err(|e| protocol_error(format!("malformed frame: {e}")));
                }
            }
            self.io.set_read_timeout(left)?;
            let mut chunk = [0u8; 16 * 1024];
            match self.io.read(&mut chunk) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "HTTP/2 transport closed without END_STREAM",
                    ));
                }
                Ok(n) => self.incoming.extend_from_slice(&chunk[..n]),
                Err(e) if is_would_block(&e) => return Err(e),
                Err(e) => return Err(e),
            }
        }
    }

    /// Read and act on frames until one arrives that the caller can use.
    fn pump(&mut self, end: Option<Instant>) -> std::io::Result<()> {
        // Return to the caller after each frame. A server may be waiting for
        // our first DATA immediately after returning the CONNECT verdict.
        let frame = self.next_frame(end)?;
        self.handle(frame)
    }

    /// Dispatch one frame.
    fn handle(&mut self, frame: Frame) -> std::io::Result<()> {
        if self.header_block.is_some()
            && !matches!(frame, Frame::Continuation { stream_id, .. } if stream_id == self.stream_id)
        {
            return Err(protocol_error("interleaved HTTP/2 header block"));
        }
        match frame {
            Frame::Settings { ack, entries } => {
                if ack {
                    return Ok(());
                }
                for setting in entries.iter().filter(|setting| setting.id == 0x08) {
                    match setting.value {
                        1 => self.connect_protocol_enabled = true,
                        0 if !self.connect_protocol_enabled => (),
                        _ => {
                            return Err(protocol_error("Invalid SETTINGS_ENABLE_CONNECT_PROTOCOL"));
                        }
                    }
                }
                let previous_initial = self.peer_initial_window;
                let mut settings = self.peer_settings.clone();
                settings
                    .apply(&entries)
                    .map_err(|e| protocol_error(format!("the peer sent invalid SETTINGS: {e}")))?;
                // A change to the initial window resizes every open stream's
                // send window by the difference (RFC 9113 §6.9.2).
                let delta = i64::from(settings.initial_window_size) - previous_initial;
                if self.stream_window + delta > MAX_WINDOW {
                    return Err(protocol_error("HTTP/2 stream window overflow"));
                }
                self.stream_window += delta;
                self.peer_initial_window = i64::from(settings.initial_window_size);
                self.peer_settings = settings;
                self.send(&Frame::Settings {
                    ack: true,
                    entries: Vec::new(),
                })
            }
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => {
                if increment == 0 {
                    return Err(protocol_error(
                        "a WINDOW_UPDATE with a zero increment is a protocol error (RFC 9113 §6.9)",
                    ));
                }
                let window = if stream_id == 0 {
                    &mut self.conn_window
                } else if stream_id == self.stream_id {
                    &mut self.stream_window
                } else {
                    return Err(protocol_error("WINDOW_UPDATE on an idle stream"));
                };
                if *window + i64::from(increment) > MAX_WINDOW {
                    return Err(protocol_error("HTTP/2 flow-control window overflow"));
                }
                *window += i64::from(increment);
                Ok(())
            }
            Frame::Headers {
                stream_id,
                block,
                end_headers,
                end_stream,
                ..
            } => {
                if stream_id != self.stream_id {
                    // This client advertised `SETTINGS_ENABLE_PUSH=0` and a
                    // concurrency of one, so no other stream can exist; a
                    // HEADERS elsewhere is a stream the peer opened, which is
                    // the same connection error DATA on a foreign stream is.
                    return Err(protocol_error(format!(
                        "HEADERS on stream {stream_id}, which this client never opened"
                    )));
                }
                if self.peer_closed || self.status.is_some() || block.len() > MAX_HEADER_BYTES {
                    return Err(protocol_error("Unexpected HTTP/2 CONNECT headers"));
                }
                self.header_ends_stream = end_stream;
                self.header_block = Some(block.to_vec());
                if end_headers {
                    self.finish_headers()?;
                }
                Ok(())
            }
            Frame::Continuation {
                stream_id,
                block,
                end_headers,
            } => {
                if stream_id != self.stream_id {
                    return Err(protocol_error("CONTINUATION on an idle stream"));
                }
                let Some(pending) = self.header_block.as_mut() else {
                    return Err(protocol_error(
                        "a CONTINUATION frame with no open header block (RFC 9113 §6.10)",
                    ));
                };
                if block.len() > MAX_HEADER_BYTES - pending.len() {
                    return Err(protocol_error("HTTP/2 CONNECT headers exceed 64 KiB"));
                }
                pending.extend_from_slice(&block);
                if end_headers {
                    self.finish_headers()?;
                }
                Ok(())
            }
            Frame::Data {
                stream_id,
                data,
                end_stream,
                padding,
            } => {
                if stream_id != self.stream_id {
                    // This client opens one stream; DATA elsewhere is a
                    // connection error rather than something to discard.
                    return Err(protocol_error("DATA on a stream this client never opened"));
                }
                if !self.accepted() || self.peer_closed {
                    return Err(protocol_error("DATA before a successful CONNECT"));
                }
                let buffered = self.ready.len() - self.ready_pos;
                if buffered + self.uncredited as usize + data.len() + padding > MAX_READY_BYTES {
                    return Err(protocol_error("DATA in flight past the window granted"));
                }
                if self.ready_pos > 0 && self.ready.len() + data.len() > MAX_READY_BYTES {
                    self.ready.copy_within(self.ready_pos.., 0);
                    self.ready.truncate(buffered);
                    self.ready_pos = 0;
                }
                let overhead = self.padding.receive(&data, &mut self.ready, end_stream)?;
                // Padding never reaches the caller, so its credit goes back
                // immediately; the payload's credit goes back in `read`, as
                // the caller consumes it.
                self.uncredited += (padding + overhead) as u32;
                if self.uncredited >= CREDIT_THRESHOLD {
                    self.credit()?;
                }
                if end_stream {
                    self.peer_closed = true;
                }
                Ok(())
            }
            Frame::RstStream {
                stream_id,
                error_code,
            } => {
                if stream_id != self.stream_id {
                    return Err(protocol_error("RST_STREAM on an idle stream"));
                }
                self.reset = Some(error_code);
                self.peer_closed = true;
                Err(std::io::Error::new(
                    ErrorKind::ConnectionReset,
                    format!("HTTP/2 stream reset ({error_code:?})"),
                ))
            }
            Frame::GoAway {
                last_stream_id,
                error_code,
                debug: _,
            } => {
                if last_stream_id < self.stream_id || error_code != ErrorCode::NoError {
                    return Err(protocol_error(format!(
                        "the peer sent GOAWAY ({error_code:?}) before completing CONNECT"
                    )));
                }
                Ok(())
            }
            Frame::Ping { ack, data } => {
                if ack {
                    return Ok(());
                }
                self.send(&Frame::Ping { ack: true, data })
            }
            Frame::PushPromise { .. } => Err(protocol_error(
                "the peer pushed a stream after this client advertised SETTINGS_ENABLE_PUSH=0 \
                 (RFC 9113 §6.5.2)",
            )),
            // PRIORITY, PRIORITY_UPDATE, PUSH-related and unknown frames carry
            // nothing a tunnel needs; RFC 9113 §4.1 requires unknown ones to be
            // ignored.
            _ => Ok(()),
        }
    }

    /// Decode a complete header block and pick out the status (and the padding
    /// reply, if the server sent one).
    fn finish_headers(&mut self) -> std::io::Result<()> {
        let block = self.header_block.take().expect("only called with one open");
        let fields = self
            .decoder
            .as_mut()
            .ok_or_else(|| protocol_error("Unexpected headers after HTTP/2 CONNECT"))?
            .decode(&block)
            .map_err(|e| protocol_error(format!("the response header block is invalid: {e}")))?;
        let mut status = None;
        let mut padding = None;
        let mut legacy_padding = false;
        let mut capsules = false;
        for (index, field) in fields.iter().enumerate() {
            match field.name.as_str() {
                ":status" if index == 0 => {
                    status = field
                        .value
                        .to_str()
                        .ok()
                        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u16>().ok())
                        .filter(|s| (100..600).contains(s) && *s != 101);
                }
                name if name.starts_with(':') => {
                    return Err(protocol_error("Invalid CONNECT response pseudo-header"));
                }
                "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding"
                | "upgrade" => {
                    return Err(protocol_error(
                        "Connection-specific field in HTTP/2 response",
                    ));
                }
                "capsule-protocol" if self.require_capsules => {
                    if capsules || field.value.to_str().ok() != Some("?1") {
                        return Err(protocol_error("Invalid MASQUE capsule-protocol"));
                    }
                    capsules = true;
                }
                "content-length" if self.require_capsules && matches!(status, Some(200..=299)) => {
                    return Err(protocol_error("Content-Length on a MASQUE tunnel"));
                }
                "padding" if !self.require_capsules => legacy_padding = true,
                "padding-type-reply" if !self.require_capsules => {
                    if padding.is_some() {
                        return Err(protocol_error("Duplicate padding-type-reply"));
                    }
                    padding = Some(
                        field
                            .value
                            .to_str()
                            .map_err(|_| protocol_error("Invalid padding-type-reply"))?,
                    );
                }
                _ => {}
            }
        }
        let status = status.ok_or_else(|| protocol_error("Missing or invalid HTTP/2 status"))?;
        if status < 200 {
            if self.header_ends_stream {
                return Err(protocol_error("Informational response ended the stream"));
            }
            return Ok(());
        }
        self.status = Some(status);
        self.decoder = None;
        if self.require_capsules && self.accepted() && !capsules {
            return Err(protocol_error(
                "MASQUE proxy did not confirm capsule-protocol",
            ));
        }
        if !self.require_capsules && self.accepted() {
            self.padding = padding::Padding::negotiate(padding, legacy_padding)?;
        }
        self.peer_closed = self.header_ends_stream;
        Ok(())
    }

    /// Hand the peer back the flow-control credit for what has been received.
    fn credit(&mut self) -> std::io::Result<()> {
        if self.uncredited == 0 {
            return Ok(());
        }
        let increment = self.uncredited;
        self.arm_handshake()?;
        // Return both credits in a single transport write. Separate writes
        // would each incur TLS framing and socket I/O.
        self.outgoing.clear();
        self.outgoing.reserve(2 * (frame::FRAME_HEADER_LEN + 4));
        for stream_id in [0, self.stream_id] {
            Frame::WindowUpdate {
                stream_id,
                increment,
            }
            .encode(&mut self.outgoing);
        }
        self.write_frames()?;
        self.uncredited = 0;
        Ok(())
    }

    /// Maximum wire payload allowed by both windows and the peer's frame size.
    fn room(&self) -> usize {
        let window = self.stream_window.min(self.conn_window).max(0) as usize;
        let frame = self.peer_settings.max_frame_size as usize;
        window.min(frame).min(MAX_DATA)
    }

    /// Frame and send `buf`, waiting for the peer's window if it is closed.
    fn write_data(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut deadline = Instant::now()
            + self
                .write_timeout
                .get()
                .unwrap_or(WRITE_BUDGET)
                .min(WRITE_BUDGET);
        if let Some(blocked) = self.blocked_until {
            deadline = deadline.min(blocked);
        }
        loop {
            if self.local_closed || self.write_failed || self.reset.is_some() {
                return Err(std::io::Error::new(
                    ErrorKind::BrokenPipe,
                    "HTTP/2 stream is no longer writable",
                ));
            }
            let room = self.room();
            if room > 0 {
                // The record encoder can consume only part of the current
                // window. Fill in the 24-bit DATA length after it has written
                // directly into the same buffer as the HTTP/2 header.
                self.outgoing.clear();
                self.outgoing
                    .reserve(frame::FRAME_HEADER_LEN + self.padding.capacity(buf.len(), room));
                frame::encode_header(0, frame::kind::DATA, 0, self.stream_id, &mut self.outgoing);
                let consumed = self.padding.encode(buf, room, &mut self.outgoing)?;
                let wire = (self.outgoing.len() - frame::FRAME_HEADER_LEN) as u32;
                self.outgoing[..3].copy_from_slice(&wire.to_be_bytes()[1..]);
                self.write_frames()?;
                self.stream_window -= i64::from(wire);
                self.conn_window -= i64::from(wire);
                if consumed == 0 {
                    continue;
                }
                self.blocked_until = None;
                return Ok(consumed);
            }
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "HTTP/2: the peer's flow-control window stayed closed",
                ));
            }
            self.blocked_until = Some(deadline);
            // No application byte was consumed. Yield the transport lock after
            // one poll so the reader can consume DATA, return window credit
            // and observe cancellation even when the peer gives us no credit.
            let poll = (Instant::now() + crate::common::stream::RELAY_READ_POLL).min(deadline);
            match self.pump(Some(poll)) {
                Ok(()) if self.room() > 0 => continue,
                Ok(()) => {}
                Err(e) if is_would_block(&e) => {}
                Err(e) => return Err(e),
            }
            if Instant::now() < deadline {
                return Err(std::io::Error::from(ErrorKind::Interrupted));
            }
        }
    }
}

/// An `io::Error` carrying a protocol violation.
fn protocol_error(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(ErrorKind::InvalidData, message.into())
}

/// Whether an error is the transport's "nothing right now".
fn is_would_block(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

pub struct NaiveOutbound {
    tag: String,
    server: String,
    port: u16,
    authorization: Option<HeaderValue>,
    tls: TlsConnector,
    uot: Option<super::uot::Client>,
}

/// Debug without the credentials: they must not reach a log line, a panic
/// message or a `{:?}` in a bug report.
impl core::fmt::Debug for NaiveOutbound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NaiveOutbound")
            .field("tag", &self.tag)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("authenticated", &self.authorization.is_some())
            .finish()
    }
}

impl NaiveOutbound {
    pub fn new(config: OutboundConfig) -> Result<Self> {
        crate::engine::config::validate_node_options(&config, &config.tag)?;
        let NaiveOptions {
            server,
            port,
            sni,
            credentials,
            uot,
        } = NaiveOptions::parse(&config)?;
        let uot = uot.map(super::uot::Client::new);
        let authorization = match credentials {
            None => None,
            Some((user, pass)) => {
                let encoded = courierust::courierust_crypto::base64::encode(
                    format!("{user}:{pass}").as_bytes(),
                );
                Some(
                    HeaderValue::from_bytes(format!("Basic {encoded}").as_bytes())
                        .map_err(|_| Error::config("Invalid NaiveProxy authorization"))?,
                )
            }
        };
        let tls = TlsConnector::new(ClientConfig {
            server_name: sni.map(str::to_owned),
            alpn: vec!["h2".into()],
            skip_cert_verify: false,
            enable_sni: true,
        })
        .map_err(|e| Error::Tls {
            message: format!("NaiveProxy TLS connector: {e}"),
            source: None,
        })?;

        Ok(Self {
            server: server.to_owned(),
            tag: config.tag,
            port,
            authorization,
            tls,
            uot,
        })
    }

    /// The proxy's host and port, for introspection and tests.
    pub fn server_endpoint(&self) -> (&str, u16) {
        (&self.server, self.port)
    }

    /// NaiveProxy always authenticates the TLS peer.
    pub fn is_plaintext(&self) -> bool {
        false
    }

    fn dial_tcp(&self, timeout: Duration) -> Result<TcpStream> {
        connect_host(&self.server, self.port, timeout)
            .map_err(|e| Error::network_io("Failed to connect to NaiveProxy server", e))
    }

    /// Wrap a dialled socket in the hop's TLS layer, offering `h2`.
    fn wrap_tls(&self, stream: TcpStream) -> Result<BoxStream> {
        let transport = self
            .tls
            .connect(stream, &self.server)
            .map_err(crate::engine::tls::handshake_error)?;
        if transport.negotiated_protocol().as_deref() != Some(b"h2") {
            return Err(Error::protocol("NaiveProxy requires negotiated h2 ALPN"));
        }
        Ok(transport)
    }

    /// Open the transport and put the `CONNECT` on the wire.
    fn open_tunnel(&self, target: &TargetAddr, timeout: Duration) -> Result<H2Tunnel> {
        let deadline = Instant::now() + timeout;
        let tcp = self.dial_tcp(timeout)?;
        self.establish(tcp, target, deadline)
    }

    fn open_uot(&self, magic: &TargetAddr, end: Instant) -> Result<BoxStream> {
        self.tunnel_over(self.dial_tcp(left(end)?)?, magic, end)
    }

    fn udp_client(&self) -> Result<&super::uot::Client> {
        self.uot
            .as_ref()
            .ok_or_else(|| Error::config("NaiveProxy UDP requires udp-over-tcp"))
    }

    pub(super) fn tunnel_over(
        &self,
        tcp: TcpStream,
        target: &TargetAddr,
        deadline: Instant,
    ) -> Result<BoxStream> {
        Ok(Box::new(self.establish(tcp, target, deadline)?))
    }

    fn establish(
        &self,
        tcp: TcpStream,
        target: &TargetAddr,
        deadline: Instant,
    ) -> Result<H2Tunnel> {
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| Error::network("NaiveProxy connection timed out"))
        };
        let timeout = remaining()?;
        tcp.set_read_timeout(Some(timeout))
            .map_err(|e| Error::network(format!("set read timeout: {e}")))?;
        tcp.set_write_timeout(Some(timeout))
            .map_err(|e| Error::network(format!("set write timeout: {e}")))?;

        let transport = self.wrap_tls(tcp)?;
        let authority = super::http::http_authority(target)?;
        let mut fields: HeaderList = Vec::with_capacity(6);
        // Pseudo-headers first. For `CONNECT` exactly these two: RFC 9113 §8.3.1
        // makes `:scheme` and `:path` a stream error on a `CONNECT`, and the
        // codec enforces that on the way out. A pseudo-name goes through
        // `HeaderName::from_lowercase`, which is the constructor that admits the
        // leading colon.
        fields.push(HeaderField::new(
            HeaderName::from_lowercase(":method"),
            HeaderValue::from_static("CONNECT"),
        ));
        fields.push(HeaderField::new(
            HeaderName::from_lowercase(":authority"),
            HeaderValue::from_bytes(authority.as_bytes()).map_err(|e| {
                Error::config(format!(
                    "NaiveProxy: `{authority}` is not a valid authority: {e}"
                ))
            })?,
        ));
        fields.push(HeaderField::new(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_bytes(USER_AGENT.as_bytes()).expect("static user agent"),
        ));
        if let Some(authorization) = &self.authorization {
            fields.push(HeaderField::new_never_indexed(
                HeaderName::from_static("proxy-authorization"),
                authorization.clone(),
            ));
        }
        // Older peers require a nonempty Padding header and do not send a
        // padding-type-reply. Plain HTTP/2 proxies ignore both fields.
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| Error::network("NaiveProxy padding unavailable"))?;
        fields.push(HeaderField::new_never_indexed(
            HeaderName::from_static("padding"),
            HeaderValue::from_bytes(
                courierust::courierust_crypto::base64::encode(&random).as_bytes(),
            )
            .expect("base64 padding"),
        ));
        fields.push(HeaderField::new(
            HeaderName::from_static("padding-type-request"),
            HeaderValue::from_static("1, 0"),
        ));

        H2Tunnel::connect(transport, &authority, &fields, deadline)
    }
}

impl Read for H2Tunnel {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = self
            .read_timeout
            .get()
            .and_then(|d| Instant::now().checked_add(d));
        loop {
            if self.write_failed {
                return Err(std::io::Error::from(ErrorKind::BrokenPipe));
            }
            if self.ready_pos < self.ready.len() {
                let take = (self.ready.len() - self.ready_pos).min(buf.len());
                buf[..take].copy_from_slice(&self.ready[self.ready_pos..self.ready_pos + take]);
                self.ready_pos += take;
                if self.ready_pos == self.ready.len() {
                    self.ready.clear();
                    self.ready_pos = 0;
                }
                // Credit follows consumption, not arrival: that is what makes
                // a stalled caller apply backpressure to the peer instead of
                // letting `ready` grow.
                self.uncredited = self.uncredited.saturating_add(take as u32);
                if self.uncredited >= CREDIT_THRESHOLD {
                    // Return the bytes already copied even if the peer closes
                    // during WINDOW_UPDATE. Report the failure on the next I/O.
                    if let Err(error) = self.credit()
                        && !self.write_failed
                    {
                        return Err(error);
                    }
                }
                return Ok(take);
            }
            self.ready.clear();
            self.ready_pos = 0;
            if self.reset.is_some() {
                return Err(std::io::Error::from(ErrorKind::ConnectionReset));
            }
            if self.peer_closed {
                return Ok(0);
            }
            // Read and act on frames until one of them carries body bytes.
            // A frame that carries none (a settings exchange, a ping) leaves
            // the loop to poll again.
            self.pump(end)?;
        }
    }
}

impl Write for H2Tunnel {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.write_data(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush()
    }
}

impl SyncStream for H2Tunnel {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.io.poll_source()
    }

    fn finish_write(&mut self) -> std::io::Result<()> {
        if !self.local_closed && self.reset.is_none() {
            self.padding.finish_write()?;
            self.local_closed = true;
            self.send(&Frame::Data {
                stream_id: self.stream_id,
                data: Bytes::from(Vec::new()),
                end_stream: true,
                padding: 0,
            })?;
            self.io.flush()?;
        }
        Ok(())
    }

    fn shutdown(&self, how: Shutdown) -> std::io::Result<()> {
        // Serialized writes finish with END_STREAM. Cancellation closes both halves.
        if how != Shutdown::Both {
            return Ok(());
        }
        match self.io.shutdown(Shutdown::Both) {
            Err(e) if is_benign_shutdown_error(&e) => Ok(()),
            other => other,
        }
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.io.peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.io.set_read_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.io.set_write_timeout(timeout)?;
        self.write_timeout.set(timeout);
        Ok(())
    }
}

impl super::tcp::SocketHandshake for NaiveOutbound {
    fn handshake_socket(
        &self,
        socket: TcpStream,
        target: &TargetAddr,
        end: Instant,
    ) -> Result<BoxStream> {
        self.tunnel_over(socket, target, end)
    }
}

impl OutboundProxy for NaiveOutbound {
    fn tcp_hop(&self) -> Option<super::TcpHop<'_>> {
        Some(super::TcpHop::Naive(self))
    }

    fn connect(&self) -> Result<()> {
        // The hop's TLS handshake is what this probe can establish: whether the
        // credentials are accepted only shows up on a `CONNECT`, which needs a
        // destination.
        let tcp = self.dial_tcp(HANDSHAKE_TIMEOUT)?;
        tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(|e| Error::network(format!("set read timeout: {e}")))?;
        tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(|e| Error::network(format!("set write timeout: {e}")))?;
        self.wrap_tls(tcp)?;
        Ok(())
    }

    fn disconnect(&self) -> Result<()> {
        if let Some(client) = &self.uot {
            client.disconnect();
        }
        Ok(())
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn server_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }

    fn accepts_udp_domain(&self, _: bool) -> bool {
        self.supports_udp()
    }

    fn supports_udp(&self) -> bool {
        self.uot.is_some()
    }

    fn relay_udp_packet(&self, target: &TargetAddr, data: &[u8]) -> Result<Vec<u8>> {
        self.udp_client()?
            .exchange(target, data, |magic, end| self.open_uot(magic, end))
    }

    fn udp_submit(&self, target: &TargetAddr, data: &[u8], sink: &Arc<UdpReplySink>) -> Result<()> {
        self.udp_client()?
            .submit(target, data, sink, |magic, end| self.open_uot(magic, end))
    }

    fn test_http_latency(&self, test_url: &str, timeout: Duration) -> Result<Duration> {
        let probe =
            crate::common::http_probe::HttpProbe::new(test_url, timeout.min(HANDSHAKE_TIMEOUT))?;
        let target = TargetAddr::from(&probe);
        let stream = self.open_tunnel(&target, probe.remaining()?)?;
        probe.finish_stream(probe.bound_stream(Box::new(stream)))
    }

    fn relay_tcp(&self, inbound: BoxStream, target: TargetAddr) -> Result<()> {
        self.relay_tcp_with_connection(inbound, target, None)
    }

    fn relay_tcp_with_connection(
        &self,
        inbound: BoxStream,
        target: TargetAddr,
        connection: Option<Arc<TrackedConnection>>,
    ) -> Result<()> {
        let stream = self.open_tunnel(&target, HANDSHAKE_TIMEOUT)?;
        debug!(
            "NaiveProxy: tunnelling to {target} via {}:{}",
            self.server, self.port
        );
        relay_streams!(inbound, stream, connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    /// What the test server saw in the `CONNECT` request.
    #[derive(Debug)]
    struct SeenRequest {
        method: Option<String>,
        authority: Option<String>,
        authorization: Option<String>,
        has_padding: bool,
        padding_request: Option<String>,
        user_agent: Option<String>,
        has_path_or_scheme: bool,
    }

    /// An HTTP/2 server that answers one `CONNECT` and then echoes the tunnel.
    ///
    /// It is the other end of the protocol rather than a mock: driven frame by
    /// frame on the crate's frame codec and HPACK, written independently of the
    /// client's tunnel, so agreement between the two means something. The
    /// request it saw comes back over a channel.
    fn spawn_server(status: &'static str) -> (std::net::SocketAddr, mpsc::Receiver<SeenRequest>) {
        spawn_peer(status, None)
    }

    fn spawn_peer(
        status: &'static str,
        exchange: Option<(&'static [u8], &'static [u8])>,
    ) -> (std::net::SocketAddr, mpsc::Receiver<SeenRequest>) {
        use courierust::courierust_io::{BufReader, Read as CourierRead, Write as CourierWrite};
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = mpsc::channel();

        /// The next whole frame, waiting on the socket for it.
        fn read_frame(reader: &mut impl CourierRead, buf: &mut Vec<u8>) -> Frame {
            loop {
                if buf.len() >= frame::FRAME_HEADER_LEN {
                    let mut header = [0u8; frame::FRAME_HEADER_LEN];
                    header.copy_from_slice(&buf[..frame::FRAME_HEADER_LEN]);
                    let header = frame::decode_header(&header);
                    let total = frame::FRAME_HEADER_LEN + header.len as usize;
                    if buf.len() >= total {
                        let payload = buf[frame::FRAME_HEADER_LEN..total].to_vec();
                        buf.drain(..total);
                        return Frame::parse(header, &payload, 1 << 20).expect("a valid frame");
                    }
                }
                let mut chunk = [0u8; 8192];
                let n = reader.read(&mut chunk).expect("server read");
                assert!(n > 0, "the client closed the connection early");
                buf.extend_from_slice(&chunk[..n]);
            }
        }

        fn send(writer: &mut impl CourierWrite, frame: &Frame) {
            let mut out = BytesMut::new();
            frame.encode(&mut out);
            writer.write_all(out.as_slice()).expect("server write");
            writer.flush().expect("server flush");
        }

        thread::spawn(move || {
            let sock = listener.accept().expect("accept").0;
            sock.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let acceptor = super::super::test_tls::acceptor(b"h2");
            let mut tls = acceptor.accept(&sock, &sock).unwrap();

            // A server reads the client's preface first: it is what tells the
            // two roles apart on the wire.
            let mut preface = [0u8; frame::CLIENT_PREFACE.len()];
            BufReader::new(&mut tls, preface.len())
                .read_exact_into(&mut preface)
                .expect("h2 preface");
            assert_eq!(
                &preface,
                frame::CLIENT_PREFACE,
                "the tunnel must open with the HTTP/2 connection preface"
            );

            let mut decoder = Decoder::new(4096, 16 * 1024 * 1024);
            let mut buf = Vec::new();
            let mut seen = SeenRequest {
                method: None,
                authority: None,
                authorization: None,
                has_padding: false,
                padding_request: None,
                user_agent: None,
                has_path_or_scheme: false,
            };
            let mut stream_id: Option<u32> = None;

            // Plain CONNECT can arrive before the client has seen our SETTINGS.
            // Drain its ACK before replying so a short-lived 407 cannot close
            // the socket with unread input and reset the response on Windows.
            let mut acknowledged = false;
            send(
                &mut tls,
                &Frame::Settings {
                    ack: false,
                    entries: Vec::new(),
                },
            );
            while stream_id.is_none() || !acknowledged {
                match read_frame(&mut tls, &mut buf) {
                    Frame::Settings { ack: true, .. } => acknowledged = true,
                    Frame::Settings { ack: false, .. } => send(
                        &mut tls,
                        &Frame::Settings {
                            ack: true,
                            entries: Vec::new(),
                        },
                    ),
                    Frame::Headers {
                        stream_id: id,
                        block,
                        ..
                    } => {
                        let fields = decoder.decode(&block).expect("the request block decodes");
                        for field in &fields {
                            let value = field.value.to_str().unwrap_or_default().to_string();
                            match field.name.as_str() {
                                ":method" => seen.method = Some(value),
                                ":authority" => seen.authority = Some(value),
                                ":path" | ":scheme" => seen.has_path_or_scheme = true,
                                "proxy-authorization" => seen.authorization = Some(value),
                                "padding" => seen.has_padding = !value.is_empty(),
                                "padding-type-request" => seen.padding_request = Some(value),
                                "user-agent" => seen.user_agent = Some(value),
                                _ => {}
                            }
                        }
                        stream_id = Some(id);
                    }
                    _ => {}
                }
            }
            let stream_id = stream_id.expect("set above");

            let mut reply = BytesMut::new();
            let fields: HeaderList = vec![
                HeaderField::new(
                    HeaderName::from_lowercase(":status"),
                    HeaderValue::from_static(status),
                ),
                HeaderField::new(
                    HeaderName::from_static("padding-type-reply"),
                    HeaderValue::from_static("0"),
                ),
            ];
            let mut encoder = Encoder::new();
            encoder.encode(&fields, &mut reply);
            send(
                &mut tls,
                &Frame::Headers {
                    stream_id,
                    block: Bytes::from(reply.as_slice().to_vec()),
                    end_stream: false,
                    end_headers: true,
                    priority: None,
                },
            );
            let _ = tx.send(seen);

            if status != "200" {
                send(
                    &mut tls,
                    &Frame::RstStream {
                        stream_id,
                        error_code: ErrorCode::RefusedStream,
                    },
                );
                return;
            }

            let mut received = Vec::new();
            loop {
                match read_frame(&mut tls, &mut buf) {
                    Frame::Data {
                        stream_id: id,
                        data,
                        end_stream,
                        ..
                    } if id == stream_id => {
                        if let Some((expected, response)) = exchange {
                            received.extend_from_slice(data.as_slice());
                            assert!(expected.starts_with(&received));
                            if received.len() < expected.len() {
                                continue;
                            }
                            send(
                                &mut tls,
                                &Frame::Data {
                                    stream_id,
                                    data: Bytes::from(response.to_vec()),
                                    end_stream: true,
                                    padding: 0,
                                },
                            );
                            return;
                        }
                        send(
                            &mut tls,
                            &Frame::Data {
                                stream_id,
                                data,
                                end_stream,
                                padding: 0,
                            },
                        );
                        if end_stream {
                            break;
                        }
                    }
                    Frame::Settings { ack: false, .. } => send(
                        &mut tls,
                        &Frame::Settings {
                            ack: true,
                            entries: Vec::new(),
                        },
                    ),
                    Frame::RstStream { .. } => break,
                    _ => {}
                }
            }
        });

        (addr, rx)
    }

    fn config(addr: std::net::SocketAddr) -> OutboundConfig {
        let mut options = std::collections::HashMap::new();
        options.insert(
            "username".to_string(),
            nextjson::Value::String("u".to_string()),
        );
        options.insert(
            "password".to_string(),
            nextjson::Value::String("p".to_string()),
        );
        options.insert("sni".to_string(), nextjson::Value::from("localhost"));
        OutboundConfig {
            tag: "naive".to_string(),
            outbound_type: crate::engine::config::OutboundType::Naive,
            server: Some(addr.ip().to_string()),
            port: Some(addr.port()),
            options,
        }
    }

    fn trusted(addr: std::net::SocketAddr) -> NaiveOutbound {
        let mut outbound = NaiveOutbound::new(config(addr)).unwrap();
        outbound.tls.trust_fixture(super::super::test_tls::CERT);
        outbound
    }

    #[test]
    #[ignore = "set CORDUIT_SING_BOX to a sing-box binary with the Naive inbound"]
    fn reference_server_naive_h2() {
        const WAIT: Duration = Duration::from_secs(10);
        let dir = tempfile::tempdir().unwrap();
        super::super::test_tls::write_fixture(dir.path());
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        echo.set_nonblocking(true).unwrap();
        let port = echo.local_addr().unwrap().port();
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let settings = format!(
            r#"{{
          "log":{{"level":"info","output":"peer.log"}},
          "inbounds":[{{"type":"naive","listen":"127.0.0.1","listen_port":{},"network":"tcp",
            "users":[{{"username":"u","password":"p"}}],
            "tls":{{"enabled":true,"certificate_path":"cert.pem","key_path":"key.pem"}}}}],
          "outbounds":[{{"type":"direct","tag":"echo"}}],
          "route":{{"rules":[{{"ip_cidr":"192.0.2.7/32","port":{port},
            "action":"route","outbound":"echo","override_address":"127.0.0.1"}},{{"action":"reject"}}]}}
        }}"#,
            addr.port()
        );
        let _peer = super::super::test_peer::launch(dir.path(), settings);
        let target = TargetAddr::Ip(([192, 0, 2, 7], port).into());
        let untrusted = NaiveOutbound::new(config(addr)).unwrap();
        assert!(matches!(
            untrusted.open_tunnel(&target, WAIT),
            Err(Error::Tls { .. })
        ));
        let mut wrong = trusted(addr);
        wrong.authorization = Some(HeaderValue::from_static("Basic dTpiYWQ="));
        let error = wrong.open_tunnel(&target, WAIT).err().unwrap().to_string();
        assert!(error.contains("refused with status 407"), "{error}");
        assert_eq!(echo.accept().unwrap_err().kind(), ErrorKind::WouldBlock);

        let mut tunnel = trusted(addr).open_tunnel(&target, WAIT).unwrap();
        tunnel.set_read_timeout(Some(WAIT)).unwrap();
        tunnel.set_write_timeout(Some(WAIT)).unwrap();
        tunnel.write_all(b"start").unwrap();
        let deadline = Instant::now() + WAIT;
        let mut socket = loop {
            match echo.accept() {
                Ok((socket, _)) => break socket,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                other => panic!("missing loopback connection: {other:?}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        let mut start = [0; 5];
        socket.read_exact(&mut start).unwrap();
        assert_eq!(&start, b"start");
        // Alternating deliveries force separate peer writes on both sides of
        // the eighth record. The last two span multiple HTTP/2 windows.
        for n in [1, 2, 3, 4, 17, 1024, 8192, 11, 256, 131072, 131073] {
            let data: Vec<_> = (0..n).map(|i| (i ^ n) as u8).collect();
            let mut received = vec![0; n];
            tunnel.write_all(&data).unwrap();
            socket.read_exact(&mut received).unwrap();
            assert_eq!(received, data);
            socket.write_all(&data).unwrap();
            received.fill(0);
            tunnel.read_exact(&mut received).unwrap();
            assert_eq!(received, data);
        }
        tunnel.finish_write().unwrap();
    }

    #[test]
    fn untrusted_peer_receives_no_http_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let outbound = NaiveOutbound::new(config(listener.local_addr().unwrap())).unwrap();
        let peer = thread::spawn(move || {
            let socket = listener.accept().unwrap().0;
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let acceptor = super::super::test_tls::acceptor(b"h2");
            if let Ok(mut tls) = acceptor.accept(&socket, &socket) {
                assert!(
                    courierust::courierust_io::BufReader::new(&mut tls, 1)
                        .read_u8()
                        .is_err()
                );
            }
        });
        assert!(matches!(
            outbound.open_tunnel(
                &TargetAddr::Domain("example.org".into(), 80),
                Duration::from_secs(3)
            ),
            Err(Error::Tls { .. })
        ));
        peer.join().unwrap();
    }

    /// The tunnel: a `CONNECT` with the right shape, a 200 verdict, and bytes
    /// that come back.
    #[test]
    fn a_connect_tunnel_carries_bytes_both_ways() {
        let (addr, seen) = spawn_server("200");
        let outbound = trusted(addr);

        let mut tunnel = outbound
            .open_tunnel(
                &TargetAddr::Domain("example.com".to_string(), 80),
                Duration::from_secs(5),
            )
            .expect("CONNECT accepted");

        let request = seen.recv_timeout(Duration::from_secs(5)).expect("request");
        assert_eq!(request.method.as_deref(), Some("CONNECT"));
        assert_eq!(request.authority.as_deref(), Some("example.com:80"));
        assert!(
            !request.has_path_or_scheme,
            "RFC 9113 §8.3.1 forbids `:scheme` and `:path` on a CONNECT"
        );
        assert_eq!(
            request.authorization.as_deref(),
            Some("Basic dTpw"),
            "the credentials travel as one Basic value"
        );
        assert!(request.has_padding);
        assert_eq!(request.padding_request.as_deref(), Some("1, 0"));
        assert!(
            request
                .user_agent
                .as_deref()
                .is_some_and(|ua| ua.contains("Mozilla/5.0"))
        );

        tunnel.write_all(b"ping through the tunnel").expect("write");
        // Read the way the relay does: a would-block is "nothing yet", not an
        // end of stream, so the loop parks briefly and re-polls.
        let mut echo = Vec::new();
        let mut chunk = [0u8; 64];
        for _ in 0..100 {
            match tunnel.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    echo.extend_from_slice(&chunk[..n]);
                    if echo.len() >= 22 {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(e) => panic!("tunnel read failed: {e}"),
            }
        }
        assert_eq!(echo, b"ping through the tunnel");
        tunnel.finish_write().unwrap();
        tunnel.finish_write().unwrap();
        assert!(tunnel.write_all(b"late").is_err());
        assert_eq!(tunnel.read(&mut chunk).unwrap(), 0);
    }

    #[test]
    fn uot_connect_uses_verified_h2_and_the_versioned_authority() {
        let target = TargetAddr::Ip("192.0.2.1:443".parse().unwrap());
        for version in [1u64, 2] {
            let (authority, request, reply): (_, &[u8], &[u8]) = if version == 1 {
                (
                    "sp.udp-over-tcp.arpa:0",
                    b"\0\xc0\0\x02\x01\x01\xbb\0\x04ping",
                    b"\0\xc0\0\x02\x01\x01\xbb\0\x04pong",
                )
            } else {
                (
                    "sp.v2.udp-over-tcp.arpa:0",
                    b"\x01\x01\xc0\0\x02\x01\x01\xbb\0\x04ping",
                    b"\0\x04pong",
                )
            };
            let (addr, seen) = spawn_peer("200", Some((request, reply)));
            let mut cfg = config(addr);
            cfg.options.insert("udp-over-tcp".into(), true.into());
            cfg.options
                .insert("udp-over-tcp-version".into(), version.into());
            let mut outbound = NaiveOutbound::new(cfg).unwrap();
            outbound.tls.trust_fixture(super::super::test_tls::CERT);
            assert!(outbound.supports_udp());
            assert_eq!(
                outbound.relay_udp_packet(&target, b"ping").unwrap(),
                b"pong"
            );
            let seen = seen.recv_timeout(Duration::from_secs(3)).unwrap();
            assert_eq!(seen.method.as_deref(), Some("CONNECT"));
            assert_eq!(seen.authority.as_deref(), Some(authority));
            assert_eq!(seen.authorization.as_deref(), Some("Basic dTpw"));
        }
    }

    /// A refused `CONNECT` is reported with its status, not as a broken tunnel.
    #[test]
    fn a_refused_connect_reports_the_status() {
        for status in ["403", "407"] {
            let (addr, _seen) = spawn_server(status);
            let error = trusted(addr)
                .open_tunnel(
                    &TargetAddr::Domain("example.com".to_string(), 80),
                    Duration::from_secs(5),
                )
                .map(|_| ())
                .expect_err("a rejected request must not open a tunnel");
            if status == "407" {
                assert!(matches!(error, Error::Auth { username: None, .. }));
            } else {
                assert_eq!(
                    error.io_cause().unwrap().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
            }
            let error = error.to_string();
            assert!(
                error.contains(&format!("refused with status {status}")),
                "{error}"
            );
            assert_eq!(error.contains("credentials"), status == "407", "{error}");
        }
    }

    /// The config surface: what is required, what is refused, and why.
    #[test]
    fn the_config_refuses_what_it_cannot_speak() {
        let build = |options: &[(&str, nextjson::Value)]| {
            let mut map = std::collections::HashMap::new();
            for (k, v) in options {
                map.insert((*k).to_string(), v.clone());
            }
            NaiveOutbound::new(OutboundConfig {
                tag: "naive".to_string(),
                outbound_type: crate::engine::config::OutboundType::Naive,
                server: Some("example.com".to_string()),
                port: Some(443),
                options: map,
            })
        };
        let string = |s: &str| nextjson::Value::String(s.to_string());
        let array = |items: &[&str]| {
            nextjson::Value::Array(items.iter().map(|s| string(s)).collect::<Vec<_>>())
        };

        assert!(
            build(&[]).is_ok(),
            "a naive hop with no credentials is legal"
        );
        assert!(
            build(&[("username", string("u"))])
                .unwrap_err()
                .to_string()
                .contains("both")
        );
        assert!(
            build(&[
                ("username", string("u")),
                ("password", string("p\r\nX-Injected: 1"))
            ])
            .unwrap_err()
            .to_string()
            .contains("password")
        );
        assert!(
            build(&[
                ("username", string("u")),
                ("password", string("p")),
                ("alpn", array(&["http/1.1"]))
            ])
            .unwrap_err()
            .to_string()
            .contains("h2")
        );

        let outbound = build(&[
            ("username", string("u")),
            ("password", string("p")),
            ("sni", string("www.example.org")),
            ("tls", nextjson::Value::Bool(true)),
            ("udp", nextjson::Value::Bool(false)),
            ("alpn", array(&["h2"])),
        ])
        .expect("a complete config builds");
        assert_eq!(outbound.server_endpoint(), ("example.com", 443));
        assert!(!outbound.is_plaintext());
        assert!(!outbound.supports_udp());

        assert!(!format!("{outbound:?}").contains("dTpw"));
        for (key, value) in [
            ("tls", false),
            ("insecure", true),
            ("skip-cert-verify", true),
            ("udp", true),
        ] {
            assert!(build(&[(key, nextjson::Value::Bool(value))]).is_err());
        }
        assert!(build(&[("alpn", array(&["h2", "http/1.1"]))]).is_err());
        assert!(build(&[("sni", string("one")), ("server-name", string("two"))]).is_err());
        for user in ["", "foo:bar", "a\0b"] {
            assert!(build(&[("user", string(user)), ("password", string("p"))]).is_err());
        }
    }

    /// A connected pair where the tunnel side never needs the server to
    /// speak: frames are driven straight into `handle`.
    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");
        server
            .set_read_timeout(Some(Duration::from_millis(150)))
            .expect("timeout");
        (client, server)
    }

    fn data_frame(stream_id: u32, len: usize) -> Frame {
        let payload = vec![0x5au8; len];
        Frame::Data {
            stream_id,
            data: Bytes::from(payload.as_slice()),
            end_stream: false,
            padding: 0,
        }
    }

    #[test]
    fn verified_h2_entry_connects_to_a_socks4a_exit_and_requires_alpn() {
        use crate::engine::outbound::{ProxyRegistry, Socks4Outbound, chain, test_tls};
        use courierust::courierust_io::{BufReader, Write as CourierWrite};
        for h2 in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let entry = trusted(listener.local_addr().unwrap());
            let exit = Socks4Outbound::new(OutboundConfig {
                tag: "exit".into(),
                outbound_type: crate::engine::config::OutboundType::Socks4,
                server: Some("exit.invalid".into()),
                port: Some(1080),
                options: [("user-id".into(), nextjson::Value::from("id"))].into(),
            })
            .unwrap();
            let registry = ProxyRegistry::default();
            registry.write().insert("naive".into(), Arc::new(entry));
            registry.write().insert("exit".into(), Arc::new(exit));
            let worker = thread::spawn(move || {
                let socket = listener.accept().unwrap().0;
                socket
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .unwrap();
                let acceptor = test_tls::acceptor(if h2 { b"h2" } else { b"" });
                let mut tls = acceptor.accept(&socket, &socket).unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                if !h2 {
                    assert!(reader.read_u8().is_err());
                    return;
                }
                fn next<R: courierust::courierust_io::Read>(reader: &mut BufReader<R>) -> Frame {
                    let mut head = [0; 9];
                    reader.read_exact_into(&mut head).unwrap();
                    let header = frame::decode_header(&head);
                    let bytes = reader.read_exact(header.len as usize).unwrap();
                    Frame::parse(header, &bytes, 16384).unwrap()
                }
                assert_eq!(
                    reader.read_exact(frame::CLIENT_PREFACE.len()).unwrap(),
                    frame::CLIENT_PREFACE
                );
                assert!(matches!(
                    next(&mut reader),
                    Frame::Settings { ack: false, .. }
                ));
                let Frame::Headers { block, .. } = next(&mut reader) else {
                    panic!("expected CONNECT")
                };
                let headers = Decoder::new(4096, MAX_HEADER_BYTES).decode(&block).unwrap();
                assert!(headers.iter().any(|h| h.name.as_str() == ":authority"
                    && h.value.to_str().unwrap() == "exit.invalid:1080"));
                assert!(
                    headers
                        .iter()
                        .any(|h| h.name.as_str() == "proxy-authorization"
                            && h.value.to_str().unwrap() == "Basic dTpw")
                );
                let mut response = BytesMut::new();
                Frame::Settings {
                    ack: false,
                    entries: Vec::new(),
                }
                .encode(&mut response);
                Frame::Headers {
                    stream_id: 1,
                    block: Bytes::from(vec![0x88]),
                    end_headers: true,
                    end_stream: false,
                    priority: None,
                }
                .encode(&mut response);
                tls.write_all(response.as_slice()).unwrap();
                tls.flush().unwrap();
                let mut reader = BufReader::new(&mut tls, 4096);
                assert!(matches!(
                    next(&mut reader),
                    Frame::Settings { ack: true, .. }
                ));
                let Frame::Data { data, .. } = next(&mut reader) else {
                    panic!("expected SOCKS4a request")
                };
                assert_eq!(
                    data.as_slice(),
                    b"\x04\x01\x01\xbb\0\0\0\x01id\0target.invalid\0"
                );
                let mut reply = BytesMut::new();
                Frame::Data {
                    stream_id: 1,
                    data: Bytes::from(&b"\0\x5a\0\0\0\0\0\0welcome"[..]),
                    end_stream: true,
                    padding: 0,
                }
                .encode(&mut reply);
                tls.write_all(reply.as_slice()).unwrap();
                tls.flush().unwrap();
            });
            let result = chain::open(
                &registry,
                &["naive".into(), "exit".into()],
                &TargetAddr::Domain("target.invalid".into(), 443),
                Duration::from_secs(5),
            );
            if h2 {
                let mut tunnel = result.unwrap();
                tunnel
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut greeting = Vec::new();
                tunnel.read_to_end(&mut greeting).unwrap();
                assert_eq!(greeting, b"welcome");
            } else {
                assert!(result.err().unwrap().to_string().contains("ALPN"));
            }
            worker.join().unwrap();
        }
    }

    #[test]
    fn extended_connect_requires_consistent_settings_and_a_single_capsule_field() {
        use courierust::courierust_h2::settings::Setting;
        let settings = |value| Frame::Settings {
            ack: false,
            entries: vec![Setting { id: 8, value }],
        };
        let (client, _peer) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.handle(settings(1)).unwrap();
        assert!(tunnel.handle(settings(0)).is_err());
        assert!(tunnel.handle(settings(2)).is_err());

        for (values, success) in [
            (vec!["?1"], true),
            (vec!["?0"], false),
            (vec!["?1", "?1"], false),
            (vec!["?1", "?0"], false),
        ] {
            let (client, _peer) = socket_pair();
            let mut tunnel = H2Tunnel::bare(Box::new(client));
            tunnel.require_capsules = true;
            let mut fields = vec![HeaderField::new(
                HeaderName::from_lowercase(":status"),
                HeaderValue::from_static("202"),
            )];
            fields.extend(values.iter().map(|value| {
                HeaderField::new(
                    HeaderName::from_static("capsule-protocol"),
                    HeaderValue::from_static(value),
                )
            }));
            let mut block = BytesMut::new();
            Encoder::new().encode(&fields, &mut block);
            let headers = Frame::Headers {
                stream_id: 1,
                block: Bytes::from(block.as_slice()),
                end_headers: true,
                end_stream: false,
                priority: None,
            };
            assert_eq!(tunnel.handle(headers).is_ok(), success);
            if success {
                assert!(tunnel.decoder.is_none());
                tunnel.handle(data_frame(1, 4)).unwrap();
                assert_eq!(tunnel.ready.len(), 4);
            }
        }
    }

    #[test]
    fn fragmented_verdict_and_invalid_control_frames() {
        let headers = |block: &[u8], end_headers| Frame::Headers {
            stream_id: 1,
            block: Bytes::from(block),
            end_headers,
            end_stream: false,
            priority: None,
        };
        let (client, _server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.handle(headers(&[0x08, 3, b'2'], false)).unwrap();
        assert!(tunnel.status.is_none());
        tunnel
            .handle(Frame::Continuation {
                stream_id: 1,
                block: Bytes::from(&b"00"[..]),
                end_headers: true,
            })
            .unwrap();
        assert_eq!(tunnel.status, Some(200));
        assert!(tunnel.handle(headers(&[0x88], true)).is_err());
        for invalid in [
            headers(&[0x88, 0x88], true),
            headers(b"\x08\x03xyz", true),
            headers(b"\x08\x03101", true),
            headers(&[0x82, 0x88], true),
            data_frame(1, 1),
            Frame::WindowUpdate {
                stream_id: 1,
                increment: 0,
            },
            Frame::WindowUpdate {
                stream_id: 0,
                increment: 0x7fff_ffff,
            },
            Frame::Continuation {
                stream_id: 1,
                block: Bytes::from(vec![0x88]),
                end_headers: true,
            },
            Frame::GoAway {
                last_stream_id: 0,
                error_code: ErrorCode::NoError,
                debug: Bytes::from(Vec::new()),
            },
        ] {
            let (client, _server) = socket_pair();
            assert!(H2Tunnel::bare(Box::new(client)).handle(invalid).is_err());
        }
        tunnel
            .handle(Frame::RstStream {
                stream_id: 1,
                error_code: ErrorCode::RefusedStream,
            })
            .unwrap_err();
        assert_eq!(
            tunnel.write(b"test").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        let (client, mut server) = socket_pair();
        server.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 1]).unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(
            H2Tunnel::bare(Box::new(client))
                .next_frame(None)
                .unwrap_err()
                .kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn finish_write_sends_one_end_stream_and_preserves_peer_response() {
        let (client, mut server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        tunnel.stream_window = 0;
        tunnel.finish_write().unwrap();
        tunnel.finish_write().unwrap();
        let mut header = [0; frame::FRAME_HEADER_LEN];
        server.read_exact(&mut header).unwrap();
        assert!(
            matches!(Frame::parse(frame::decode_header(&header), &[], MAX_FRAME_SIZE as u32).unwrap(),
            Frame::Data { stream_id: 1, end_stream: true, ref data, .. } if data.is_empty())
        );
        assert_eq!(
            tunnel.write(b"late").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert!(is_would_block(&server.read(&mut header).unwrap_err()));
        let mut response = BytesMut::new();
        Frame::Data {
            stream_id: 1,
            data: Bytes::from(&b"response"[..]),
            end_stream: true,
            padding: 0,
        }
        .encode(&mut response);
        server.write_all(response.as_slice()).unwrap();
        tunnel
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut result = Vec::new();
        tunnel.read_to_end(&mut result).unwrap();
        assert_eq!(result, b"response");
    }

    #[test]
    fn connect_response_end_stream_leaves_upload_open() {
        let (client, mut server) = socket_pair();
        let mut head = BytesMut::new();
        Frame::Settings {
            ack: false,
            entries: Vec::new(),
        }
        .encode(&mut head);
        Frame::Headers {
            stream_id: 1,
            block: Bytes::from(&[0x88][..]), // HPACK static entry for :status 200.
            end_stream: true,
            end_headers: true,
            priority: None,
        }
        .encode(&mut head);
        server.write_all(head.as_slice()).unwrap();

        let fields = vec![
            HeaderField::new(
                HeaderName::from_lowercase(":method"),
                HeaderValue::from_static("CONNECT"),
            ),
            HeaderField::new(
                HeaderName::from_lowercase(":authority"),
                HeaderValue::from_static("example.test:443"),
            ),
        ];
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut tunnel =
            H2Tunnel::connect(Box::new(client), "example.test:443", &fields, deadline).unwrap();
        assert_eq!(tunnel.read(&mut [0; 1]).unwrap(), 0);
        tunnel.write_all(b"upload").unwrap();
        tunnel.finish_write().unwrap();

        let mut preface = [0; frame::CLIENT_PREFACE.len()];
        server.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, frame::CLIENT_PREFACE);
        let frames: Vec<_> = (0..5)
            .map(|_| {
                let mut header = [0; frame::FRAME_HEADER_LEN];
                server.read_exact(&mut header).unwrap();
                let header = frame::decode_header(&header);
                let mut data = vec![0; header.len as usize];
                server.read_exact(&mut data).unwrap();
                Frame::parse(header, &data, MAX_FRAME_SIZE as u32).unwrap()
            })
            .collect();
        assert!(
            matches!(&frames[3], Frame::Data { stream_id: 1, data, end_stream: false, .. } if data.as_slice() == b"upload")
        );
        assert!(
            matches!(&frames[4], Frame::Data { stream_id: 1, data, end_stream: true, .. } if data.is_empty())
        );
    }

    #[test]
    fn a_successful_connect_accepts_the_full_2xx_range() {
        for status in [200, 201, 204, 299] {
            let (client, _peer) = socket_pair();
            let mut tunnel = H2Tunnel::bare(Box::new(client));
            tunnel.status = Some(status);
            tunnel.handle(data_frame(tunnel.stream_id, 8)).unwrap();
            assert_eq!(tunnel.read(&mut [0; 8]).unwrap(), 8);
        }
    }

    #[test]
    fn a_failed_window_update_returns_bytes_copied_before_closing() {
        let (client, _peer) = socket_pair();
        client.shutdown(Shutdown::Write).unwrap();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        tunnel.ready.resize(CREDIT_THRESHOLD as usize, 17);
        let mut data = vec![0; CREDIT_THRESHOLD as usize];
        assert_eq!(tunnel.read(&mut data).unwrap(), data.len());
        assert!(data.iter().all(|&byte| byte == 17));
        assert_eq!(
            tunnel.write(b"one more").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
        assert_eq!(
            tunnel.read(&mut [0]).unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn padding_negotiation_covers_http2_flow_control_and_capsule_isolation() {
        for (capsules, reply, valid, framed) in [
            (false, &[][..], true, true),
            (false, &["0"], true, false),
            (false, &["1"], true, true),
            (false, &["2"], false, false),
            (false, &["1", "1"], false, false),
            (true, &["1"], true, false),
        ] {
            let (client, mut server) = socket_pair();
            let mut tunnel = H2Tunnel::bare(Box::new(client));
            tunnel.require_capsules = capsules;
            let mut fields = vec![HeaderField::new(
                HeaderName::from_lowercase(":status"),
                HeaderValue::from_static("200"),
            )];
            let mut add = |name, value| {
                fields.push(HeaderField::new(
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                ))
            };
            add("padding", "legacy");
            if capsules {
                add("capsule-protocol", "?1");
            }
            for value in reply {
                add("padding-type-reply", value);
            }
            let mut block = BytesMut::new();
            Encoder::new().encode(&fields, &mut block);
            let result = tunnel.handle(Frame::Headers {
                stream_id: 1,
                block: Bytes::from(block.as_slice()),
                end_headers: true,
                end_stream: false,
                priority: None,
            });
            if !valid {
                assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
                continue;
            }
            result.unwrap();
            tunnel.stream_window = 4;
            let consumed = tunnel.write(b"abcd").unwrap();
            let mut raw = [0; frame::FRAME_HEADER_LEN + 4];
            server.read_exact(&mut raw).unwrap();
            let hdr = frame::decode_header(raw[..9].try_into().unwrap());
            assert_eq!(
                (hdr.kind, hdr.stream_id, hdr.len, hdr.flags),
                (frame::kind::DATA, 1, 4, 0)
            );
            assert_eq!(tunnel.stream_window, 0);
            assert_eq!(tunnel.conn_window, INITIAL_WINDOW - 4);
            if framed {
                assert_eq!(&raw[9..], b"\x00\x01\x00a");
                assert_eq!(consumed, 1);
            } else {
                assert_eq!(&raw[9..], b"abcd");
                assert_eq!(consumed, 4);
            }
            for (index, byte) in raw[9..].iter().enumerate() {
                tunnel
                    .handle(Frame::Data {
                        stream_id: 1,
                        data: Bytes::from(vec![*byte]),
                        end_stream: index == 3,
                        padding: 0,
                    })
                    .unwrap();
            }
            assert_eq!(tunnel.uncredited as usize, 4 - consumed);
            let mut decoded = Vec::new();
            tunnel.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, &b"abcd"[..consumed]);
            assert_eq!(tunnel.uncredited, 4);
        }
    }

    #[test]
    fn wire_padding_returns_credit_without_exposing_bytes_to_the_reader() {
        let (client, mut server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        // PADDED DATA, including the pad length byte in both flow-control windows.
        let mut packet = vec![0, 1, 1, 0, 8, 0, 0, 0, 1, 255, 0x7a];
        packet.resize(9 + 257, 0);
        for _ in 0..CREDIT_THRESHOLD / 256 {
            tunnel.incoming.extend_from_slice(&packet);
            tunnel.pump(None).unwrap();
        }
        for expected in [0, 1] {
            let mut frame = [0; 13];
            server.read_exact(&mut frame).unwrap();
            assert!(
                matches!(Frame::parse(frame::decode_header(frame[..9].try_into().unwrap()), &frame[9..], MAX_FRAME_SIZE as u32).unwrap(),
                Frame::WindowUpdate {stream_id,increment:CREDIT_THRESHOLD} if stream_id == expected)
            );
        }
        assert_eq!(tunnel.uncredited, 0);
        let mut buf = vec![0; CREDIT_THRESHOLD as usize / 256];
        tunnel.read_exact(&mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0x7a));
        assert_eq!(tunnel.uncredited, buf.len() as u32);
    }

    #[test]
    fn continuous_control_frames_do_not_extend_read_deadline() {
        let (client, mut server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        tunnel
            .set_read_timeout(Some(Duration::from_millis(90)))
            .unwrap();
        server
            .set_write_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let worker = thread::spawn(move || {
            let mut wire = BytesMut::new();
            Frame::Ping {
                ack: true,
                data: [0; 8],
            }
            .encode(&mut wire);
            let batch = wire.as_slice().repeat(512);
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) && server.write_all(&batch).is_ok() {}
        });
        let start = Instant::now();
        assert!(is_would_block(&tunnel.read(&mut [0]).unwrap_err()));
        assert!(start.elapsed() < Duration::from_secs(2));
        drop(tunnel);
        worker.join().unwrap();
    }

    #[test]
    fn closed_window_is_bounded_and_relay_cancellation_wakes_both_directions() {
        let (client, _server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        tunnel.stream_window = 0;
        tunnel
            .set_write_timeout(Some(Duration::from_millis(90)))
            .unwrap();
        let start = Instant::now();
        assert_eq!(
            tunnel.write_all(b"wait").unwrap_err().kind(),
            ErrorKind::TimedOut
        );
        assert!(start.elapsed() < Duration::from_secs(2));

        let (client, mut server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client));
        tunnel.status = Some(200);
        tunnel.stream_window = 0;
        let (inbound, mut user) = socket_pair();
        let cancel = crate::common::CancellationToken::new();
        let token = cancel.clone();
        let (done, wait) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = crate::common::stream::relay(Box::new(inbound), Box::new(tunnel), token);
            done.send(()).unwrap();
        });
        user.write_all(b"waiting for credit").unwrap();
        let mut response = BytesMut::new();
        data_frame(1, 1).encode(&mut response);
        server.write_all(response.as_slice()).unwrap();
        user.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut data = [0];
        user.read_exact(&mut data).unwrap();
        assert_eq!(data, [0x5a]);
        cancel.cancel();
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }

    /// `DATA` is credited as the caller consumes it, so bytes that arrive
    /// while nobody reads must not draw a `WINDOW_UPDATE`.
    #[test]
    fn credit_follows_consumption_not_arrival() {
        let (client, mut server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client) as BoxStream);

        tunnel.status = Some(200);
        let in_flight = 40 * 1024;
        let mut sent = 0;
        while sent < in_flight {
            let len = (16 * 1024).min(in_flight - sent);
            tunnel
                .handle(data_frame(1, len))
                .expect("a legal window's worth is accepted");
            sent += len;
        }

        // Nothing consumed yet: no window update may be on the wire.
        let mut buf = [0u8; 64];
        assert!(
            server.read(&mut buf).is_err(),
            "arrival alone must not return credit"
        );

        // Consume everything; crossing the threshold hands the credit back —
        // the connection's window first, then the stream's.
        let mut sink = vec![0u8; in_flight];
        let mut got = 0;
        while got < in_flight {
            got += tunnel.read(&mut sink[got..]).expect("read");
        }
        for expected_stream in [0u32, 1] {
            let mut header = [0u8; frame::FRAME_HEADER_LEN];
            server.read_exact(&mut header).expect("a window update");
            let header = frame::decode_header(&header);
            let mut payload = vec![0u8; header.len as usize];
            server.read_exact(&mut payload).expect("payload");
            match Frame::parse(header, &payload, 1 << 20).expect("parses") {
                Frame::WindowUpdate {
                    stream_id,
                    increment,
                } => {
                    assert_eq!(stream_id, expected_stream);
                    assert_eq!(increment as usize, in_flight);
                }
                _ => panic!("expected a WINDOW_UPDATE frame"),
            }
        }
    }

    /// A peer that ignores the window it was granted is cut off, not
    /// buffered: `DATA` past the cap fails the tunnel.
    #[test]
    fn data_past_the_window_cap_is_a_connection_error() {
        let (client, _server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client) as BoxStream);

        tunnel.status = Some(200);
        let mut sent = 0usize;
        let outcome = loop {
            match tunnel.handle(data_frame(1, 16 * 1024)) {
                Ok(()) => sent += 16 * 1024,
                Err(error) => break error,
            }
        };
        assert!(
            sent >= MAX_READY_BYTES - 16 * 1024,
            "the cap must sit above a legal window's worth"
        );
        assert!(outcome.to_string().contains("past the window"), "{outcome}");
    }

    /// A `HEADERS` frame on a stream this client never opened is a connection
    /// error — push was disabled and concurrency is one, so such a stream
    /// cannot exist and must not be silently dropped.
    #[test]
    fn headers_on_a_foreign_stream_is_a_connection_error() {
        let (client, _server) = socket_pair();
        let mut tunnel = H2Tunnel::bare(Box::new(client) as BoxStream);
        let error = tunnel
            .handle(Frame::Headers {
                stream_id: 2,
                block: Bytes::from(vec![0u8; 4]),
                end_stream: false,
                end_headers: true,
                priority: None,
            })
            .expect_err("must be refused");
        assert!(error.to_string().contains("never opened"), "{error}");
    }
}
