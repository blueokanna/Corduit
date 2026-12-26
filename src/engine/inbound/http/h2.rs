//! HTTP/2 proxy dispatch. A silent rejection keeps only a stream ID and a
//! deadline. The connection continues processing SETTINGS, DATA and resets.
use super::{
    HttpConnection, HttpProxyHandler, PROXY_MAX_BODY, PROXY_MAX_HEAD, PROXY_PROLOGUE_TIMEOUT, Slot,
    error_response, forward, proxy_auth_required,
};
use courierust::courierust_body::Body;
use courierust::courierust_bytes::{Bytes, BytesMut};
use courierust::courierust_error::{Error, ErrorKind, Result};
use courierust::courierust_h2::connection::{Config, Connection, Event};
use courierust::courierust_h2::error::ErrorCode;
use courierust::courierust_h2::frame::{self, CLIENT_PREFACE, Frame};
use courierust::courierust_h2::settings::{Setting, Settings};
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::{
    HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
};
use courierust::courierust_io::{Read, Write};
use courierust::courierust_server::{
    TunnelConn, TunnelPlan, TunnelReply,
    h2::{build_request, response_fields},
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

#[cfg(feature = "tls-mitm")]
mod workers;
#[cfg(feature = "tls-mitm")]
pub(in crate::engine::inbound) use workers::Signal;

const MAX_STREAMS: u32 = 128;
const MAX_SILENT: usize = 32;
const SILENT_TIMEOUT: Duration = Duration::from_secs(30);
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct Upgrade {
    request: Request<Body>,
    settings: Vec<Setting>,
}

fn upgrade_settings(req: &Request<Body>) -> Option<Vec<Setting>> {
    let mut values = req.headers.get_all("http2-settings");
    let text = values.next()?.to_str().ok()?;
    if values.next().is_some() || text.len() > 4096 || text.contains('=') {
        return None;
    }
    let bytes = crate::crypto::codec::base64url_decode(text)?;
    let (chunks, remainder) = bytes.as_chunks::<6>();
    if !remainder.is_empty() {
        return None;
    }
    let entries: Vec<_> = chunks
        .iter()
        .map(|p| Setting {
            id: u16::from_be_bytes([p[0], p[1]]),
            value: u32::from_be_bytes([p[2], p[3], p[4], p[5]]),
        })
        .collect();
    Settings::default().apply(&entries).ok()?;
    Some(entries)
}

pub(super) fn upgrade(client: &HttpConnection, req: &Request<Body>) -> TunnelReply {
    if !req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"h2c"))
    {
        return TunnelReply::Pass;
    }
    let tokens = forward::connection_tokens(&req.headers);
    if !tokens.contains("upgrade") {
        return TunnelReply::Pass;
    }
    let Some(settings) = upgrade_settings(req).filter(|_| {
        req.version == Version::HTTP_11
            && tokens.contains("http2-settings")
            && req.headers.get_all("upgrade").nth(1).is_none()
            && !forward::ambiguous_headers(&req.headers)
    }) else {
        return TunnelReply::Refuse(error_response(
            StatusCode::BAD_REQUEST,
            "Invalid h2c upgrade",
        ));
    };
    if client
        .proxy
        .access
        .auth
        .authenticate_http(&req.headers)
        .is_err()
    {
        return TunnelReply::Refuse(proxy_auth_required());
    }
    let socket = client.socket.clone();
    let handler = client.proxy.clone();
    let slot = client.slot.clone();
    let peer = client.peer;
    // The HTTP/1 server retains the original request until the tunnel exits.
    // Share the buffered bytes and consume the upgrade state exactly once.
    let Some(request) = super::buffered_request(req) else {
        return TunnelReply::Refuse(error_response(
            StatusCode::BAD_REQUEST,
            "Invalid upgrade body",
        ));
    };
    let first = parking_lot::Mutex::new(Some(Upgrade { request, settings }));
    let mut plan = TunnelPlan::switching(Arc::new(move |io: TunnelConn| {
        let Some(first) = first.lock().take() else {
            return;
        };
        if let Err(e) = serve(&socket, &handler, peer, &slot, Some((io, first))) {
            tracing::debug!(%e, "h2c upgrade closed");
        }
    }));
    plan.headers.insert(
        HeaderName::from_static("connection"),
        HeaderValue::from_static("Upgrade"),
    );
    plan.headers.insert(
        HeaderName::from_static("upgrade"),
        HeaderValue::from_static("h2c"),
    );
    TunnelReply::Accept(plan)
}

trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

// Both directions are driven by the same HTTP/2 event loop. TLS records must
// always pass through the one negotiated connection, including after a reset.
#[derive(Clone, Copy)]
struct Secure<'a> {
    io: &'a RefCell<dyn Duplex + 'a>,
}

struct Input<'a, 'tls> {
    secure: Option<Secure<'tls>>,
    handshake: Option<(Option<TunnelConn>, Vec<Setting>)>,
    prefix: std::io::Cursor<Vec<u8>>,
    socket: &'a TcpStream,
    deadline: &'a Cell<Instant>,
    received: &'a Cell<Instant>,
    timeout_ms: u64,
}

impl Input<'_, '_> {
    // Connection::poll flushes our SETTINGS before calling Read. In particular
    // an upgrading client may wait for the server preface after receiving 101.
    fn start(&mut self, tunnel: Option<TunnelConn>, settings: Vec<Setting>) -> Result<()> {
        if let Some(mut io) = tunnel {
            // Drain the HTTP/1 reader's 16 KiB read-ahead before switching to
            // the socket on which listener cancellation is registered.
            io.configure(Some(SETTINGS_TIMEOUT))?;
            let mut prefix = vec![0; PROXY_MAX_HEAD];
            let len = io.read(&mut prefix)?;
            prefix.truncate(len);
            self.prefix = std::io::Cursor::new(prefix);
        }
        let mut preface = [0; CLIENT_PREFACE.len()];
        fill(self, &mut preface)?;
        if preface != CLIENT_PREFACE {
            return Err(Error::protocol("invalid HTTP/2 preface"));
        }
        let mut seed = initial_settings(self, settings)?.to_vec();
        seed.extend_from_slice(&self.prefix.get_ref()[self.prefix.position() as usize..]);
        self.prefix = std::io::Cursor::new(seed);
        self.received.set(Instant::now());
        Ok(())
    }
}

impl Read for Input<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if let Some((tunnel, settings)) = self.handshake.take() {
            // A partial preface cannot be retried as an ordinary frame.
            self.start(tunnel, settings).map_err(|e| match e.kind {
                ErrorKind::Timeout | ErrorKind::WouldBlock => {
                    Error::protocol("HTTP/2 preface timed out")
                }
                _ => e,
            })?;
        }
        if !self.prefix.get_ref().is_empty() {
            let n = std::io::Read::read(&mut self.prefix, buf)?;
            if self.prefix.position() as usize == self.prefix.get_ref().len() {
                self.prefix = std::io::Cursor::default();
            }
            return Ok(n);
        }
        let remaining = self
            .deadline
            .get()
            .saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::new(ErrorKind::Timeout));
        }
        let millis = (remaining.as_millis() as u64).max(1);
        if self.timeout_ms != millis {
            self.socket
                .set_read_timeout(Some(Duration::from_millis(millis)))?;
            self.timeout_ms = millis;
        }
        let n = match self.secure {
            Some(tls) => tls.io.borrow_mut().read(buf)?,
            None => self.socket.read(buf)?,
        };
        if n != 0 {
            self.received.set(Instant::now());
        }
        Ok(n)
    }
}

fn fill(reader: &mut impl Read, mut buf: &mut [u8]) -> Result<()> {
    while !buf.is_empty() {
        let n = reader.read(buf)?;
        if n == 0 {
            return Err(Error::new(ErrorKind::UnexpectedEof));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

// A 101 implicitly acknowledges HTTP2-Settings. Merge those settings before
// the wire values so the codec emits just one ACK, for the actual first frame.
fn initial_settings(reader: &mut impl Read, settings: Vec<Setting>) -> Result<BytesMut> {
    let mut header = [0; 9];
    fill(reader, &mut header)?;
    let head = frame::decode_header(&header);
    let max = Settings::default().max_frame_size;
    if head.len > max {
        return Err(Error::protocol("oversized h2c SETTINGS"));
    }
    let mut body = vec![0; head.len as usize];
    fill(reader, &mut body)?;
    let Frame::Settings {
        ack: false,
        entries,
    } = Frame::parse(head, &body, max)?
    else {
        return Err(Error::protocol("expected initial h2c SETTINGS"));
    };
    // Check every value before collapsing duplicates. The final value of
    // each known setting wins. Unknown parameters have no effect.
    Settings::default().apply(&entries)?;
    let mut latest = std::collections::BTreeMap::new();
    for setting in settings.into_iter().chain(entries) {
        if matches!(setting.id, 1..=6 | 9) {
            latest.insert(setting.id, setting);
        }
    }
    let mut seed = BytesMut::new();
    Frame::Settings {
        ack: false,
        entries: latest.into_values().collect(),
    }
    .encode(&mut seed);
    Ok(seed)
}

struct Output<'a, 'tls> {
    secure: Option<Secure<'tls>>,
    socket: &'a TcpStream,
    wrote: &'a Cell<bool>,
}

impl Write for Output<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        // A blocking send deadline is terminal. Never retry a timed-out
        // Winsock write whose accepted byte count may be indeterminate.
        let n = match self.secure {
            Some(tls) => tls.io.borrow_mut().write(buf),
            None => self.socket.write(buf),
        }
        .map_err(|e| {
            if e.kind == ErrorKind::WouldBlock {
                Error::new(ErrorKind::Timeout)
            } else {
                e
            }
        })?;
        if n > 0 {
            self.wrote.set(true);
        }
        Ok(n)
    }
    fn flush(&mut self) -> Result<()> {
        match self.secure {
            Some(tls) => tls.io.borrow_mut().flush(),
            None => self.socket.flush(),
        }
    }
}

/// A connection can have uploads, origin reads and queued response DATA at
/// once. Move a reservation with its bytes, including across worker threads.
#[derive(Default)]
pub(in crate::engine::inbound) struct Budget {
    used: Arc<AtomicUsize>,
    held: usize,
}

impl Budget {
    fn take(&mut self, bytes: usize) -> Self {
        self.held -= bytes;
        Self {
            used: self.used.clone(),
            held: bytes,
        }
    }

    fn release(&mut self, bytes: usize) {
        self.held -= bytes;
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }

    pub(in crate::engine::inbound) fn resize(&mut self, len: usize) -> bool {
        if len < self.held {
            self.release(self.held - len);
        } else if len > self.held {
            let extra = len - self.held;
            if self
                .used
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    used.checked_add(extra).filter(|&n| n <= PROXY_MAX_BODY)
                })
                .is_err()
            {
                return false;
            }
            self.held = len;
        }
        true
    }
}

impl Drop for Budget {
    fn drop(&mut self) {
        if self.held > 0 {
            self.release(self.held);
        }
    }
}

/// Keep the codec's first nonempty DATA allocation through the end of the
/// message. Only a second payload needs mutable, contiguous storage.
#[derive(Default)]
pub(in crate::engine::inbound) enum Payload {
    #[default]
    Empty,
    Single(Bytes),
    Multiple(Vec<u8>),
}

impl Payload {
    pub(in crate::engine::inbound) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Single(bytes) => bytes.len(),
            Self::Multiple(bytes) => bytes.len(),
        }
    }

    pub(in crate::engine::inbound) fn append(&mut self, data: Bytes) {
        if data.is_empty() {
            return;
        }
        match self {
            Self::Empty => *self = Self::Single(data),
            Self::Single(first) => {
                let mut bytes = std::mem::take(first).into_vec();
                bytes.extend_from_slice(&data);
                *self = Self::Multiple(bytes);
            }
            Self::Multiple(bytes) => bytes.extend_from_slice(&data),
        }
    }

    pub(in crate::engine::inbound) fn into_body(self) -> Body {
        match self {
            Self::Empty => Body::Empty,
            Self::Single(bytes) => Body::from(bytes),
            Self::Multiple(bytes) => Body::from(bytes),
        }
    }
}

#[derive(Default)]
struct Streams {
    uploads: HashMap<u32, (HeaderList, Payload)>,
    responses: HashMap<u32, Budget>,
    silent: HashMap<u32, Instant>,
    buffered: Budget,
}

impl Streams {
    fn release(&mut self, id: u32) {
        if let Some((_, bytes)) = self.uploads.remove(&id) {
            self.buffered.release(bytes.len());
        }
        self.responses.remove(&id);
        self.silent.remove(&id);
    }

    fn inbound(
        &mut self,
        event: Event,
    ) -> std::result::Result<Option<(u32, HeaderList, Body)>, u32> {
        let id = match event {
            Event::Headers {
                stream_id,
                headers,
                end_stream,
                ..
            } => {
                if end_stream {
                    return Ok(Some((stream_id, headers, Body::Empty)));
                }
                self.uploads.insert(stream_id, (headers, Payload::Empty));
                return Ok(None);
            }
            Event::Data {
                stream_id,
                data,
                end_stream,
            } => {
                let Some((_, body)) = self.uploads.get_mut(&stream_id) else {
                    return Ok(None);
                };
                if !self.buffered.resize(self.buffered.held + data.len()) {
                    return Err(stream_id);
                }
                body.append(data);
                if !end_stream {
                    return Ok(None);
                }
                stream_id
            }
            Event::Trailers { stream_id, .. } => stream_id,
            Event::StreamClosed { stream_id }
            | Event::Rst { stream_id, .. }
            | Event::StreamError { stream_id, .. } => {
                self.release(stream_id);
                return Ok(None);
            }
            _ => return Ok(None),
        };
        let Some((headers, bytes)) = self.uploads.remove(&id) else {
            return Ok(None);
        };
        // The driver transfers these bytes to the request before dispatch.
        Ok(Some((id, headers, bytes.into_body())))
    }
}

fn request(headers: HeaderList, body: Body, secure: bool) -> Result<Request<Body>> {
    // A stream must agree with the transport selected during connection setup.
    let field = |name: &str| {
        headers
            .iter()
            .find(|h| h.name.as_str() == name)
            .map(|h| h.value.as_bytes())
    };
    let scheme = if secure {
        b"https".as_slice()
    } else {
        b"http".as_slice()
    };
    if field(":scheme") != Some(scheme)
        || (secure && field(":authority").is_none())
        || field(":protocol").is_some()
        || field(":authority")
            .zip(field("host"))
            .is_some_and(|(a, h)| !a.eq_ignore_ascii_case(h))
        || !field(":path").is_some_and(|p| p.starts_with(b"/") || p == b"*")
    {
        return Err(Error::protocol("invalid HTTP/2 proxy target"));
    }
    let mut req = build_request(&headers, body)?;
    if forward::ambiguous_headers(&req.headers) {
        return Err(Error::protocol("ambiguous HTTP/2 request"));
    }
    // On requests even HEAD must describe the actual upload, never the
    // representation length that is allowed on the corresponding response.
    let length = forward::content_length(&mut req.headers)
        .map_err(|_| Error::protocol("invalid HTTP/2 request length"))?;
    let received = req.body.as_bytes().map_or(0, <[u8]>::len);
    if length.is_some_and(|n| n != received as u64) || (req.method == Method::HEAD && received != 0)
    {
        return Err(Error::protocol("inconsistent HTTP/2 request body"));
    }
    Ok(req)
}

// The HTTP request type has no trailer slot. Keep the one supported late
// field separate so it cannot affect routing, authentication or policy input.
pub(in crate::engine::inbound) struct Incoming {
    pub request: Request<Body>,
    pub content_digest: Option<HeaderValue>,
}

impl Incoming {
    fn new(request: Request<Body>, mut trailers: HeaderList) -> Option<Self> {
        let content_digest = match trailers.pop() {
            None => None,
            Some(field)
                if trailers.is_empty()
                    && field.name.as_str() == "content-digest"
                    && field.value.as_bytes().len() <= 256
                    && !request.headers.contains_key("content-digest") =>
            {
                Some(field.value)
            }
            _ => return None,
        };
        Some(Self {
            request,
            content_digest,
        })
    }
}

struct Reply {
    id: u32,
    response: std::result::Result<Option<Response<Body>>, ErrorCode>,
    budget: Budget,
}

impl Reply {
    fn new(id: u32, head: bool, mut response: Option<Response<Body>>, mut budget: Budget) -> Self {
        // Local replies can carry the GET representation for the HTTP/1
        // serializer. HTTP/2 sends its length in HEADERS and needs no DATA
        // reservation, even when another stream holds the entire budget.
        if let Some(reply) = &mut response
            && forward::bodyless_response(head, reply.status)
        {
            reply.body = Body::Empty;
            reply.trailers = None;
        }
        let len = response
            .as_ref()
            .and_then(|r| r.body.as_bytes())
            .map_or(0, <[u8]>::len);
        let response = if budget.resize(len) {
            Ok(response)
        } else {
            Err(ErrorCode::EnhanceYourCalm)
        };
        Self {
            id,
            response,
            budget,
        }
    }
}

trait Dispatch {
    fn submit(&mut self, id: u32, req: Incoming, budget: Budget);
    fn ready(&mut self) -> Option<Reply>;
    fn cancel(&mut self, _id: u32) {}
    fn before_read(&self, _deadline: Instant) {}
}

struct Plain<'a> {
    handler: &'a HttpProxyHandler,
    peer: SocketAddr,
    replies: std::collections::VecDeque<Reply>,
}

impl Dispatch for Plain<'_> {
    fn submit(&mut self, id: u32, incoming: Incoming, budget: Budget) {
        debug_assert!(incoming.content_digest.is_none());
        let req = incoming.request;
        let head = req.method == Method::HEAD;
        let available = PROXY_MAX_BODY - budget.used.load(Ordering::Relaxed) + budget.held;
        let response = self.handler.handle_request(req, self.peer, available);
        self.replies
            .push_back(Reply::new(id, head, response, budget));
    }

    fn ready(&mut self) -> Option<Reply> {
        self.replies.pop_front()
    }
}

pub(super) fn serve(
    socket: &Arc<TcpStream>,
    handler: &HttpProxyHandler,
    peer: SocketAddr,
    slot: &Slot,
    upgrade: Option<(TunnelConn, Upgrade)>,
) -> Result<()> {
    let Some(_watch) = slot.watch_socket(socket) else {
        return Ok(());
    };
    drive(
        socket,
        slot,
        upgrade,
        None,
        Plain {
            handler,
            peer,
            replies: Default::default(),
        },
    )
}

#[cfg(feature = "tls-mitm")]
pub(in crate::engine::inbound) fn serve_tls(
    socket: &Arc<TcpStream>,
    slot: &Slot,
    tls: impl Read + Write,
    signal: &Signal,
    handle: impl Fn(
        Incoming,
        &mut Budget,
        &crate::common::cancel::CancellationToken,
    ) -> Option<Response<Body>>
    + Sync,
) -> Result<()> {
    let io = RefCell::new(tls);
    std::thread::scope(|scope| {
        let workers = workers::Workers::new(scope, signal, &handle);
        drive(socket, slot, None, Some(Secure { io: &io }), workers)
    })
}

fn drive(
    socket: &TcpStream,
    slot: &Slot,
    upgrade: Option<(TunnelConn, Upgrade)>,
    secure: Option<Secure<'_>>,
    mut dispatch: impl Dispatch,
) -> Result<()> {
    let mut silent_permit = None;
    let settings_deadline = Instant::now() + SETTINGS_TIMEOUT;
    let deadline = Cell::new(settings_deadline);
    socket.set_write_timeout(Some(PROXY_PROLOGUE_TIMEOUT))?;
    let (mut first, tunnel, settings) = match upgrade {
        Some((io, upgrade)) => (Some(upgrade.request), Some(io), upgrade.settings),
        None => (None, None, Vec::new()),
    };
    let received = Cell::new(Instant::now());
    let wrote = Cell::new(false);
    let input = Input {
        secure,
        handshake: Some((tunnel, settings)),
        prefix: std::io::Cursor::default(),
        socket,
        deadline: &deadline,
        received: &received,
        timeout_ms: 0,
    };
    let config = Config {
        client: false,
        max_send_buffer: PROXY_MAX_BODY,
        local_settings: Settings {
            max_header_list_size: PROXY_MAX_HEAD as u32,
            max_concurrent_streams: MAX_STREAMS,
            initial_window_size: 256 * 1024,
            ..Default::default()
        },
        ..Default::default()
    };
    let output = Output {
        secure,
        socket,
        wrote: &wrote,
    };
    let mut conn = Connection::new(input, output, config);
    if first.is_some() {
        conn.register_upgrade_stream()?;
    }
    // The HTTP/1 handler keeps its copy of the Upgrade body until this
    // connection returns. Reserve its bytes even after stream 1 finishes.
    let mut streams = Streams::default();
    if !streams.buffered.resize(
        first
            .as_ref()
            .and_then(|r| r.body.as_bytes())
            .map_or(0, <[u8]>::len),
    ) {
        return Err(Error::protocol("oversized upgrade body"));
    }
    let mut ping = None;
    while !conn.is_closed() {
        let now = Instant::now();
        let last = received.get();
        if conn.settings_ack_pending() && now >= settings_deadline {
            conn.send_goaway(ErrorCode::SettingsTimeout, b"missing SETTINGS ack");
            return conn.flush();
        }
        if ping.is_some_and(|sent| last >= sent) {
            ping = None;
        }
        if ping.is_none() && now >= last + Duration::from_secs(30) {
            conn.send_ping(*b"corduit!");
            ping = Some(now);
        }
        let mut next = ping.map_or(last + Duration::from_secs(30), |sent| {
            sent + Duration::from_secs(15)
        });
        if now >= next {
            return Ok(());
        }
        if conn.settings_ack_pending() {
            next = next.min(settings_deadline);
        }
        streams.silent.retain(|&id, until| {
            if *until <= now {
                conn.send_rst(id, ErrorCode::Cancel);
                return false;
            }
            next = next.min(*until);
            true
        });
        if streams.silent.is_empty() {
            silent_permit = None;
        }
        deadline.set(next);
        // Flush all immediately writable batches. Window exhaustion sleeps
        // in poll() until a peer frame or the next actual deadline.
        loop {
            wrote.set(false);
            conn.flush()?;
            if !wrote.get() || conn.is_idle() {
                break;
            }
        }
        if !conn.has_events() {
            dispatch.before_read(next);
            conn.poll()?;
        }
        while let Some(mut event) = conn.next_event() {
            let trailers = match &mut event {
                Event::Trailers { headers, .. } if secure.is_some() => std::mem::take(headers),
                _ => Vec::new(),
            };
            let (id, req, budget) = match event {
                Event::PeerSettings(_) if first.is_some() => {
                    (1, first.take().unwrap(), streams.buffered.take(0))
                }
                Event::GoAway { .. } => return Ok(()),
                Event::Rst { stream_id, .. }
                | Event::StreamError { stream_id, .. }
                | Event::StreamClosed { stream_id } => {
                    dispatch.cancel(stream_id);
                    streams.release(stream_id);
                    continue;
                }
                _ => {
                    let (id, headers, body) = match streams.inbound(event) {
                        Ok(Some(request)) => request,
                        Ok(None) => continue,
                        Err(id) => {
                            streams.release(id);
                            conn.send_rst(id, ErrorCode::EnhanceYourCalm);
                            continue;
                        }
                    };
                    let budget = streams
                        .buffered
                        .take(body.as_bytes().map_or(0, <[u8]>::len));
                    let Ok(req) = request(headers, body, secure.is_some()) else {
                        conn.send_rst(id, ErrorCode::ProtocolError);
                        continue;
                    };
                    (id, req, budget)
                }
            };
            let Some(incoming) = Incoming::new(req, trailers) else {
                conn.send_rst(id, ErrorCode::ProtocolError);
                continue;
            };
            dispatch.submit(id, incoming, budget);
        }
        while let Some(Reply {
            id,
            response,
            budget,
        }) = dispatch.ready()
        {
            let response = match response {
                Ok(response) => response,
                Err(code) => {
                    conn.send_rst(id, code);
                    continue;
                }
            };
            let Some(response) = response else {
                if silent_permit.is_none() {
                    silent_permit = slot.silent_permit();
                }
                if silent_permit.is_none() || streams.silent.len() == MAX_SILENT {
                    conn.send_rst(id, ErrorCode::Cancel);
                } else {
                    streams.silent.insert(id, Instant::now() + SILENT_TIMEOUT);
                }
                continue;
            };
            let fields = response_fields(&response);
            let trailers: Option<HeaderList> = response.trailers.as_ref().map(|t| {
                t.iter()
                    .map(|(k, v)| HeaderField::new(k.clone(), v.clone()))
                    .collect()
            });
            let body = match response.body {
                Body::Bytes(b) if !b.is_empty() => Some(b),
                Body::Bytes(_) | Body::Empty => None,
                _ => {
                    conn.send_rst(id, ErrorCode::InternalError);
                    continue;
                }
            };
            if conn
                .send_headers(id, &fields, body.is_none() && trailers.is_none())
                .is_err()
            {
                conn.send_rst(id, ErrorCode::InternalError);
                continue;
            } else if let Some(body) = body {
                match conn.send_data(id, body, trailers.is_none()) {
                    Ok(size) => {
                        debug_assert_eq!(size, budget.held);
                        streams.responses.insert(id, budget);
                    }
                    Err(_) => {
                        conn.send_rst(id, ErrorCode::InternalError);
                        continue;
                    }
                }
            }
            if let Some(trailers) = trailers
                && conn.send_trailers(id, &trailers).is_err()
            {
                streams.release(id);
                conn.send_rst(id, ErrorCode::InternalError);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
