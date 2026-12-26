//! One HTTP/2 connection per tunnel. The codec retains both flow-control
//! windows and partial frames across socket timeouts.
use super::grpc;
use crate::common::stream::{BoxStream, SyncStream};
use crate::crypto::uuid::Uuid;
#[cfg(test)]
use crate::engine::config::transport::{Grpc, HttpOptions};
use crate::engine::config::transport::{H2Config, HttpTunnel, Xhttp, XhttpMode as Mode};
use courierust::courierust_bytes::Bytes;
use courierust::courierust_error::ErrorKind;
use courierust::courierust_h2::connection::{Config, Connection, Event};
use courierust::courierust_h2::error::ErrorCode;
use courierust::courierust_h2::settings::Settings;
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use courierust::courierust_io;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

const CHUNK: usize = 16 * 1024;
const IO_BUDGET: Duration = Duration::from_secs(30);

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn session_id() -> io::Result<String> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(io::Error::other)?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(Uuid::from_bytes(id).hyphenated().to_string())
}

impl HttpTunnel {
    fn headers(&self) -> io::Result<HeaderList> {
        let host = match self.hosts.as_slice() {
            [host] => host,
            hosts => &hosts[getrandom::u32().map_err(io::Error::other)? as usize % hosts.len()],
        };
        let mut fields = Vec::with_capacity(self.headers.len() + 4);
        for (name, value) in [
            (":method", self.method.as_str()),
            (":scheme", "https"),
            (":authority", host.as_str()),
            (":path", self.path.as_str()),
        ] {
            fields.push(HeaderField::new(
                HeaderName::from_lowercase(name),
                HeaderValue::from_bytes(value.as_bytes())?,
            ));
        }
        for (name, value) in &self.headers {
            fields.push(HeaderField::new_never_indexed(
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_bytes(value.as_bytes())?,
            ));
        }
        Ok(fields)
    }
}

impl Xhttp {
    fn headers(&self, session: &str, post: Option<usize>, sequence: u64) -> io::Result<HeaderList> {
        let http = &self.http;
        let (base, query) = http
            .path
            .split_at(http.path.find('?').unwrap_or(http.path.len()));
        let mut path = format!("{base}{session}");
        if self.mode == Mode::Packet && post.is_some() {
            path.push('/');
            path.push_str(&sequence.to_string());
        }
        path.push_str(query);
        let padding = if self.padding == 0 {
            100 + (getrandom::u32().map_err(io::Error::other)? % 901) as usize
        } else {
            self.padding
        };
        let referer = format!(
            "https://{}{base}?x_padding={}",
            http.host,
            "X".repeat(padding)
        );
        let mut fields = Vec::with_capacity(http.headers.len() + 7);
        let mut add = |key: &'static str, value: &str| -> io::Result<()> {
            fields.push(HeaderField::new(
                HeaderName::from_lowercase(key),
                HeaderValue::from_bytes(value.as_bytes())?,
            ));
            Ok(())
        };
        add(":method", if post.is_some() { "POST" } else { "GET" })?;
        add(":scheme", "https")?;
        add(":authority", &http.host)?;
        add(":path", &path)?;
        add("referer", &referer)?;
        if let Some(length) = post {
            if self.mode == Mode::Packet {
                add("content-length", &length.to_string())?;
            } else if !self.no_grpc {
                add("content-type", courierust::courierust_grpc::CONTENT_TYPE)?;
            }
        }
        for (name, value) in &http.headers {
            fields.push(HeaderField::new(
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_bytes(value.as_bytes())?,
            ));
        }
        Ok(fields)
    }
}

#[derive(Clone)]
pub(in crate::engine::outbound) struct Io(Arc<Mutex<BoxStream>>);

impl Io {
    pub(in crate::engine::outbound) fn new(stream: BoxStream) -> Self {
        Self(Arc::new(Mutex::new(stream)))
    }
}

impl courierust_io::Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> courierust::Result<usize> {
        self.0.lock().read(buf).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => courierust::Error::new(ErrorKind::WouldBlock),
            _ => e.into(),
        })
    }
}

impl courierust_io::Write for Io {
    fn write(&mut self, buf: &[u8]) -> courierust::Result<usize> {
        self.0.lock().write(buf).map_err(Into::into)
    }
    fn flush(&mut self) -> courierust::Result<()> {
        self.0.lock().flush().map_err(Into::into)
    }
}

impl H2Config {
    fn mode(&self) -> Mode {
        match self {
            Self::Xhttp(x) => x.mode,
            Self::Grpc(_) | Self::Http(_) => Mode::One,
        }
    }
}

pub(super) struct H2Stream {
    io: Io,
    state: Mutex<Session>,
    decoder: Option<grpc::Decoder>,
}

struct Session {
    h2: Connection<Io, Io>,
    config: Arc<H2Config>,
    session: String,
    down: u32,
    up: Option<u32>,
    down_ok: bool,
    up_ok: bool,
    post_complete: bool,
    eof: bool,
    finished: bool,
    failed: bool,
    sequence: u64,
    last_post: Option<Instant>,
    write_budget: Duration,
    first: Bytes,
    overflow: VecDeque<u8>,
}

impl H2Stream {
    pub(super) fn open(
        stream: BoxStream,
        config: Arc<H2Config>,
        budget: Duration,
        require_preface: bool,
    ) -> io::Result<Self> {
        let budget = budget.min(IO_BUDGET);
        let deadline = Instant::now() + budget;
        stream.set_read_timeout(Some(crate::common::stream::RELAY_READ_POLL.min(budget)))?;
        stream.set_write_timeout(Some(budget))?;
        let io = Io::new(stream);
        let mut h2 = Connection::new(
            io.clone(),
            io.clone(),
            Config {
                local_settings: Settings {
                    enable_push: 0,
                    max_header_list_size: 32 * 1024,
                    initial_window_size: 65535,
                    ..Settings::default()
                },
                auto_release_credit: false,
                max_send_buffer: 2 * CHUNK,
                ..Config::default()
            },
        );
        // SETTINGS must precede the first stream, even when both are ready.
        h2.flush()?;
        let one = config.mode() == Mode::One;
        let session = if one { String::new() } else { session_id()? };
        let down = h2.open_request(Default::default())?;
        let (headers, decoder) = match config.as_ref() {
            H2Config::Xhttp(x) => (x.headers(&session, one.then_some(0), 0)?, None),
            H2Config::Grpc(g) => (g.headers()?, Some(grpc::Decoder::default())),
            H2Config::Http(http) => (http.headers()?, None),
        };
        h2.send_headers(down, &headers, !one)?;
        h2.flush()?;
        let mut state = Session {
            h2,
            config,
            session,
            down,
            up: one.then_some(down),
            down_ok: false,
            up_ok: false,
            post_complete: false,
            eof: false,
            finished: false,
            failed: false,
            sequence: 0,
            last_post: None,
            write_budget: budget,
            first: Bytes::new(),
            overflow: VecDeque::new(),
        };
        if !one || require_preface {
            while !state.h2.peer_settings_received() {
                state.wait(deadline)?;
            }
            if !one && state.h2.peer_settings().max_concurrent_streams < 2 {
                return Err(invalid("XHTTP split transport requires two HTTP/2 streams"));
            }
        }
        if state.config.mode() == Mode::Split {
            state.open_post(0)?;
            state.h2.flush()?;
        }
        Ok(Self {
            io,
            state: Mutex::new(state),
            decoder,
        })
    }
}

impl Session {
    fn open_post(&mut self, length: usize) -> io::Result<()> {
        if self.h2.peer_settings().max_concurrent_streams < 2 || self.eof {
            return Err(invalid("XHTTP upload stream unavailable"));
        }
        let H2Config::Xhttp(config) = self.config.as_ref() else {
            return Err(invalid("Unexpected gRPC upload stream"));
        };
        let fields = config.headers(&self.session, Some(length), self.sequence)?;
        let id = self.h2.open_request(Default::default())?;
        self.h2.send_headers(id, &fields, false)?;
        self.up = Some(id);
        self.up_ok = false;
        Ok(())
    }

    fn end(&mut self, id: u32) -> io::Result<()> {
        if id == self.down {
            if !self.down_ok {
                return Err(invalid("XHTTP download closed without status"));
            }
            self.eof = true;
        } else if self.up == Some(id) {
            if !self.up_ok || (self.config.mode() == Mode::Split && !self.finished && !self.down_ok)
            {
                return Err(invalid("XHTTP upload ended prematurely"));
            }
            if self.config.mode() == Mode::Split {
                // The peer can finish its POST response before the final GET
                // bytes arrive. Stop new uploads but drain that independent GET.
                self.post_complete = true;
                self.finished = true;
            } else {
                self.up = None;
            }
        }
        Ok(())
    }

    fn poll(&mut self) -> io::Result<bool> {
        let progress = self.h2.poll_available(8)?;
        while let Some(event) = self.h2.next_event() {
            match event {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } => {
                    let status = headers
                        .iter()
                        .find(|h| h.name.as_str() == ":status")
                        .and_then(|f| f.value.to_str().ok())
                        .ok_or_else(|| invalid("Missing XHTTP status"))?;
                    if status.len() == 3
                        && status.starts_with('1')
                        && status != "101"
                        && status.bytes().all(|c| c.is_ascii_digit())
                        && !end_stream
                    {
                        continue;
                    }
                    if status != "200" {
                        return Err(invalid("HTTP/2 tunnel requires HTTP 200"));
                    }
                    if matches!(*self.config, H2Config::Grpc(_)) {
                        grpc::validate_headers(&headers, true, end_stream)?;
                    } else if headers.iter().any(|h| {
                        h.name.as_str() == "content-encoding" && h.value.as_bytes() != b"identity"
                    }) {
                        return Err(invalid("Unexpected HTTP/2 tunnel content encoding"));
                    }
                    if stream_id == self.down {
                        self.down_ok = true;
                    } else if Some(stream_id) == self.up {
                        self.up_ok = true;
                    } else {
                        return Err(invalid("Unknown XHTTP response stream"));
                    }
                    if end_stream {
                        self.end(stream_id)?;
                    }
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    if end_stream && matches!(*self.config, H2Config::Grpc(_)) {
                        return Err(invalid("Missing gRPC trailers"));
                    }
                    if stream_id == self.down && self.down_ok {
                        if self.first.len() + self.overflow.len() + data.len() > 65535 {
                            return Err(invalid("XHTTP receive window exceeded"));
                        }
                        // Keep the common single frame by ownership. Coalesce bursts
                        // so tiny DATA frames cannot pin thousands of backing buffers.
                        if self.first.is_empty() && self.overflow.is_empty() {
                            self.first = data;
                        } else {
                            self.overflow.extend(data.iter().copied());
                        }
                    } else if Some(stream_id) == self.up && self.up_ok {
                        // stream-up may send periodic response padding on the POST.
                        self.h2.release_data(stream_id, data.len());
                    } else {
                        return Err(invalid("Unexpected XHTTP response data"));
                    }
                    if end_stream {
                        self.end(stream_id)?;
                    }
                }
                Event::Trailers { stream_id, headers } => {
                    if matches!(*self.config, H2Config::Grpc(_)) {
                        if stream_id != self.down || self.eof {
                            return Err(invalid("Unexpected gRPC trailers"));
                        }
                        grpc::validate_headers(&headers, false, true)?;
                    }
                    self.end(stream_id)?;
                }
                // RFC 9113 §8.1 allows a server to stop an unfinished request
                // after a complete response. Preserve any unread response DATA.
                Event::Rst {
                    stream_id,
                    error_code: ErrorCode::NoError,
                } if self.up == Some(stream_id)
                    && ((stream_id == self.down && self.eof) || self.post_complete) =>
                {
                    self.finished = true;
                    self.up = None;
                }
                Event::Rst { error_code, .. } | Event::StreamError { error_code, .. } => {
                    return Err(invalid(format!("HTTP/2 stream reset ({error_code:?})")));
                }
                Event::GoAway {
                    last_stream_id,
                    error_code,
                    ..
                } if error_code != ErrorCode::NoError
                    || last_stream_id < self.up.unwrap_or(self.down) =>
                {
                    return Err(invalid("XHTTP session rejected by peer"));
                }
                _ => {}
            }
        }
        if self.h2.is_closed()
            && (!self.eof || self.up.is_some() && self.config.mode() == Mode::Packet)
        {
            return Err(invalid("Truncated XHTTP session"));
        }
        Ok(progress)
    }

    fn wait(&mut self, deadline: Instant) -> io::Result<()> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/2 stream stalled",
            ));
        }
        self.poll().map(|_| ())
    }

    fn drain_upload(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + self.write_budget;
        self.h2.flush()?;
        // flush() alone can leave the tail queued behind a zero send window.
        while !self.h2.is_idle() {
            self.wait(deadline)?;
        }
        Ok(())
    }

    fn send(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.finished || self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let deadline = Instant::now() + self.write_budget;
        let packet = self.config.mode() == Mode::Packet;
        let mut n = buf.len().min(CHUNK);
        if packet && let H2Config::Xhttp(config) = self.config.as_ref() {
            n = buf.len().min(config.max_post).min(2 * CHUNK);
            if let Some(previous) = self.last_post {
                let delay = config.interval.saturating_sub(previous.elapsed());
                if delay >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                if !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
            self.open_post(n)?;
            self.last_post = Some(Instant::now());
        }
        let id = self.up.ok_or(io::ErrorKind::BrokenPipe)?;
        let bytes = match self.config.as_ref() {
            H2Config::Grpc(_) => grpc::encode(&buf[..n])?,
            H2Config::Xhttp(_) | H2Config::Http(_) => Bytes::from(&buf[..n]),
        };
        loop {
            match self.h2.send_data(id, bytes.clone(), packet) {
                Ok(_) => break,
                Err(e) if e.kind == ErrorKind::Overflow => self.wait(deadline)?,
                Err(e) => return Err(e.into()),
            }
        }
        self.h2.flush()?;
        if packet {
            // Never replay a POST after an ambiguous write or a missing ACK.
            while self.up.is_some() {
                self.wait(deadline)?;
            }
            self.sequence = self
                .sequence
                .checked_add(1)
                .ok_or_else(|| invalid("XHTTP sequence exhausted"))?;
        }
        Ok(n)
    }
}

impl Read for H2Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let session = self.state.get_mut();
        if session.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let result = if let (Some(decoder), H2Config::Grpc(g)) =
            (&mut self.decoder, session.config.as_ref())
        {
            let multi = g.multi;
            decoder.read(session, buf, multi)
        } else {
            session.read(buf)
        };
        if let Err(e) = &result
            && !matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )
        {
            session.failed = true;
        }
        result
    }
}

impl Read for Session {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let state = self;
        // An exhausted work budget can leave complete frames in the codec.
        // Only an idle poll permits the UDP worker to sleep on socket readiness.
        for _ in 0..8 {
            if !state.first.is_empty() || !state.overflow.is_empty() || state.eof {
                break;
            }
            if !state.poll()? {
                return Err(io::ErrorKind::WouldBlock.into());
            }
        }
        let n = if !state.first.is_empty() {
            let n = buf.len().min(state.first.len());
            buf[..n].copy_from_slice(&state.first[..n]);
            state.first = if n == state.first.len() {
                Bytes::new()
            } else {
                state.first.slice_from(n)
            };
            n
        } else if !state.overflow.is_empty() || state.eof {
            state.overflow.read(buf)?
        } else {
            return Err(crate::common::stream::yield_read());
        };
        state.h2.release_data(state.down, n);
        Ok(n)
    }
}

impl Write for H2Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let session = self.state.get_mut();
        let result = session.send(buf);
        if result.is_err() && !session.finished {
            // The peer may already have received a partial POST or gRPC message.
            session.failed = true;
        }
        result
    }
    fn flush(&mut self) -> io::Result<()> {
        let session = self.state.get_mut();
        if session.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let result = session.drain_upload();
        if result.is_err() {
            session.failed = true;
        }
        result
    }
}

impl SyncStream for H2Stream {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.io.0.lock().poll_source()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Write {
            let mut state = self.state.lock();
            if state.failed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if !state.finished {
                state.finished = true;
                if let Some(id) = state.up {
                    state.failed = true;
                    state.h2.send_data(id, Bytes::new(), true)?;
                    state.drain_upload()?;
                    state.failed = false;
                }
            }
            return Ok(());
        }
        self.io.0.lock().shutdown(how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.io.0.lock().peer_addr()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.io.0.lock().set_read_timeout(timeout)
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        let budget = timeout.unwrap_or(IO_BUDGET).min(IO_BUDGET);
        self.state.lock().write_budget = budget;
        self.io.0.lock().set_write_timeout(Some(budget))
    }
}
