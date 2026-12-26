//! One verified HTTP/2 connection per KIP session. A pull stays open while
//! sequenced POSTs run on separate streams. Polling either direction drives
//! both, including window updates, without a dedicated download thread.
use super::*;
use crate::common::stream::handshake::interrupt_shared;
use crate::engine::outbound::transport::h2::Io;
use courierust::{
    courierust_bytes::Bytes,
    courierust_h2::{
        connection::{Config, Connection, Event},
        settings::Settings,
    },
    courierust_hpack::{HeaderField, HeaderList},
    courierust_http::{HeaderName, HeaderValue},
};
use std::collections::VecDeque;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

// The connection starts with 65,535 bytes. courierust batches connection
// updates at 32 KiB. Even with a stalled GET and 32 KiB - 1 bytes waiting
// for an update, a full command reply must still fit in the shared window.
const PULL_WINDOW: usize = 65535 - ((32 << 10) - 1) - http::MAX_REPLY;

#[derive(Default)]
struct Reply {
    id: u32,
    status: Option<u16>,
    done: bool,
}

impl Reply {
    fn headers(&mut self, fields: &HeaderList, end: bool) -> io::Result<()> {
        if self.status.is_some() || self.done {
            return Err(invalid());
        }
        let mut status = None;
        for h in fields {
            match h.name.as_str() {
                ":status" if status.is_none() => {
                    let value = h.value.to_str().map_err(|_| invalid())?;
                    if value.len() != 3 || !value.bytes().all(|c| c.is_ascii_digit()) {
                        return Err(invalid());
                    }
                    status = Some(value.parse::<u16>().map_err(|_| invalid())?);
                }
                "content-encoding" if !h.value.as_bytes().eq_ignore_ascii_case(b"identity") => {
                    return Err(invalid());
                }
                "x-sudoku-stream-eof" | ":status" => return Err(invalid()),
                _ => (),
            }
        }
        match status.ok_or_else(invalid)? {
            101 => return Err(invalid()),
            100..=199 if !end => return Ok(()),
            n @ 200..=599 => self.status = Some(n),
            _ => return Err(invalid()),
        }
        self.done = end;
        Ok(())
    }
}

pub(super) struct Channel {
    socket: SharedTcpStream,
    wire: Connection<Io, Io>,
    command: Reply,
    reply: Zeroizing<Vec<u8>>,
    pull: Reply,
    bytes: VecDeque<u8>,
    lines: Option<pull::Lines>,
    eof: bool,
    renew_at: Option<Instant>,
    credit: usize,
}

impl Channel {
    pub fn new(
        socket: SharedTcpStream,
        io: BoxStream,
        poll: bool,
        end: Instant,
    ) -> io::Result<Self> {
        let io = Io::new(io);
        let mut wire = Connection::new(
            io.clone(),
            io,
            Config {
                local_settings: Settings {
                    enable_push: 0,
                    max_header_list_size: 16 << 10,
                    initial_window_size: PULL_WINDOW as u32,
                    ..Settings::default()
                },
                auto_release_credit: false,
                max_send_buffer: STREAM_BATCH,
                ..Config::default()
            },
        );
        wire.flush()?;
        let mut channel = Self {
            socket,
            wire,
            command: Reply::default(),
            reply: Zeroizing::default(),
            pull: Reply::default(),
            bytes: VecDeque::new(),
            lines: poll.then(pull::Lines::default),
            eof: false,
            renew_at: None,
            credit: 0,
        };
        while !channel.wire.peer_settings_received() {
            channel.poll(Some(end))?;
        }
        if channel.wire.peer_settings().max_concurrent_streams < 2 {
            return Err(invalid());
        }
        Ok(channel)
    }

    fn request(
        &mut self,
        client: &Client,
        path: &str,
        post: Option<(&str, &[u8])>,
    ) -> io::Result<Reply> {
        let mut fields = Vec::with_capacity(9);
        let mut add = |key: &'static str, value: &str| -> io::Result<()> {
            let name = HeaderName::from_lowercase(key);
            let value = HeaderValue::from_bytes(value.as_bytes())?;
            fields.push(if key == ":path" {
                HeaderField::new_never_indexed(name, value)
            } else {
                HeaderField::new(name, value)
            });
            Ok(())
        };
        add(":method", if post.is_some() { "POST" } else { "GET" })?;
        add(":scheme", "https")?;
        add(":authority", &client.authority)?;
        add(":path", path)?;
        add(
            "x-sudoku-tunnel",
            if client.poll { "poll" } else { "stream" },
        )?;
        add("accept-encoding", "identity")?;
        add("cache-control", "no-store")?;
        let mut body = &[][..];
        if let Some((mime, bytes)) = post {
            add("content-type", mime)?;
            add("content-length", &bytes.len().to_string())?;
            body = bytes;
        }
        let id = self.wire.open_request(Default::default())?;
        self.wire.send_headers(id, &fields, body.is_empty())?;
        if !body.is_empty() {
            self.wire.send_data(id, Bytes::from(body), true)?;
        }
        self.wire.flush()?;
        Ok(Reply {
            id,
            ..Reply::default()
        })
    }

    pub fn authorize(&mut self, client: &Client, end: Instant) -> io::Result<Zeroizing<Vec<u8>>> {
        self.command = self.request(client, &format!("{}/session", client.prefix), None)?;
        self.ack(end)?;
        Ok(std::mem::take(&mut self.reply))
    }

    fn open_pull(&mut self, client: &Client) -> io::Result<()> {
        // A POST may renew the GET before the next application read. Never
        // concatenate an unterminated Base64 line with the next response.
        if let Some(lines) = &self.lines {
            lines.finish()?;
        }
        client.check_network()?;
        self.pull = self.request(client, &client.pull_path(), None)?;
        self.renew_at = None;
        self.credit = 0;
        Ok(())
    }

    pub fn start(
        &mut self,
        client: &Client,
        cancel: &CancellationToken,
        end: Instant,
    ) -> io::Result<()> {
        let _guard = interrupt_shared(self.socket.clone(), end, cancel)?;
        self.open_pull(client)?;
        while self.pull.status.is_none() {
            self.poll(Some(end))?;
        }
        client.check_network()
    }

    pub fn post(
        &mut self,
        client: &Client,
        path: &str,
        mime: &str,
        body: &[u8],
        cancel: &CancellationToken,
        end: Instant,
    ) -> io::Result<()> {
        self.command = Reply::default();
        let _guard = interrupt_shared(self.socket.clone(), end, cancel)?;
        self.socket.set_write_timeout(Some(left(end)?))?;
        if self.renew_at.is_some() && self.bytes.is_empty() {
            self.open_pull(client)?;
        }
        self.reply.clear();
        self.command = self.request(client, path, Some((mime, body)))?;
        self.ack(end)
    }

    fn ack(&mut self, end: Instant) -> io::Result<()> {
        while !self.command.done {
            self.poll(Some(end))?;
        }
        http::check_status(self.command.status.ok_or_else(invalid)?)
    }

    pub(super) fn retryable(&self) -> bool {
        self.command.done && self.command.status.is_some_and(http::retryable_status)
    }

    // Retain a full receive window above the high-water mark. Releasing
    // credit as the application drains the queue keeps a slow reader bounded.
    fn release(&mut self) {
        if self.bytes.len() <= pull::MAX_BUFFERED - PULL_WINDOW && self.credit != 0 {
            self.wire
                .release_data(self.pull.id, std::mem::take(&mut self.credit));
        }
    }

    fn poll(&mut self, end: Option<Instant>) -> io::Result<()> {
        let remaining = end.map(left).transpose()?;
        self.socket.set_read_timeout(remaining)?;
        self.socket
            .set_write_timeout(Some(remaining.unwrap_or(TIMEOUT).min(TIMEOUT)))?;
        self.wire.poll_available(8)?;
        while let Some(event) = self.wire.next_event() {
            match event {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } if stream_id == self.pull.id => {
                    self.pull.headers(&headers, end_stream)?;
                    if self.pull.status.is_some_and(|n| n != 200) {
                        return Err(invalid());
                    }
                }
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } if stream_id == self.command.id => {
                    self.command.headers(&headers, end_stream)?;
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } if stream_id == self.pull.id
                    && self.pull.status == Some(200)
                    && !self.pull.done =>
                {
                    if self.bytes.len() + data.len() > pull::MAX_BUFFERED {
                        return Err(invalid());
                    }
                    self.bytes.extend(data.iter().copied());
                    self.credit += data.len();
                    self.release();
                    self.pull.done = end_stream;
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } if stream_id == self.command.id
                    && self.command.status.is_some()
                    && !self.command.done =>
                {
                    if self.reply.len() + data.len() > http::MAX_REPLY {
                        return Err(invalid());
                    }
                    self.reply.extend_from_slice(&data);
                    self.wire.release_data(stream_id, data.len());
                    self.command.done = end_stream;
                }
                Event::Trailers { stream_id, headers }
                    if stream_id == self.pull.id
                        && self.pull.status == Some(200)
                        && !self.pull.done =>
                {
                    self.eof = pull_eof(&headers)?;
                    self.pull.done = true;
                }
                Event::Rst { stream_id, .. }
                    if stream_id == self.command.id && !self.command.done =>
                {
                    self.command.done = true;
                    self.command.status = Some(502);
                }
                Event::Headers { .. }
                | Event::Data { .. }
                | Event::Trailers { .. }
                | Event::StreamError { .. }
                | Event::Rst { .. }
                | Event::GoAway { .. } => return Err(invalid()),
                _ => (),
            }
        }
        if self.wire.is_closed() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if self.pull.done && !self.eof && self.renew_at.is_none() {
            self.renew_at = Some(Instant::now() + Duration::from_millis(25));
        }
        Ok(())
    }

    pub fn read(
        &mut self,
        client: &Client,
        dst: &mut [u8],
        end: Option<Instant>,
        cancel: &CancellationToken,
    ) -> io::Result<usize> {
        let mut hook = None;
        loop {
            http::cancelled(cancel)?;
            client.check_network()?;
            if let Some(lines) = &mut self.lines {
                let n = lines.take(dst);
                if n != 0 {
                    return Ok(n);
                }
                if !self.bytes.is_empty() {
                    let n = lines.feed(self.bytes.as_slices().0)?;
                    self.bytes.drain(..n);
                    self.release();
                    continue;
                }
                if self.pull.done {
                    lines.finish()?;
                }
            } else if !self.bytes.is_empty() {
                let n = self.bytes.read(dst)?;
                self.release();
                return Ok(n);
            }
            if self.eof {
                return Ok(0);
            }
            if hook.is_none() {
                let socket = self.socket.clone();
                hook = cancel.on_cancel_scoped(move || socket.interrupt());
                http::cancelled(cancel)?;
            }
            if let Some(at) = self.renew_at {
                let wait = at.saturating_duration_since(Instant::now());
                if !wait.is_zero()
                    && cancel.wait(wait.min(end.map(left).transpose()?.unwrap_or(wait)))
                {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                self.socket
                    .set_write_timeout(Some(end.map(left).transpose()?.unwrap_or(TIMEOUT)))?;
                self.open_pull(client)?;
            }
            self.poll(end)?;
        }
    }
}

fn pull_eof(fields: &HeaderList) -> io::Result<bool> {
    match fields.as_slice() {
        [] => Ok(false),
        [h] if h.name.as_str() == "x-sudoku-stream-eof" && h.value.as_bytes() == b"1" => Ok(true),
        _ => Err(invalid()),
    }
}
