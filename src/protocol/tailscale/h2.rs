//! Minimal HTTP/2 client over the ts2021 Noise transport.
//!
//! Tailscale's control plane speaks HTTP/2 with prior knowledge inside the
//! Noise tunnel (`PRI > * HTTP/2.0`). Only the small subset used by the
//! control client is exposed: open a request stream, stream response bodies,
//! and observe resets/GOAWAY.

use super::noise::{NoiseReader, NoiseWriter};
use crate::protocol::ProtocolError;
use courierust::courierust_bytes::Bytes;
use courierust::courierust_error::{Error, Result as IoResult};
use courierust::courierust_h2::connection::{Config, Connection, Event};
use courierust::courierust_h2::priority::Priority;
use courierust::courierust_h2::settings::Settings;
use courierust::courierust_hpack::{HeaderField, HeaderList};
use courierust::courierust_http::header::{HeaderName, HeaderValue};
use courierust::courierust_io::Read as CRead;

const EARLY_NOISE_MAGIC: [u8; 5] = [0xff, 0xff, 0xff, b'T', b'S'];
const EARLY_NOISE_MAX: usize = 10 << 20;

/// Events surfaced to the control plane.
#[derive(Debug, Clone)]
pub enum H2Event {
    Headers {
        stream_id: u32,
        status: Option<u16>,
        end_stream: bool,
    },
    Data {
        stream_id: u32,
        data: Vec<u8>,
        end_stream: bool,
    },
    Reset {
        stream_id: u32,
    },
    GoAway,
}

/// Reader wrapper that consumes the optional ts2021 early-payload header
/// (`\xff\xff\xffTS` + big-endian length + JSON) sent by Headscale and the
/// official control server before the HTTP/2 server preface. When the magic
/// is absent the first nine bytes belong to HTTP/2 and are replayed intact.
struct EarlyNoiseReader {
    inner: NoiseReader,
    header: [u8; 9],
    header_len: usize,
    skip_remaining: usize,
    skipping: bool,
    done: bool,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl EarlyNoiseReader {
    fn new(inner: NoiseReader) -> Self {
        Self {
            inner,
            header: [0u8; 9],
            header_len: 0,
            skip_remaining: 0,
            skipping: false,
            done: false,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }
}

impl CRead for EarlyNoiseReader {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.pending.is_empty() {
                let available = &self.pending[self.pending_pos..];
                let n = available.len().min(buf.len());
                buf[..n].copy_from_slice(&available[..n]);
                self.pending_pos += n;
                if self.pending_pos == self.pending.len() {
                    self.pending.clear();
                    self.pending_pos = 0;
                }
                return Ok(n);
            }
            if self.done {
                return self.inner.read(buf);
            }
            if self.skipping {
                let mut scratch = [0u8; 4096];
                let want = self.skip_remaining.min(scratch.len());
                match self.inner.read(&mut scratch[..want]) {
                    Ok(0) => return Err(Error::eof()),
                    Ok(n) => {
                        self.skip_remaining -= n;
                        if self.skip_remaining == 0 {
                            self.skipping = false;
                            self.done = true;
                        }
                    }
                    Err(error) => return Err(error),
                }
                continue;
            }
            while self.header_len < self.header.len() {
                let want = self.header.len() - self.header_len;
                match self
                    .inner
                    .read(&mut self.header[self.header_len..self.header_len + want])
                {
                    Ok(0) => return Err(Error::eof()),
                    Ok(n) => self.header_len += n,
                    Err(error) => return Err(error),
                }
            }
            if self.header[..5] == EARLY_NOISE_MAGIC {
                let len = u32::from_be_bytes([
                    self.header[5],
                    self.header[6],
                    self.header[7],
                    self.header[8],
                ]) as usize;
                if len > EARLY_NOISE_MAX {
                    return Err(Error::protocol("Tailscale early payload too large"));
                }
                if len == 0 {
                    self.done = true;
                } else {
                    self.skipping = true;
                    self.skip_remaining = len;
                }
                continue;
            }
            self.done = true;
            self.pending = self.header.to_vec();
            self.pending_pos = 0;
        }
    }
}

/// An HTTP/2 connection running over a Noise transport.
pub struct H2Client {
    conn: Connection<EarlyNoiseReader, NoiseWriter>,
    next_stream: u32,
    goaway: bool,
    scheme: String,
}

fn protocol_error(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::Network(format!("tailscale h2: {e}"))
}

impl H2Client {
    pub fn new(
        reader: NoiseReader,
        writer: NoiseWriter,
        scheme: &str,
    ) -> Result<Self, ProtocolError> {
        reader.set_poll_timeout(std::time::Duration::from_millis(5));
        // Clients MUST NOT advertise ENABLE_PUSH=1 (RFC 9113 §6.5.2).
        let local = Settings {
            enable_push: 0,
            initial_window_size: 256 * 1024,
            ..Settings::default()
        };
        let config = Config {
            client: true,
            local_settings: local,
            auto_release_credit: true,
            ..Config::default()
        };
        let mut conn = Connection::new(EarlyNoiseReader::new(reader), writer, config);
        // The connection preface and client SETTINGS must be the first bytes
        // on the wire, before any HEADERS queued by a request. `flush` queues
        // SETTINGS alongside pending frames, so emit them while empty.
        conn.flush().map_err(protocol_error)?;
        Ok(Self {
            conn,
            next_stream: 1,
            goaway: false,
            scheme: scheme.to_string(),
        })
    }

    /// Queue and send a request. `end_stream` closes the request body; pass
    /// false for a long-lived streaming request (such as `/machine/map`).
    pub fn send_request(
        &mut self,
        method: &str,
        authority: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        end_stream: bool,
    ) -> Result<u32, ProtocolError> {
        if self.goaway {
            return Err(ProtocolError::Network(
                "tailscale control connection is closing".into(),
            ));
        }
        let header_name = |name: &str| -> Result<HeaderName, ProtocolError> {
            match name {
                ":method" => Ok(HeaderName::from_lowercase(":method")),
                ":scheme" => Ok(HeaderName::from_lowercase(":scheme")),
                ":path" => Ok(HeaderName::from_lowercase(":path")),
                ":authority" => Ok(HeaderName::from_lowercase(":authority")),
                name if name.starts_with(':') => Err(ProtocolError::Protocol(format!(
                    "unsupported HTTP/2 pseudo-header {name}"
                ))),
                name => HeaderName::from_bytes(name.as_bytes()).map_err(protocol_error),
            }
        };
        let header_value = |value: &str| -> Result<HeaderValue, ProtocolError> {
            HeaderValue::from_bytes(value.as_bytes()).map_err(protocol_error)
        };
        let mut fields: HeaderList = Vec::with_capacity(8 + headers.len());
        fields.push(HeaderField::new(
            header_name(":method")?,
            header_value(method)?,
        ));
        fields.push(HeaderField::new(
            header_name(":scheme")?,
            header_value(&self.scheme)?,
        ));
        fields.push(HeaderField::new(header_name(":path")?, header_value(path)?));
        fields.push(HeaderField::new(
            header_name(":authority")?,
            header_value(authority)?,
        ));
        if !body.is_empty() || method == "POST" {
            fields.push(HeaderField::new(
                HeaderName::from_static("content-type"),
                HeaderValue::from_static("application/json"),
            ));
            fields.push(HeaderField::new(
                HeaderName::from_static("content-length"),
                header_value(&body.len().to_string())?,
            ));
        }
        for (name, value) in headers {
            fields.push(HeaderField::new(header_name(name)?, header_value(value)?));
        }
        let stream_id = self
            .conn
            .open_request(Priority::default())
            .map_err(protocol_error)?;
        let has_body = !body.is_empty();
        self.conn
            .send_headers(stream_id, &fields, !has_body && end_stream)
            .map_err(protocol_error)?;
        if has_body {
            self.conn
                .send_data(stream_id, Bytes::from(body.to_vec()), end_stream)
                .map_err(protocol_error)?;
        }
        self.next_stream = self.next_stream.max(stream_id + 2);
        self.conn.flush().map_err(protocol_error)?;
        Ok(stream_id)
    }

    /// Poll the connection once. Returns true when any frame/byte moved.
    pub fn poll(&mut self) -> Result<bool, ProtocolError> {
        let progress = match self.conn.poll_available(64) {
            Ok(progress) => progress,
            Err(e) if matches!(e.kind, courierust::courierust_error::ErrorKind::Timeout) => false,
            Err(e) => return Err(protocol_error(e)),
        };
        Ok(progress)
    }

    /// Flush any queued outbound frames.
    pub fn flush(&mut self) -> Result<(), ProtocolError> {
        self.conn.flush().map_err(protocol_error)
    }

    /// Whether the peer sent GOAWAY or the session closed.
    pub fn is_closed(&self) -> bool {
        self.conn.is_closed() || self.conn.is_shutting_down()
    }

    /// Drain pending application events.
    pub fn drain_events(&mut self) -> Vec<H2Event> {
        let mut out = Vec::new();
        while let Some(event) = self.conn.next_event() {
            match event {
                Event::Headers {
                    stream_id,
                    headers,
                    end_stream,
                    ..
                } => {
                    let status = headers
                        .iter()
                        .find(|f| f.name.as_str() == ":status")
                        .and_then(|f| f.value.to_str().ok())
                        .and_then(|s| s.parse::<u16>().ok());
                    out.push(H2Event::Headers {
                        stream_id,
                        status,
                        end_stream,
                    });
                }
                Event::Data {
                    stream_id,
                    data,
                    end_stream,
                } => out.push(H2Event::Data {
                    stream_id,
                    data: data.to_vec(),
                    end_stream,
                }),
                Event::Rst { stream_id, .. } | Event::StreamError { stream_id, .. } => {
                    out.push(H2Event::Reset { stream_id });
                }
                Event::GoAway { .. } => {
                    self.goaway = true;
                    out.push(H2Event::GoAway);
                }
                _ => {}
            }
        }
        out
    }

    /// Send GOAWAY and close the underlying transport.
    pub fn close(&mut self) {
        self.conn.send_goaway(
            courierust::courierust_h2::error::ErrorCode::NoError,
            b"client shutdown",
        );
        let _ = self.conn.flush();
    }
}
