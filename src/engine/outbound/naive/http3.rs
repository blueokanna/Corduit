//! RFC 9114 §4.4 ordinary CONNECT. Padding records are independent of DATA
//! frame boundaries. UDP, when configured, uses the same stream through UoT.
use super::{NaiveOutbound, negotiated_padding, padding, protocol_error};
use crate::common::cancel::CancellationToken;
use crate::common::stream::{BoxStream, SyncStream, handshake::left};
use crate::engine::error::{Error, Result};
use crate::engine::outbound::{TargetAddr, h3, http, tcp};
use crate::protocol::quic::{ClientConfig, QuicSendStream};
use bytes::Buf;
use courierust::courierust_bytes::BytesMut;
use courierust::courierust_quic::varint;
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::time::{Duration, Instant};

pub(super) struct Endpoint {
    identity: String,
    #[cfg(test)]
    pub(super) fixture_root: Option<&'static [u8]>,
}

impl Endpoint {
    pub(super) fn new(identity: &str) -> Self {
        Self {
            identity: identity.to_owned(),
            #[cfg(test)]
            fixture_root: None,
        }
    }

    pub(super) fn connect(
        &self,
        proxy: &NaiveOutbound,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<h3::Session> {
        let addresses = crate::common::socket::resolve_host(&proxy.server, proxy.port, left(end)?)?;
        let mut error = Error::network("No NaiveProxy HTTP/3 address");
        for (index, addr) in addresses.iter().enumerate() {
            if let Some(token) = cancel {
                tcp::check_cancelled(token)?;
            }
            let mut config = ClientConfig::new(*addr, self.identity.clone());
            config.initial_max_data = 1024 * 1024;
            config.initial_max_stream_data = 512 * 1024;
            config.idle_timeout = Duration::from_secs(120);
            #[cfg(test)]
            {
                config.fixture_root = self.fixture_root;
            }
            let share = left(end)? / (addresses.len() - index) as u32;
            let result = h3::Session::connect(
                config,
                false,
                end.min(Instant::now() + share),
                cancel,
                &proxy.pins,
            );
            if let Some(token) = cancel {
                tcp::check_cancelled(token)?;
            }
            match result {
                Ok(session) => return Ok(session),
                Err(e @ (Error::Tls { .. } | Error::Protocol { .. })) => return Err(e),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    pub(super) fn open(
        &self,
        proxy: &NaiveOutbound,
        target: &TargetAddr,
        end: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<BoxStream> {
        let authority = http::http_authority(target)?;
        let mut session = self.connect(proxy, end, cancel)?;
        let block = headers(proxy, &authority, session.settings().field_limit)?;
        let result = session.request(&block, end, response);
        // A cancelled dedicated QUIC connection wakes the same read as a
        // transport failure. Preserve the caller's reason through CONNECT.
        if let Some(token) = cancel {
            tcp::check_cancelled(token)?;
        }
        let (send, input, padding) = result?;
        left(end)?;
        Ok(Box::new(Tunnel {
            session,
            send,
            input,
            padding,
            body: Body::default(),
            outgoing: BytesMut::new(),
            read_timeout: Cell::new(None),
            write_timeout: Cell::new(None),
            eof: false,
            finished: false,
            failed: false,
        }))
    }
}

fn headers(proxy: &NaiveOutbound, authority: &str, limit: u64) -> Result<Vec<u8>> {
    let fields = proxy.connect_fields(authority)?;
    let fields: Vec<_> = fields
        .iter()
        .map(|h| (h.name.as_str(), h.value.as_bytes()))
        .collect();
    let size: usize = fields.iter().map(|(k, v)| k.len() + v.len() + 32).sum();
    if size as u64 > limit {
        return Err(Error::protocol(
            "NaiveProxy CONNECT exceeds peer field limit",
        ));
    }
    let block = h3::encode_sensitive(&fields, |name| !name.starts_with(':'));
    let mut bytes = Vec::with_capacity(9 + block.len());
    bytes.push(1);
    bytes.extend(varint::encode(block.len() as u64));
    bytes.extend(block);
    Ok(bytes)
}

fn response(block: &[u8]) -> Result<Option<padding::Padding>> {
    let fields = h3::decode_fields(block)?;
    let status = h3::response_status(&fields)?;
    let mut reply = None;
    let mut legacy = false;
    for (name, value) in &fields[1..] {
        if !h3::valid_connect_field(name, value)
            && !(status >= 300
                && name == "content-length"
                && !value.is_empty()
                && value.iter().all(u8::is_ascii_digit))
        {
            return Err(Error::protocol("Invalid NaiveProxy HTTP/3 response field"));
        }
        match name.as_str() {
            "padding" => legacy = true,
            "padding-type-reply" if reply.is_none() => {
                reply = Some(
                    std::str::from_utf8(value)
                        .map_err(|_| Error::protocol("Invalid padding-type-reply"))?,
                );
            }
            "padding-type-reply" => return Err(Error::protocol("Duplicate padding-type-reply")),
            _ => {}
        }
    }
    match status {
        100..=199 => Ok(None),
        200..=299 => negotiated_padding(reply, legacy)
            .map(Some)
            .map_err(|e| Error::protocol(e.to_string())),
        _ => Err(http::connect_failure(
            status,
            format!("NaiveProxy HTTP/3 CONNECT refused with status {status}"),
        )),
    }
}

#[derive(Default)]
struct Body {
    remaining: u64,
    skip: bool,
}

impl Body {
    /// Parse only the frame header. Never allocate the advertised DATA length.
    fn start(&mut self, buf: &mut bytes::BytesMut) -> io::Result<bool> {
        let Ok((kind, a)) = varint::decode(buf) else {
            return Ok(false);
        };
        let Ok((len, b)) = varint::decode(&buf[a..]) else {
            return Ok(false);
        };
        if matches!(kind, 1..=9 | 13) {
            return Err(protocol_error("Invalid HTTP/3 frame after CONNECT"));
        }
        self.remaining = len;
        self.skip = kind != 0;
        buf.advance(a + b);
        Ok(true)
    }

    fn take(&mut self, available: usize) -> usize {
        let n = self.remaining.min(available as u64);
        self.remaining -= n;
        n as usize
    }
}

struct Tunnel {
    session: h3::Session,
    send: QuicSendStream,
    input: h3::Incoming,
    padding: padding::Padding,
    body: Body,
    outgoing: BytesMut,
    read_timeout: Cell<Option<Duration>>,
    write_timeout: Cell<Option<Duration>>,
    eof: bool,
    finished: bool,
    failed: bool,
}

fn deadline(timeout: &Cell<Option<Duration>>) -> Option<Instant> {
    timeout.get().and_then(|d| Instant::now().checked_add(d))
}

impl Read for Tunnel {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.eof {
            return Ok(0);
        }
        self.read_body(dst).inspect_err(|e| {
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            ) {
                self.fail();
            }
        })
    }
}

impl Tunnel {
    fn fail(&mut self) {
        self.failed = true;
        self.session.connection.close();
    }

    fn read_body(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let end = deadline(&self.read_timeout);
        loop {
            if self.body.remaining == 0 && self.body.start(&mut self.input.buf)? {
                continue;
            }
            if self.body.remaining != 0 && !self.input.buf.is_empty() {
                let available = self.body.remaining.min(self.input.buf.len() as u64) as usize;
                let (consumed, written) = if self.body.skip {
                    (available, 0)
                } else {
                    self.padding.receive_into(&self.input.buf[..available], dst)
                };
                self.input.buf.advance(self.body.take(consumed));
                if written != 0 {
                    return Ok(written);
                }
                continue;
            }
            if end.is_some_and(|t| Instant::now() >= t) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let progress = self.session.control().map_err(io::Error::other)?;
            let direct =
                self.body.remaining != 0 && !self.body.skip && self.padding.receives_plain_data();
            let read = if direct {
                let n = self.body.remaining.min(dst.len() as u64) as usize;
                self.input.stream.try_read(&mut dst[..n])?
            } else {
                self.input.stream.try_read_buf(&mut self.input.buf, 8192)?
            };
            match read {
                Some(0) => {
                    if self.body.remaining != 0 || !self.input.buf.is_empty() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.padding.finish_read()?;
                    self.eof = true;
                    return Ok(0);
                }
                Some(n) if direct => {
                    self.body.take(n);
                    return Ok(n);
                }
                Some(_) => continue,
                None if !progress => {
                    let wait = end.map_or(Duration::from_secs(1), |e| {
                        e.saturating_duration_since(Instant::now())
                    });
                    self.session.connection.input_ready().wait(wait);
                }
                None => {}
            }
        }
    }
}

impl Write for Tunnel {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        if self.finished || self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let end = deadline(&self.write_timeout);
        // A two-byte QUIC integer accommodates an encoded payload up to 16383.
        self.outgoing.clear();
        self.outgoing
            .reserve(3 + self.padding.capacity(src.len(), 16383));
        self.outgoing.extend_from_slice(&[0; 3]);
        let consumed = self.padding.encode(src, 16383, &mut self.outgoing)?;
        let length = (self.outgoing.len() - 3) as u16;
        self.outgoing[1..3].copy_from_slice(&(length | 0x4000).to_be_bytes());
        let mut wire = self.outgoing.as_slice();
        while !wire.is_empty() {
            match self.send.write_until(wire, end) {
                Ok(n) if n > 0 => wire = &wire[n..],
                result => {
                    // Padding state advanced. Retrying even a partial frame would corrupt the stream.
                    self.fail();
                    return Err(result
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::WriteZero.into()));
                }
            }
        }
        Ok(consumed)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.send.flush_until(deadline(&self.write_timeout))
    }
}

impl SyncStream for Tunnel {
    fn finish_write(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if !self.finished {
            self.padding.finish_write()?;
            self.send.finish()?;
            self.finished = true;
        }
        Ok(())
    }
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        if how == Shutdown::Both {
            self.session.connection.close();
        }
        Ok(())
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout.set(timeout);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeout.set(timeout);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_quic_handshake_respects_deadline_and_cancellation() {
        use crate::engine::outbound::RelayEntry;
        use std::net::UdpSocket;
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut config = super::super::tests::config(server.local_addr().unwrap());
        config.options.insert("quic".into(), true.into());
        let proxy = NaiveOutbound::new(config).unwrap();
        let target = TargetAddr::Domain("origin.invalid".into(), 443);
        let cancel = CancellationToken::new();
        let signal = cancel.clone();
        let worker = std::thread::spawn(move || {
            let error = proxy
                .dial_entry(&signal, &target, Instant::now() + Duration::from_secs(10))
                .err()
                .unwrap();
            assert!(error.to_string().contains("cancelled"), "{error}");
            (proxy, target)
        });
        server.recv_from(&mut [0; 2048]).unwrap();
        let start = Instant::now();
        cancel.cancel();
        let (proxy, target) = worker.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        let start = Instant::now();
        let wait = Duration::from_millis(150);
        let error = proxy.open_tunnel(&target, wait).err().unwrap();
        assert!(
            matches!(error, Error::Network { .. } | Error::Io(_)),
            "{error}"
        );
        assert!(start.elapsed() >= Duration::from_millis(100));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn connect_requires_ordinary_pseudo_headers_and_valid_padding() {
        let mut config = super::super::tests::config("127.0.0.1:443".parse().unwrap());
        config.options.insert("quic".into(), true.into());
        let proxy = NaiveOutbound::new(config).unwrap();
        assert!(headers(&proxy, "node.test:80", 32).is_err());
        let encoded = headers(&proxy, "node.test:80", 65536).unwrap();
        let mut wire = bytes::BytesMut::from(encoded.as_slice());
        let (kind, block) = h3::frame(&mut wire, 65536).unwrap().unwrap();
        assert_eq!(kind, 1);
        assert!(wire.is_empty());
        let fields = h3::decode_fields(&block).unwrap();
        assert_eq!(
            &fields[..2],
            &[
                (":method".into(), b"CONNECT".to_vec()),
                (":authority".into(), b"node.test:80".to_vec())
            ]
        );
        assert!(fields[2..].iter().all(|(name, _)| !name.starts_with(':')));
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "proxy-authorization" && v == b"Basic dTpw")
        );
        let check = |f: &[(&str, &str)]| response(&h3::encode_fields(f));
        assert!(check(&[(":status", "103")]).unwrap().is_none());
        let ok = (":status", "200");
        let pad = ("padding-type-reply", "1");
        assert!(!check(&[ok, pad]).unwrap().unwrap().receives_plain_data());
        assert!(
            check(&[ok, ("padding", "x"), ("padding-type-reply", "0")])
                .unwrap()
                .unwrap()
                .receives_plain_data()
        );
        assert!(matches!(
            check(&[(":status", "407")]),
            Err(Error::Auth { .. })
        ));
        for bad in [
            &[ok, pad, pad][..],
            &[ok, ("padding-type-reply", "2")],
            &[ok, ("connection", "close")],
            &[ok, ok],
            &[ok, ("content-length", "42")],
        ] {
            assert!(check(bad).is_err());
        }
    }

    #[test]
    fn data_headers_are_incremental_and_extension_bodies_are_skipped() {
        let mut body = Body::default();
        let mut buf = bytes::BytesMut::new();
        for byte in [0, 0x80, 1, 0] {
            buf.extend_from_slice(&[byte]);
            assert!(!body.start(&mut buf).unwrap());
        }
        buf.extend_from_slice(&[1, 0x21, 2, 1, 0]);
        assert!(body.start(&mut buf).unwrap());
        assert!(!body.skip);
        assert_eq!(body.take(65536), 65536);
        assert_eq!(body.take(12), 1);
        assert!(body.start(&mut buf).unwrap());
        assert!(body.skip);
        assert_eq!(body.take(8), 2);
        assert!(body.start(&mut buf).is_err());
    }
}
