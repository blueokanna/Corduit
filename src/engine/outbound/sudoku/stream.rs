//! HTTPMask HTTP/1.1 framing shared by the duplex request and session pulls.
use super::{
    BoxStream, Duration, Instant, Read, Shutdown, SocketAddr, SyncStream, Write, io, left,
};
use crate::common::stream::handshake::Handshake;
use courierust::{
    courierust_h1 as h1,
    courierust_http::{HeaderName, HeaderValue, StatusCode, Version},
};
use std::{
    cell::Cell,
    io::{BufRead, BufReader},
};

const MAX_HEAD: usize = 16 << 10;
const MAX_LINE: usize = 1024;

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid Sudoku HTTP stream framing",
    )
}

pub(super) struct ResponseHead {
    pub status: StatusCode,
    length: Option<usize>,
    pub close: bool,
    chunked: bool,
}

impl ResponseHead {
    /// Authorization and upload replies need an unambiguous end before
    /// returning a connection to the pool. A close alone can be a lost ACK.
    pub(super) fn read_reply(
        &self,
        mut reader: BufReader<BoxStream>,
        out: &mut Vec<u8>,
        limit: usize,
    ) -> io::Result<BufReader<BoxStream>> {
        if self.chunked {
            let mut chunks = HttpStream::chunked(reader, false);
            (&mut chunks).take(limit as u64 + 1).read_to_end(out)?;
            if out.len() > limit {
                return Err(invalid());
            }
            Ok(chunks.io)
        } else {
            let len = self.length.filter(|&n| n <= limit).ok_or_else(invalid)?;
            out.resize(len, 0);
            reader.read_exact(out)?;
            Ok(reader)
        }
    }
}

fn parse_head(head: &[u8]) -> io::Result<ResponseHead> {
    let mut lines = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or_else(invalid)?
        .split(|b| *b == b'\n');
    let first = lines.next().ok_or_else(invalid)?;
    let (status, version) = h1::parse_status_line(first).map_err(|_| invalid())?;
    if version != Version::HTTP_11 {
        return Err(invalid());
    }
    let mut chunked = false;
    let mut length = None;
    let mut close = false;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':').ok_or_else(invalid)?;
        let name = HeaderName::from_bytes(&line[..colon]).map_err(|_| invalid())?;
        let value = &line[colon + 1..];
        HeaderValue::from_bytes(value).map_err(|_| invalid())?;
        match name.as_str() {
            "transfer-encoding"
                if length.is_none()
                    && !chunked
                    && value.trim_ascii().eq_ignore_ascii_case(b"chunked") =>
            {
                chunked = true
            }
            "content-length" if !chunked && length.is_none() => {
                let digits = value.trim_ascii();
                if !digits.iter().all(u8::is_ascii_digit) {
                    return Err(invalid());
                }
                length = Some(
                    std::str::from_utf8(digits)
                        .map_err(|_| invalid())?
                        .parse()
                        .map_err(|_| invalid())?,
                );
            }
            "connection" => close |= !value.trim_ascii().eq_ignore_ascii_case(b"keep-alive"),
            "content-encoding" if value.trim_ascii().eq_ignore_ascii_case(b"identity") => (),
            "content-length"
            | "transfer-encoding"
            | "content-encoding"
            | "upgrade"
            | "x-sudoku-stream-eof" => {
                return Err(invalid());
            }
            _ => (),
        }
    }
    Ok(ResponseHead {
        status,
        length,
        close,
        chunked,
    })
}

pub(super) fn read_head(io: &mut BufReader<BoxStream>, end: Instant) -> io::Result<ResponseHead> {
    let mut head = Vec::with_capacity(256);
    while !head.ends_with(b"\r\n\r\n") {
        if io.buffer().is_empty() {
            io.get_ref().set_read_timeout(Some(left(end)?))?;
        }
        let bytes = io.fill_buf()?;
        if bytes.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let n = bytes
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |i| i + 1);
        if head.len() + n > MAX_HEAD {
            return Err(invalid());
        }
        head.extend_from_slice(&bytes[..n]);
        io.consume(n);
        if head.ends_with(b"\n") && !head.ends_with(b"\r\n") {
            return Err(invalid());
        }
    }
    parse_head(&head)
}

enum Part {
    Size,
    Payload(usize),
    Delimiter,
    End,
    Eof,
}

pub(super) struct HttpStream {
    io: BufReader<BoxStream>,
    read_timeout: Cell<Option<Duration>>,
    part: Part,
    // A timeout can occur between any two bytes, even between CR and LF.
    line: Vec<u8>,
    upload: Vec<u8>,
    finished: bool,
    pull: bool,
    pub(super) remote_eof: bool,
}

impl HttpStream {
    pub(super) fn open(mut io: BoxStream, request: &[u8], end: Instant) -> io::Result<Self> {
        let mut handshake = Handshake { io: &mut *io, end };
        handshake.write_all(request)?;
        handshake.flush()?;
        Self::response(io, end, false)
    }

    pub(super) fn response(io: BoxStream, end: Instant, pull: bool) -> io::Result<Self> {
        let mut io = BufReader::new(io);
        let head = read_head(&mut io, end)?;
        if head.status != StatusCode::OK || !head.chunked {
            return Err(invalid());
        }
        io.get_ref().set_read_timeout(None)?;
        Ok(Self::chunked(io, pull))
    }

    fn chunked(io: BufReader<BoxStream>, pull: bool) -> Self {
        Self {
            io,
            read_timeout: Cell::new(None),
            part: Part::Size,
            line: Vec::with_capacity(16),
            upload: Vec::new(),
            finished: false,
            pull,
            remote_eof: false,
        }
    }

    fn consume_line(&mut self) -> io::Result<()> {
        let line = self.line.strip_suffix(b"\r\n").ok_or_else(invalid)?;
        self.part = match self.part {
            Part::Size => {
                if line.is_empty() || line.len() > 16 || !line.iter().all(u8::is_ascii_hexdigit) {
                    return Err(invalid());
                }
                let n =
                    usize::from_str_radix(std::str::from_utf8(line).map_err(|_| invalid())?, 16)
                        .map_err(|_| invalid())?;
                if n == 0 { Part::End } else { Part::Payload(n) }
            }
            Part::Delimiter if line.is_empty() => Part::Size,
            Part::End if line.is_empty() => Part::Eof,
            Part::End if self.pull && !self.remote_eof => {
                let (name, value) = std::str::from_utf8(line)
                    .map_err(|_| invalid())?
                    .split_once(':')
                    .ok_or_else(invalid)?;
                if !name.eq_ignore_ascii_case("X-Sudoku-Stream-EOF") || value.trim_ascii() != "1" {
                    return Err(invalid());
                }
                self.remote_eof = true;
                Part::End
            }
            _ => return Err(invalid()),
        };
        self.line.clear();
        Ok(())
    }
}

impl Read for HttpStream {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let end = self
            .read_timeout
            .get()
            .and_then(|t| Instant::now().checked_add(t));
        loop {
            if dst.is_empty() || matches!(self.part, Part::Eof) {
                return Ok(0);
            }
            if self.io.buffer().is_empty()
                && let Some(end) = end
            {
                self.io.get_ref().set_read_timeout(Some(left(end)?))?;
            }
            if let Part::Payload(remaining) = self.part {
                let size = dst.len().min(remaining);
                let n = self.io.read(&mut dst[..size])?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.part = if n < remaining {
                    Part::Payload(remaining - n)
                } else {
                    Part::Delimiter
                };
                return Ok(n);
            }
            let bytes = self.io.fill_buf()?;
            if bytes.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let n = bytes
                .iter()
                .position(|&b| b == b'\n')
                .map_or(bytes.len(), |i| i + 1);
            if self.line.len() + n > MAX_LINE {
                return Err(invalid());
            }
            self.line.extend_from_slice(&bytes[..n]);
            self.io.consume(n);
            if self.line.ends_with(b"\n") {
                self.consume_line()?;
            }
        }
    }
}

impl Write for HttpStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.finished {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let n = data.len().min(64 << 10);
        self.upload.clear();
        self.upload.reserve(n + 16);
        h1::encode_chunk(&data[..n], &mut self.upload);
        self.io.get_mut().write_all(&self.upload)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.get_mut().flush()
    }
}

impl SyncStream for HttpStream {
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<crate::common::stream::PollSource> {
        self.io.get_ref().poll_source()
    }

    fn finish_write(&mut self) -> io::Result<()> {
        if !self.finished {
            self.finished = true;
            self.io.get_mut().write_all(h1::CHUNKED_END)?;
            self.flush()?;
        }
        Ok(())
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.io.get_ref().shutdown(how)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.io.get_ref().peer_addr()
    }
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.io.get_ref().set_read_timeout(timeout)?;
        self.read_timeout.set(timeout);
        Ok(())
    }
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.io.get_ref().set_write_timeout(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    struct Peer {
        input: io::Cursor<Vec<u8>>,
        pause: Option<u64>,
        sent: Arc<Mutex<Vec<u8>>>,
    }

    impl SyncStream for Peer {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for Peer {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            let mut n = dst.len();
            if let Some(at) = self.pause {
                if self.input.position() == at {
                    self.pause = None;
                    return Err(io::ErrorKind::TimedOut.into());
                }
                n = n.min((at - self.input.position()) as usize);
            }
            self.input.read(&mut dst[..n])
        }
    }

    impl Write for Peer {
        fn write(&mut self, src: &[u8]) -> io::Result<usize> {
            let n = src.len().min(3);
            self.sent.lock().unwrap().extend_from_slice(&src[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn fixture(body: &[u8], pause: Option<usize>) -> (HttpStream, Arc<Mutex<Vec<u8>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let peer = Peer {
            input: io::Cursor::new([HEAD, body].concat()),
            pause: pause.map(|p| (HEAD.len() + p) as u64),
            sent: sent.clone(),
        };
        let stream = HttpStream::open(
            Box::new(peer),
            b"request",
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        (stream, sent)
    }

    #[test]
    fn timeouts_preserve_chunk_boundaries_and_upload_half_close_is_idempotent() {
        let wire = b"2\r\nab\r\n0A\r\n0123456789\r\n0\r\n\r\n";
        for at in 0..wire.len() {
            let (mut stream, sent) = fixture(wire, Some(at));
            stream.write_all(b"hello").unwrap();
            stream.finish_write().unwrap();
            stream.finish_write().unwrap();
            assert!(stream.write_all(b"late").is_err());
            assert_eq!(&*sent.lock().unwrap(), b"request5\r\nhello\r\n0\r\n\r\n");
            let mut response = Vec::new();
            assert_eq!(
                stream.read_to_end(&mut response).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            stream.read_to_end(&mut response).unwrap();
            assert_eq!(&response, b"ab0123456789");
        }
    }

    #[test]
    fn malformed_or_incomplete_streams_do_not_signal_clean_eof() {
        for header in [
            "Content-Length: 1",
            "Transfer-Encoding: chunked",
            "Content-Encoding: gzip",
            "Upgrade: websocket",
            "No colon",
        ] {
            assert!(
                parse_head(
                    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{header}\r\n\r\n")
                        .as_bytes()
                )
                .is_err()
            );
        }
        for body in [
            "",
            "-1\r\n",
            "1\nx\r\n0\r\n\r\n",
            "ffffffffff\r\nshort",
            "1\r\na\r\n0\r\n",
            "0\r\njunk\r\n",
            "1\r\naX\r\n0\r\n\r\n",
            &"1".repeat(MAX_LINE + 1),
        ] {
            let (mut stream, _) = fixture(body.as_bytes(), None);
            assert!(io::copy(&mut stream, &mut io::sink()).is_err(), "{body:?}");
        }
    }

    #[test]
    fn control_replies_require_complete_bounded_framing() {
        let read = |payload: &[u8]| -> io::Result<Vec<u8>> {
            let peer = Peer {
                input: io::Cursor::new(payload.to_vec()),
                pause: None,
                sent: Arc::default(),
            };
            let mut reader = BufReader::new(Box::new(peer) as BoxStream);
            let head = read_head(&mut reader, Instant::now() + Duration::from_secs(1))?;
            let mut bytes = Vec::new();
            let reader = head.read_reply(reader, &mut bytes, 3)?;
            if !reader.buffer().is_empty() {
                return Err(invalid());
            }
            Ok(bytes)
        };
        assert_eq!(
            read(&[HEAD, b"2\r\nab\r\n1\r\nc\r\n0\r\n\r\n"].concat()).unwrap(),
            b"abc"
        );
        for bad in [
            "4\r\nabcd\r\n0\r\n\r\n",
            "1\r\na\r\n0\r\n",
            "0\r\n\r\nextra",
            "0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n",
        ] {
            assert!(read(&[HEAD, bad.as_bytes()].concat()).is_err());
        }
        for bad in [
            "Connection: close\r\n\r\n",
            "Content-Length: 4\r\n\r\nabcd",
            "Content-Length: 3\r\n\r\na",
            "X-Sudoku-Stream-EOF: 1\r\nContent-Length: 0\r\n\r\n",
        ] {
            assert!(read(format!("HTTP/1.1 200 OK\r\n{bad}").as_bytes()).is_err());
        }
    }

    #[test]
    fn only_a_complete_pull_trailer_marks_session_eof() {
        let pull = |body: &[u8], pause: Option<usize>| {
            let peer = Peer {
                input: io::Cursor::new([HEAD, body].concat()),
                pause: pause.map(|i| (HEAD.len() + i) as u64),
                sent: Arc::default(),
            };
            HttpStream::response(
                Box::new(peer),
                Instant::now() + Duration::from_secs(2),
                true,
            )
            .unwrap()
        };
        let wire = b"1\r\nx\r\n0\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n";
        for i in 0..wire.len() {
            let mut stream = pull(wire, Some(i));
            let mut body = Vec::new();
            assert_eq!(
                stream.read_to_end(&mut body).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            stream.read_to_end(&mut body).unwrap();
            assert!(stream.remote_eof);
            assert_eq!(&body, b"x");
        }
        let mut idle = pull(b"0\r\n\r\n", None);
        assert_eq!(idle.read(&mut [0]).unwrap(), 0);
        assert!(!idle.remote_eof);
        for malformed in [
            "0\r\nX-Sudoku-Stream-EOF: 1\r\n",
            "0\r\nX-Sudoku-Stream-EOF: 0\r\n\r\n",
            "0\r\nX-Sudoku-Stream-EOF: 1\r\nX-Sudoku-Stream-EOF: 1\r\n\r\n",
            "0\r\nOther: 1\r\n\r\n",
        ] {
            assert!(pull(malformed.as_bytes(), None).read(&mut [0]).is_err());
        }
        for head in [
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(parse_head(head.as_bytes()).is_err());
        }
    }
}
