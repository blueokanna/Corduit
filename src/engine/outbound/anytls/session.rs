use super::{BUDGET, padding::Scheme, pool::Registration};
use crate::common::stream::BoxStream;
use crate::common::stream::handshake::{Handshake, left};
use bytes::{Buf, Bytes, BytesMut};
use std::io::{self, ErrorKind, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const HEADER: usize = 7;
pub(super) const WASTE: u8 = 0;
const SYN: u8 = 1;
const PSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING: u8 = 6;
const SYN_ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const NEGOTIATE: Duration = Duration::from_millis(500);
const HEART_INTERVAL: Duration = Duration::from_secs(30);
const HEART_TIMEOUT: Duration = Duration::from_secs(10);
const HEART_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
const ACK_TIMEOUT: Duration = Duration::from_secs(15);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason)
}

pub(super) fn header(out: &mut Vec<u8>, command: u8, id: u32, len: usize) -> io::Result<()> {
    let len = u16::try_from(len).map_err(|_| invalid("Oversized AnyTLS frame"))?;
    out.push(command);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn frame(out: &mut Vec<u8>, command: u8, id: u32, payload: &[u8]) -> io::Result<()> {
    header(out, command, id, payload.len())?;
    out.extend_from_slice(payload);
    Ok(())
}

fn server_version(body: &[u8]) -> io::Result<u16> {
    let bad = || invalid("Invalid AnyTLS server settings");
    let mut version = None;
    for line in std::str::from_utf8(body).map_err(|_| bad())?.lines() {
        let (name, value) = line.split_once('=').ok_or_else(bad)?;
        if name == "v" {
            let n = value.parse::<u16>().map_err(|_| bad())?;
            if n == 0 || version.replace(n).is_some() {
                return Err(bad());
            }
        }
    }
    version.ok_or_else(bad)
}

pub(super) struct Session {
    pub(super) registration: Registration,
    io: BoxStream,
    scheme: Arc<Scheme>,
    packet: u16,
    id: u32,
    version: Option<u16>,
    ack: Option<Instant>,
    ping: Option<Instant>,
    last_rx: Instant,
    closed: bool,
    incoming: BytesMut,
    partial: Option<Instant>,
    ready: Bytes,
}

impl Session {
    pub(super) fn new(registration: Registration, io: BoxStream, scheme: Arc<Scheme>) -> Self {
        Self {
            registration,
            io,
            scheme,
            packet: 0,
            id: 0,
            version: None,
            ack: None,
            ping: None,
            last_rx: Instant::now(),
            closed: true,
            incoming: BytesMut::new(),
            partial: None,
            ready: Bytes::new(),
        }
    }

    pub(super) fn start(&mut self, address: Option<&[u8]>, end: Instant) -> io::Result<()> {
        let mut out = Vec::with_capacity(384);
        if self.packet == 0 {
            let settings = format!(
                "v=2\nclient=corduit/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                self.scheme.md5
            );
            frame(&mut out, SETTINGS, 0, settings.as_bytes())?;
        }
        if let Some(addr) = address {
            self.id = self
                .id
                .checked_add(1)
                .ok_or_else(|| invalid("AnyTLS stream IDs exhausted"))?;
            self.closed = false;
            self.ack = Some(end.min(Instant::now() + ACK_TIMEOUT));
            frame(&mut out, SYN, self.id, &[])?;
            frame(&mut out, PSH, self.id, addr)?;
        }
        if !out.is_empty() {
            self.send(&out, end)?;
        }
        Ok(())
    }

    fn send(&mut self, data: &[u8], end: Instant) -> io::Result<()> {
        self.registration.dial.check()?;
        self.packet = self.packet.saturating_add(1);
        let mut writer = Handshake {
            io: &mut *self.io,
            end,
        };
        self.scheme
            .write(self.packet, data, |chunk| writer.write_all(chunk))?;
        writer.flush()
    }

    fn control(&mut self, command: u8, id: u32, end: Instant) -> io::Result<()> {
        let mut out = Vec::with_capacity(HEADER);
        header(&mut out, command, id, 0)?;
        // A failed control write may have committed a partial frame. It must
        // never be mistaken for the relay's transient read timeout.
        self.send(&out, end)
            .map_err(|e| io::Error::new(ErrorKind::ConnectionAborted, e))
    }

    pub(super) fn push(&mut self, data: &[u8], end: Instant) -> io::Result<usize> {
        if self.closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let size = data.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(HEADER + size);
        frame(&mut out, PSH, self.id, &data[..size])?;
        self.send(&out, end)?;
        Ok(size)
    }

    // V1 has no server settings and can require a client-first application protocol.
    // Keep accepting a late v2 announcement after this initial compatibility window.
    pub(super) fn confirm(&mut self, end: Instant) -> io::Result<()> {
        let grace = Instant::now() + NEGOTIATE;
        loop {
            // Process buffered control frames before handing the stream over.
            // Leave application data in order, including a partial PSH frame.
            let confirmed = self.version == Some(1)
                || (self.ack.is_none() && (self.version.is_some() || self.id != 0))
                || (self.version.is_none() && self.id > 1);
            if !self.ready.is_empty()
                || (confirmed && matches!(self.incoming.first(), None | Some(&PSH)))
            {
                return Ok(());
            }
            // A partial server frame is not legacy silence. Finish the frame
            // before exposing the stream, even when the grace period expires.
            let limit = if self.version.is_none() && self.incoming.is_empty() {
                grace.min(end)
            } else {
                end
            };
            if !self.poll(limit, limit)? {
                left(end)?;
                if self.version.is_none() && self.incoming.is_empty() && Instant::now() >= grace {
                    return Ok(());
                }
                continue;
            }
            if self.closed && self.id != 0 {
                return Err(io::Error::new(
                    ErrorKind::ConnectionRefused,
                    "AnyTLS stream closed before SYNACK",
                ));
            }
        }
    }

    pub(super) fn read(&mut self, buf: &mut [u8], end: Instant) -> io::Result<usize> {
        while self.ready.is_empty() && !self.closed {
            if !self.poll(end, end)? {
                return Err(ErrorKind::TimedOut.into());
            }
        }
        self.registration.dial.check()?;
        let n = buf.len().min(self.ready.len());
        self.ready.copy_to_slice(&mut buf[..n]);
        Ok(n)
    }

    pub(super) fn poll_idle(&mut self, end: Instant) -> io::Result<()> {
        // Keep quiet-session checks short while giving control writes time to flush.
        let now = Instant::now();
        let read_end = end.min(now + Duration::from_millis(2));
        let write_end = end.min(now + HEART_WRITE_TIMEOUT);
        while self.poll(read_end, write_end)? {}
        Ok(())
    }

    // Only a caller's read poll is transient. Incomplete frames, missing SYNACK
    // and unanswered heartbeats retain their own non-extendable deadlines.
    fn poll(&mut self, read_end: Instant, write_end: Instant) -> io::Result<bool> {
        loop {
            self.registration.dial.check()?;
            let now = Instant::now();
            if now >= read_end {
                return Ok(false);
            }
            let mut limit = read_end;
            if let Some(deadline) = self.partial {
                if now >= deadline {
                    return Err(invalid("AnyTLS frame timed out"));
                }
                limit = limit.min(deadline);
            }
            if self.version.is_some_and(|v| v >= 2) {
                if let Some(deadline) = self.ack {
                    if now >= deadline {
                        return Err(io::Error::new(
                            ErrorKind::ConnectionAborted,
                            "AnyTLS SYNACK timed out",
                        ));
                    }
                    limit = limit.min(deadline);
                }
                if let Some(deadline) = self.ping {
                    if now >= deadline {
                        return Err(io::Error::new(
                            ErrorKind::ConnectionAborted,
                            "AnyTLS heartbeat timed out",
                        ));
                    }
                    limit = limit.min(deadline);
                } else if now >= self.last_rx + HEART_INTERVAL {
                    self.control(HEART_REQUEST, 0, write_end.min(now + HEART_WRITE_TIMEOUT))?;
                    self.ping = Some(now + HEART_TIMEOUT);
                    continue;
                } else {
                    limit = limit.min(self.last_rx + HEART_INTERVAL);
                }
            }
            if self.incoming.len() >= HEADER {
                let h = &self.incoming[..HEADER];
                let id = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
                let size = HEADER + u16::from_be_bytes([h[5], h[6]]) as usize;
                // The header is the verdict. A peer need not finish sending
                // the diagnostic before we stop dialing. Discard this TLS
                // session so no unread reason can become the next stream.
                if h[0] == ALERT && id == 0 {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "AnyTLS server alert",
                    ));
                }
                if h[0] == SYN_ACK && id != 0 && id == self.id && !self.closed && size > HEADER {
                    let _ = self.control(FIN, id, write_end.min(now + super::CLOSE_BUDGET));
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        "AnyTLS stream refused",
                    ));
                }
                if self.incoming.len() >= size {
                    let mut packet = self.incoming.split_to(size).freeze();
                    let command = packet[0];
                    packet.advance(HEADER);
                    self.last_rx = now;
                    // A following frame may already be complete. Don't charge
                    // the caller's time consuming this payload to that frame.
                    self.partial = None;
                    self.dispatch(command, id, packet, write_end)?;
                    return Ok(true);
                }
            }
            if !self.incoming.is_empty() {
                limit = limit.min(*self.partial.get_or_insert(now + BUDGET));
            }
            self.io
                .set_read_timeout(Some(limit.saturating_duration_since(now)))?;
            let mut chunk = [0; 16384];
            match self.io.read(&mut chunk) {
                Ok(0) => {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "AnyTLS session closed",
                    ));
                }
                Ok(n) => self.incoming.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn dispatch(&mut self, command: u8, id: u32, body: Bytes, end: Instant) -> io::Result<()> {
        if matches!(command, FIN | HEART_REQUEST | HEART_RESPONSE) && !body.is_empty() {
            return Err(invalid("Unexpected AnyTLS control payload"));
        }
        if matches!(command, PSH | FIN | SYN_ACK) {
            if id == 0 || id > self.id {
                return Err(invalid("Invalid AnyTLS stream ID"));
            }
            // A peer can have data in flight when we send FIN and recycle the session.
            if id < self.id || self.closed {
                return Ok(());
            }
        } else if command != WASTE && id != 0 {
            return Err(invalid("Invalid AnyTLS control stream ID"));
        }
        match command {
            WASTE => (),
            PSH => {
                if self.ack.is_some() && self.version.is_some_and(|v| v >= 2) {
                    return Err(invalid("AnyTLS data before SYNACK"));
                }
                self.ack = None;
                self.ready = body;
            }
            FIN => {
                self.closed = true;
                self.ack = None;
            }
            UPDATE_PADDING => {
                let next = Scheme::parse(&body)?;
                if let Some(pool) = self.registration.pool.upgrade() {
                    *pool.scheme.write() = Arc::new(next);
                }
            }
            SYN_ACK => self.ack = None,
            HEART_REQUEST => self.control(HEART_RESPONSE, 0, end)?,
            HEART_RESPONSE => self.ping = None,
            SERVER_SETTINGS if self.version.is_none() => {
                self.version = Some(server_version(&body)?)
            }
            _ => return Err(invalid("Unexpected AnyTLS command")),
        }
        Ok(())
    }

    pub(super) fn release(mut self, end: Instant) -> io::Result<()> {
        if !self.closed {
            self.control(FIN, self.id, end)?;
            self.closed = true;
            self.ack = None;
        }
        self.ready = Bytes::new();
        if self.id != u32::MAX
            && let Some(pool) = self.registration.pool.upgrade()
        {
            pool.put(self);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::stream::SyncStream;
    use std::net::{Shutdown, TcpStream};

    struct HeartbeatTransport(TcpStream);

    impl Read for HeartbeatTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for HeartbeatTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    impl SyncStream for HeartbeatTransport {
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.0.shutdown(how)
        }

        fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            self.0.set_read_timeout(timeout)
        }

        fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
            assert!(timeout.is_some_and(|time| time > Duration::from_millis(10)));
            self.0.set_write_timeout(timeout)
        }
    }

    #[test]
    fn missing_heartbeat_reply_evicts_an_idle_v2_session() {
        let (listener, client) = super::super::tests::setup();
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut peer = listener.accept().unwrap().0;
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut session = Session::new(
            client
                .pool
                .register(&socket, client.pool.begin_dial())
                .unwrap(),
            Box::new(HeartbeatTransport(socket)),
            Arc::new(Scheme::parse(b"stop=0").unwrap()),
        );
        session.version = Some(2);
        session.last_rx = Instant::now() - HEART_INTERVAL;
        let end = Instant::now() + Duration::from_secs(2);
        session.poll_idle(end).unwrap();
        let mut request = [0; 7];
        peer.read_exact(&mut request).unwrap();
        assert_eq!(request, [8, 0, 0, 0, 0, 0, 0]);
        session.ping = Some(Instant::now());
        session.release(end).unwrap();
        assert!(
            client
                .pool
                .take(&client.pool.begin_dial(), end)
                .unwrap()
                .is_none()
        );
        match peer.read(&mut request) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        }
    }
}
