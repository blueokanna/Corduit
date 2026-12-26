//! QUIC stream handles (`std::io::Read` / `std::io::Write`) over a shared
//! [`QuicConn`].
//!
//! Reads and writes are synchronous and backpressured: when the send buffer
//! is full or no receive data is available, the call parks on the stream's
//! [`Notify`](crate::common::sync::Notify) for a short poll and re-checks
//! the connection state — the transport's driver thread performs the actual
//! socket IO.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::error::QuicError;
use super::transport::{QuicConn, RecvOutcome};

/// How long a stream parks between wakeups before re-checking connection
/// state. Bounded so a connection close is noticed promptly even if a
/// wakeup notification was consumed by another waiter.
const STREAM_POLL: Duration = Duration::from_millis(50);

fn poll_interval(deadline: Option<Instant>) -> io::Result<Duration> {
    match deadline {
        None => Ok(STREAM_POLL),
        Some(end) => end
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .map(|left| left.min(STREAM_POLL))
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut)),
    }
}

/// The send half of a QUIC stream.
pub struct QuicSendStream {
    conn: Arc<QuicConn>,
    stream_id: u64,
    timeout: Option<Duration>,
}

impl QuicSendStream {
    pub(crate) fn new(conn: Arc<QuicConn>, stream_id: u64) -> Self {
        Self {
            conn,
            stream_id,
            timeout: None,
        }
    }

    /// The QUIC stream id.
    pub fn id(&self) -> u64 {
        self.stream_id
    }

    /// Queue the FIN for this stream (the write half closes after all
    /// buffered data is acknowledged).
    pub fn finish(&mut self) -> io::Result<()> {
        let mut st = self.conn.lock();
        if let Some(e) = &st.closed {
            return Err(Self::io_err(e));
        }
        self.conn
            .fin_stream(&mut st, self.stream_id)
            .map_err(|e| Self::io_err(&e))?;
        self.conn.writer.notify();
        Ok(())
    }

    fn io_err(e: &QuicError) -> io::Error {
        io::Error::other(e.to_string())
    }

    pub(crate) fn send_control(&mut self, data: &[u8], deadline: Instant) -> io::Result<()> {
        self.queue_control(data, deadline)?;
        self.flush_until(Some(deadline))
    }

    pub(crate) fn queue_control(&mut self, mut data: &[u8], deadline: Instant) -> io::Result<()> {
        while !data.is_empty() {
            let count = self.write_until(data, Some(deadline))?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            data = &data[count..];
        }
        Ok(())
    }

    // These bounded, single-message streams are new. Publish the final size
    // with the bytes, before the peer can finish reading the message.
    #[cfg(any(feature = "tuic", feature = "hysteria2"))]
    pub(crate) fn send_final(mut self, data: &[u8], deadline: Instant) -> io::Result<()> {
        poll_interval(Some(deadline))?;
        {
            let mut st = self.conn.lock();
            let n = self
                .conn
                .send_data(&mut st, self.stream_id, data)
                .map_err(|e| Self::io_err(&e))?;
            if n != data.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.conn
                .fin_stream(&mut st, self.stream_id)
                .map_err(|e| Self::io_err(&e))?;
        }
        self.conn.writer.notify();
        self.flush_until(Some(deadline))
    }

    pub(crate) fn write_until(
        &mut self,
        buf: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<usize> {
        loop {
            let poll = poll_interval(deadline)?;
            let mut st = self.conn.lock();
            if let Some(e) = &st.closed {
                return Err(Self::io_err(e));
            }
            match self.conn.send_data(&mut st, self.stream_id, buf) {
                Ok(n) => {
                    // Wake the driver so the new data hits the wire.
                    self.conn.writer.notify();
                    return Ok(n);
                }
                Err(QuicError::StreamLimit) => {
                    // Send buffer full: wait for ACKs / flow control.
                    let notify = self.conn.stream_send_notify(&st, self.stream_id);
                    drop(st);
                    notify.wait(poll);
                }
                Err(e) => return Err(Self::io_err(&e)),
            }
        }
    }

    pub(crate) fn flush_until(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        loop {
            let poll = poll_interval(deadline)?;
            let st = self.conn.lock();
            if let Some(e) = &st.closed {
                return Err(Self::io_err(e));
            }
            if self
                .conn
                .send_buffered(&st, self.stream_id)
                .map_err(|e| Self::io_err(&e))?
                == 0
            {
                return Ok(());
            }
            let notify = self.conn.stream_send_notify(&st, self.stream_id);
            drop(st);
            notify.wait(poll);
        }
    }
}

impl Drop for QuicSendStream {
    fn drop(&mut self) {
        self.conn.drop_send(self.stream_id);
    }
}

impl io::Write for QuicSendStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_until(
            buf,
            self.timeout.and_then(|d| Instant::now().checked_add(d)),
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_until(self.timeout.and_then(|d| Instant::now().checked_add(d)))
    }
}

/// The receive half of a QUIC stream.
pub struct QuicRecvStream {
    conn: Arc<QuicConn>,
    stream_id: u64,
}

impl QuicRecvStream {
    pub(crate) fn new(conn: Arc<QuicConn>, stream_id: u64) -> Self {
        Self { conn, stream_id }
    }

    /// The QUIC stream id.
    pub fn id(&self) -> u64 {
        self.stream_id
    }

    /// Read with a wall-clock deadline.
    ///
    /// `Read::read` parks until the peer sends something or the connection
    /// closes; a control-plane read (a server hello, a request response) needs
    /// a bound that does not depend on the peer's goodwill.
    pub fn read_with_deadline(
        &mut self,
        buf: &mut [u8],
        deadline: std::time::Instant,
    ) -> io::Result<usize> {
        self.read_inner(buf, Some(deadline))
    }

    /// A nonblocking read for protocols that multiplex several input sources.
    pub(crate) fn try_read(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.try_read_buf(buf, usize::MAX)
    }

    /// Append at most `limit` bytes directly to the protocol's partial frame.
    /// An idle stream leaves both length and capacity untouched.
    pub(crate) fn try_read_buf(
        &mut self,
        buf: impl bytes::BufMut,
        limit: usize,
    ) -> io::Result<Option<usize>> {
        if limit == 0 || !buf.has_remaining_mut() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut st = self.conn.lock();
        if let Some(error) = &st.closed {
            return Err(Self::io_err(error));
        }
        match self.conn.recv_buf(&mut st, self.stream_id, buf, limit) {
            RecvOutcome::Data(n) => Ok(Some(n)),
            RecvOutcome::Eof => Ok(Some(0)),
            RecvOutcome::Reset(code) => {
                Err(Self::io_err(&QuicError::StreamReset { error_code: code }))
            }
            RecvOutcome::WouldBlock => Ok(None),
        }
    }

    fn read_inner(
        &mut self,
        buf: &mut [u8],
        deadline: Option<std::time::Instant>,
    ) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(deadline) = deadline
                && std::time::Instant::now() >= deadline
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "QUIC stream read timed out",
                ));
            }
            let mut st = self.conn.lock();
            if let Some(e) = &st.closed {
                return Err(Self::io_err(e));
            }
            match self.conn.recv_into(&mut st, self.stream_id, buf) {
                RecvOutcome::Data(n) => return Ok(n),
                RecvOutcome::Eof => return Ok(0),
                RecvOutcome::Reset(code) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("QUIC stream reset by peer (code {code})"),
                    ));
                }
                RecvOutcome::WouldBlock => {
                    let notify = self.conn.stream_recv_notify(&st, self.stream_id);
                    drop(st);
                    notify.wait(poll_interval(deadline)?);
                }
            }
        }
    }

    fn io_err(e: &QuicError) -> io::Error {
        io::Error::other(e.to_string())
    }
}

impl Drop for QuicRecvStream {
    fn drop(&mut self) {
        self.conn.drop_recv(self.stream_id);
    }
}

impl io::Read for QuicRecvStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_inner(buf, None)
    }
}

impl Drop for QuicStreamPair {
    fn drop(&mut self) {
        // Probes and failed relays can drop a stream without calling shutdown.
        let _ = self.send.get_mut().finish();
    }
}

/// A QUIC bidirectional stream as one duplex [`SyncStream`](crate::common::stream::SyncStream).
///
/// A QUIC stream is handed out as two independent objects, but every engine
/// relay speaks one duplex stream. Pairing them is not a formality: the two
/// halves are separate handles to the same stream, so the relay can drive them
/// from two threads without a lock held across a blocking read. Each half keeps
/// its own `Mutex` purely because `std::io::Read`/`Write` take `&mut self` —
/// the shared state underneath is the connection's, and it is already
/// internally synchronized.
///
/// `shutdown(Write)` is a QUIC FIN, queued behind whatever the send buffer
/// still holds; the read half keeps working, which is what makes TCP half-close
/// semantics survive the round trip.
pub struct QuicStreamPair {
    conn: Arc<QuicConn>,
    stream_id: u64,
    send: parking_lot::Mutex<QuicSendStream>,
    recv: parking_lot::Mutex<QuicRecvStream>,
    read_timeout: parking_lot::Mutex<Option<Duration>>,
}

impl QuicStreamPair {
    /// Pair the two halves of one bidirectional stream.
    pub fn new(send: QuicSendStream, recv: QuicRecvStream) -> Self {
        Self {
            conn: recv.conn.clone(),
            stream_id: recv.id(),
            send: parking_lot::Mutex::new(send),
            recv: parking_lot::Mutex::new(recv),
            read_timeout: parking_lot::Mutex::new(None),
        }
    }

    /// The peer's stream id, useful for logging a relay.
    pub fn id(&self) -> u64 {
        self.stream_id
    }
}

impl io::Read for QuicStreamPair {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let end = self
            .read_timeout
            .lock()
            .and_then(|d| Instant::now().checked_add(d));
        self.recv.lock().read_inner(buf, end)
    }
}

impl io::Write for QuicStreamPair {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut *self.send.lock(), buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut *self.send.lock())
    }
}

impl crate::common::stream::SyncStream for QuicStreamPair {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self.read_timeout.lock() = timeout;
        Ok(())
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.send.lock().timeout = timeout;
        Ok(())
    }

    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        if matches!(how, std::net::Shutdown::Read | std::net::Shutdown::Both) {
            self.conn.drop_recv(self.stream_id);
        }
        if matches!(how, std::net::Shutdown::Write | std::net::Shutdown::Both) {
            self.send.lock().finish()?;
        }
        Ok(())
    }
}
