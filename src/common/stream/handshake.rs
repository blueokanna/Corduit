use super::{StreamHandle, SyncStream};
use crate::common::CancellationToken;
use crate::common::timer;
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Dropping the guard disarms cancellation before a transport is shared.
pub(crate) fn cancel_handshake(
    tcp: &TcpStream,
    token: &CancellationToken,
) -> io::Result<Arc<TcpStream>> {
    let socket = Arc::new(tcp.try_clone()?);
    let weak = Arc::downgrade(&socket);
    token.on_cancel(move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown_shared(Shutdown::Both);
        }
    });
    Ok(socket)
}

/// Interrupt a blocking handshake on cancellation or expiry, even if a peer
/// keeps individual socket reads below the socket timeout. Drop before reuse.
pub(crate) fn interrupt(
    socket: &TcpStream,
    end: Instant,
    cancel: &CancellationToken,
) -> io::Result<(Arc<TcpStream>, timer::TimerHandle)> {
    let guard = cancel_handshake(socket, cancel)?;
    let weak = Arc::downgrade(&guard);
    let timer = timer::after(left(end)?, move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    });
    Ok((guard, timer))
}

/// Re-arm each read and write from the same wall-clock budget. This wrapper
/// only borrows the transport and is removed before payload relay starts.
pub(crate) struct Handshake<'a> {
    pub(crate) io: &'a mut dyn SyncStream,
    pub(crate) end: Instant,
}
pub(crate) fn left(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP relay handshake deadline exceeded",
            )
        })
}
impl Read for Handshake<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.io.set_read_timeout(Some(left(self.end)?))?;
        self.io.read(bytes)
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.io.set_write_timeout(Some(left(self.end)?))?;
        self.io.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.set_write_timeout(Some(left(self.end)?))?;
        self.io.flush()
    }
}

/// Keep the deadline below nested protocol and obfuscation layers until
/// the relay replaces each timeout after setup.
pub(crate) struct BoundedStream<S> {
    inner: S,
    read_end: Cell<Option<Instant>>,
    write_end: Cell<Option<Instant>>,
}

impl<S> BoundedStream<S> {
    pub(crate) fn new(inner: S, end: Instant) -> Self {
        Self {
            inner,
            read_end: Cell::new(Some(end)),
            write_end: Cell::new(Some(end)),
        }
    }
}

impl<S: SyncStream> Read for BoundedStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(end) = self.read_end.get() {
            self.inner.set_read_timeout(Some(left(end)?))?;
        }
        self.inner.read(buf)
    }
}

impl<S: SyncStream> Write for BoundedStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(end) = self.write_end.get() {
            self.inner.set_write_timeout(Some(left(end)?))?;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(end) = self.write_end.get() {
            self.inner.set_write_timeout(Some(left(end)?))?;
        }
        self.inner.flush()
    }
}

impl<S: SyncStream> SyncStream for BoundedStream<S> {
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    // After setup the relay installs its own read and write budgets.
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_end.set(None);
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_end.set(None);
        self.inner.set_write_timeout(timeout)
    }
}
