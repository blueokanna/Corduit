use super::{StreamHandle, SyncStream, checked_io_count};
use crate::common::CancellationToken;
use crate::common::cancel::CancelRegistration;
use crate::common::shared_socket::SharedTcpStream;
use crate::common::timer;
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Drop the socket reference before retiring the callbacks. A callback
/// already taken by the scheduler can only upgrade a live guard.
pub(crate) struct SocketGuard<T> {
    pub(crate) socket: Arc<T>,
    _registration: Option<CancelRegistration>,
    _timer: Option<timer::TimerHandle>,
}

/// Dropping the guard disarms cancellation before a transport is shared.
pub(crate) fn cancel_handshake(
    tcp: &TcpStream,
    token: &CancellationToken,
) -> io::Result<SocketGuard<TcpStream>> {
    let socket = Arc::new(tcp.try_clone()?);
    let weak = Arc::downgrade(&socket);
    let registration = token.on_cancel_scoped(move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown_shared(Shutdown::Both);
        }
    });
    Ok(SocketGuard {
        socket,
        _registration: registration,
        _timer: None,
    })
}

/// Interrupt a blocking handshake on cancellation or expiry, even if a peer
/// keeps individual socket reads below the socket timeout. Drop before reuse.
pub(crate) fn interrupt(
    socket: &TcpStream,
    end: Instant,
    cancel: &CancellationToken,
) -> io::Result<SocketGuard<SharedTcpStream>> {
    interrupt_owned(socket.try_clone()?, end, cancel)
}

/// Give stream-based handshakes a clone of the inner SharedTcpStream. The
/// cancellation hook then targets the same Winsock handle as a pending recv.
/// Keeping a separate outer Arc disarms both hooks when setup finishes, even
/// if the application keeps the stream open.
pub(crate) fn interrupt_owned(
    socket: TcpStream,
    end: Instant,
    cancel: &CancellationToken,
) -> io::Result<SocketGuard<SharedTcpStream>> {
    interrupt_shared(SharedTcpStream::new(socket), end, cancel)
}

/// Register a fresh deadline for one HTTP exchange on a reused connection.
pub(crate) fn interrupt_shared(
    socket: SharedTcpStream,
    end: Instant,
    cancel: &CancellationToken,
) -> io::Result<SocketGuard<SharedTcpStream>> {
    let guard = Arc::new(socket);
    let weak = Arc::downgrade(&guard);
    let registration = cancel.on_cancel_scoped(move || {
        if let Some(socket) = weak.upgrade() {
            socket.interrupt();
        }
    });
    let weak = Arc::downgrade(&guard);
    let timer = timer::after(left(end)?, move || {
        if let Some(socket) = weak.upgrade() {
            socket.interrupt();
        }
    });
    Ok(SocketGuard {
        socket: guard,
        _registration: registration,
        _timer: Some(timer),
    })
}

/// Interrupt both directions when one blocking handshake budget expires.
pub(crate) fn socket_deadline(
    socket: &Arc<TcpStream>,
    end: Instant,
) -> io::Result<timer::TimerHandle> {
    let weak = Arc::downgrade(socket);
    Ok(timer::after(left(end)?, move || {
        if let Some(socket) = weak.upgrade() {
            let _ = socket.shutdown_shared(Shutdown::Both);
        }
    }))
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
        checked_io_count(self.io.read(bytes), bytes.len())
    }
}
impl Write for Handshake<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.io.set_write_timeout(Some(left(self.end)?))?;
        checked_io_count(self.io.write(bytes), bytes.len())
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
        checked_io_count(self.inner.read(buf), buf.len())
    }
}

impl<S: SyncStream> Write for BoundedStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(end) = self.write_end.get() {
            self.inner.set_write_timeout(Some(left(end)?))?;
        }
        checked_io_count(self.inner.write(buf), buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(end) = self.write_end.get() {
            self.inner.set_write_timeout(Some(left(end)?))?;
        }
        self.inner.flush()
    }
}

impl<S: SyncStream> SyncStream for BoundedStream<S> {
    fn finish_write(&mut self) -> io::Result<()> {
        self.inner.finish_write()
    }

    fn relay_socket(&self) -> Option<&TcpStream> {
        self.inner.relay_socket()
    }

    fn prepare_socket_relay(&mut self) {
        self.read_end.set(None);
        self.write_end.set(None);
        self.inner.prepare_socket_relay();
    }

    fn relay_buffered_read(&self) -> bool {
        self.inner.relay_buffered_read()
    }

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
