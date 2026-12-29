//! Synchronous duplex streams and the bidirectional relay.
//!
//! [`SyncStream`] is the canonical transport trait of the synchronous
//! engine — the replacement for the old tokio `AsyncReadWrite`. Every
//! stream Corduit relays through (plain TCP, courierust TLS, WebSocket)
//! implements it, so the relay and the outbound handlers stay agnostic to
//! the transport underneath.
//!
//! [`relay`] multiplexes plain TCP on one thread on Unix and Windows.
//! Wrapped transports retain their own framing and concurrency semantics.

#[cfg(any(unix, windows))]
mod tcp;
#[cfg(all(windows, feature = "relay-diagnostics"))]
pub use tcp::{WindowsRelayIoStats, windows_relay_io_stats};
#[cfg(any(unix, windows))]
pub(crate) use tcp::{handoff_framed, handoff_tcp};

use crate::common::cancel::CancellationToken;
use crate::common::exec::BlockingWorkers;
use crate::common::timer::{self, TimerHandle};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Read size for each blocking relay direction, in bytes.
pub const RELAY_BUF_SIZE: usize = 16 * 1024;

/// Maximum time without payload progress in either relay direction.
pub(crate) const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const RELAY_CACHE_BYTES: usize = 512 * 1024;
static RELAY_BUFFERS: RelayBuffers = RelayBuffers::new(RELAY_BUF_SIZE);

struct BufferCache {
    free: Vec<Box<[u8]>>,
    in_use: usize,
}

struct RelayBuffers {
    cache: parking_lot::Mutex<BufferCache>,
    size: usize,
}

impl RelayBuffers {
    const fn new(size: usize) -> Self {
        Self {
            cache: parking_lot::Mutex::new(BufferCache {
                free: Vec::new(),
                in_use: 0,
            }),
            size,
        }
    }

    fn borrow(&self) -> RelayBuffer<'_> {
        self.try_borrow(usize::MAX)
            .expect("relay buffer count overflow")
    }

    fn try_borrow(&self, limit: usize) -> Option<RelayBuffer<'_>> {
        let mut cache = self.cache.lock();
        if cache.in_use >= limit {
            return None;
        }
        cache.in_use += 1;
        let bytes = cache.free.pop();
        drop(cache);
        Some(RelayBuffer {
            pool: self,
            dirty: 0,
            bytes: bytes.unwrap_or_else(|| vec![0; self.size].into_boxed_slice()),
        })
    }
}

struct RelayBuffer<'a> {
    pool: &'a RelayBuffers,
    bytes: Box<[u8]>,
    dirty: usize,
}

// Custom streams implement safe traits. Validate their counts before using
// them as slice bounds, pending offsets, or accounting deltas.
pub(crate) fn checked_io_count(result: io::Result<usize>, offered: usize) -> io::Result<usize> {
    match result {
        Ok(n) if n > offered => Err(io::ErrorKind::InvalidData.into()),
        other => other,
    }
}

/// Keep a failing transport callback local to the relay that invoked it.
/// The owner must retire that relay on error, including during setup.
pub(crate) fn guard_relay<T>(operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)).unwrap_or_else(|payload| {
        crate::common::drop_panic_payload(payload);
        tracing::error!("TCP relay panicked, closing both endpoints");
        Err(io::Error::other("TCP relay panicked"))
    })
}

/// Equivalent to `Write::write_all` for a transport whose byte counts must be
/// checked before using them to advance the remaining slice.
pub(crate) fn write_all_checked(
    dst: &mut (impl Write + ?Sized),
    mut bytes: &[u8],
) -> io::Result<()> {
    while !bytes.is_empty() {
        match checked_io_count(dst.write(bytes), bytes.len()) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

impl Drop for RelayBuffer<'_> {
    fn drop(&mut self) {
        self.bytes[..self.dirty].fill(0);
        let mut cache = self.pool.cache.lock();
        cache.in_use -= 1;
        if cache.free.len() < RELAY_CACHE_BYTES / self.pool.size {
            cache.free.push(std::mem::take(&mut self.bytes));
        }
    }
}

/// Read timeout the relay installs on a **serialized** side — one that has no
/// [`SharedStream`] and therefore has to hand a lock over.
///
/// A side whose read and write need `&mut` on the same object is shared behind
/// a mutex. If a thread blocked in `read()` while holding that mutex
/// indefinitely, the *other* thread could never write to the same stream — a
/// lock-ordering deadlock the moment one side has data while the other is idle.
/// A short read timeout bounds every lock hold, so the mutex is guaranteed to
/// be released within one interval and the other direction's write gets through
/// within that window. This is what makes the serialized relay deadlock-free by
/// construction.
///
/// The cost is the reason the concurrent path exists: this interval is a
/// poll in disguise, so it wakes both directions forever *and* delays the
/// opposite direction's write by up to its full length. It is only paid where
/// the transport leaves no alternative.
pub const RELAY_READ_POLL: Duration = Duration::from_millis(25);

/// Lock-fairness yield after an idle poll on a serialized side (see
/// [`RELAY_READ_POLL`]).
///
/// `std::sync::Mutex` handoff is not fair: after a read times out, a thread
/// re-locks its source stream almost instantly, which can starve the opposite
/// direction's writes for seconds on Linux. Sleeping for this window with the
/// lock released lets the other direction write through within a bounded time.
pub const RELAY_POLL_YIELD: Duration = Duration::from_millis(2);

/// Ceiling on a single relay write, on both the concurrent and the serialized
/// path.
///
/// A relay writes with the peer's backpressure, so a write is allowed to block
/// — but not forever: a peer that has stopped reading for this long has gone
/// away without saying so, and the connection is better torn down than held.
pub const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(60);

/// Stack budget for the extra worker used by blocking relay transports.
///
/// The copy loop's buffers are heap (`RELAY_BUF_SIZE` per direction), so the
/// stack only has to cover the deepest read/write frame in a protocol codec.
/// The default two-megabyte stack would reserve four times this per live
/// connection for headroom nothing uses; at a listener's budget of 2048 live
/// connections that is the difference between 4 GiB and 1 GiB of address space.
pub const RELAY_THREAD_STACK: usize = 512 * 1024;

static UPLOAD_WORKERS: std::sync::LazyLock<Arc<BlockingWorkers>> =
    std::sync::LazyLock::new(|| BlockingWorkers::new("corduit-relay-up", RELAY_THREAD_STACK));

/// A boxed synchronous duplex byte stream — the engine's canonical relay
/// type.
pub type BoxStream = Box<dyn SyncStream>;

/// A codec yielded for fairness and may have buffered input even when the
/// kernel reports no readable bytes.
#[derive(Debug)]
pub(crate) struct ReadBudget;

impl std::fmt::Display for ReadBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stream read budget exhausted")
    }
}

impl std::error::Error for ReadBudget {}

pub(crate) fn yield_read() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, ReadBudget)
}

const SHORT_READ: usize = 4096;

/// A short request often needs a reply. On Windows give the reverse direction
/// a turn without a speculative receive, even when this ends a framed record.
pub(crate) fn yield_after_read(bytes: usize) -> bool {
    cfg!(windows) && bytes < SHORT_READ
}

pub(crate) mod handshake;

/// A synchronous duplex byte stream with peer metadata and half-close.
pub trait SyncStream: Read + Write + Send {
    /// Multi-socket transports can interrupt pending I/O while later relay
    /// hops negotiate. The caller detaches the hook before returning the stream.
    fn setup_cancellation(&self) -> Option<CancellationToken> {
        None
    }

    /// Complete a deferred inbound handshake after the outbound is established,
    /// before any application byte or shared socket handle reaches the relay.
    fn on_relay_ready(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// The socket used for readiness notification, without duplicating its descriptor.
    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<PollSource> {
        None
    }

    /// Socket for a relay that can switch to nonblocking I/O. Implementors
    /// must keep the same socket for the lifetime of the relay and preserve
    /// partial read and write state across `WouldBlock`.
    #[doc(hidden)]
    fn relay_socket(&self) -> Option<&TcpStream> {
        None
    }

    /// Called once before nonblocking I/O begins on the relay socket.
    #[doc(hidden)]
    fn prepare_socket_relay(&mut self) {}

    /// The codec has buffered data to process even if the socket has no input
    /// queued. A partial frame alone must not request another polling turn.
    #[doc(hidden)]
    fn relay_buffered_read(&self) -> bool {
        false
    }

    /// Shut down the read, write or both halves of the transport, waking
    /// any operation blocked on the other thread. Transports that cannot
    /// half-close (TLS, WebSocket) leave this as a no-op.
    fn shutdown(&self, how: Shutdown) -> io::Result<()>;

    /// Finish the sending half while the serialized relay owns the codec.
    /// Framed transports can emit their end marker before continuing to read.
    fn finish_write(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    /// The remote address, if the transport exposes one.
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }

    /// ALPN selected by the TLS peer, when the transport exposes it.
    fn negotiated_protocol(&self) -> Option<Vec<u8>> {
        None
    }

    /// Enable TCP keepalive on an exposed underlying socket.
    fn enable_tcp_keepalive(&self) {}

    /// Bound how long a blocking read can hold the stream (see
    /// [`RELAY_READ_POLL`]). Transports without a socket underneath leave
    /// this as a no-op.
    ///
    /// Only consulted on the serialized path: a transport that offers a
    /// [`shared_handle`](Self::shared_handle) does not need its reads bounded
    /// at all.
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    /// Bound how long a blocking write can block. Default no-op.
    fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    /// A handle that can be read, written and shut down from more than one
    /// thread at the same time — the transport's own concurrency, not a lock
    /// on top of it.
    ///
    /// This is what lets [`relay`] stop serializing. Sharing one `&mut` stream
    /// between the two directions is the reason the relay has to bound every
    /// read; a handle is the same transport without that constraint, so a
    /// direction can park in a read for as long as it likes while the other
    /// writes.
    ///
    /// Returning `None` (the default) keeps the serialized path, which is the
    /// right answer for any transport whose read and write genuinely share
    /// mutable state — a TLS or AEAD record layer, a WebSocket frame codec.
    fn shared_handle(&self) -> Option<SharedStream> {
        None
    }
}

/// A transport that supports concurrent reading, writing and shutdown.
///
/// Every method takes `&self` on purpose: the point is that two relay
/// directions can hold the same handle and use it at the same time. An
/// implementation must therefore be `Send + Sync` and must not hold a lock
/// across anything that can block on the peer.
pub trait StreamHandle: Send + Sync {
    /// Opt in only if direct, nonblocking I/O on this socket is equivalent to
    /// the handle's read, write and shutdown methods, with no buffered bytes.
    #[cfg(any(unix, windows))]
    fn plain_tcp(&self) -> Option<&TcpStream> {
        None
    }

    /// Read whatever is available. May block.
    fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Write what the peer will accept; a short write is not an error.
    fn write_shared(&self, buf: &[u8]) -> io::Result<usize>;

    /// Release anything blocked on this transport.
    fn shutdown_shared(&self, how: Shutdown) -> io::Result<()>;
}

/// A cheap, cloneable handle to a transport that supports concurrent use.
///
/// See [`SyncStream::shared_handle`]. Cloning is an `Arc` bump, so a relay can
/// hand a copy to each direction and to the cancellation hook without copying
/// the transport.
#[derive(Clone)]
pub struct SharedStream(Arc<dyn StreamHandle>);

impl SharedStream {
    /// Wrap a transport handle.
    pub fn new<H: StreamHandle + 'static>(handle: H) -> Self {
        Self(Arc::new(handle))
    }

    pub(crate) fn from_arc(handle: Arc<dyn StreamHandle>) -> Self {
        Self(handle)
    }

    /// Read whatever is available. May block for as long as the peer takes.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_shared(buf)
    }

    /// Write what the peer will accept; a short write is not an error.
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_shared(buf)
    }

    /// Release anything blocked on this transport.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.0.shutdown_shared(how)
    }
}

/// Whether a failed half-close really left the half open.
///
/// Half-closing is idempotent by intent but not by API: macOS answers a
/// repeated `shutdown(Write)` with `ENOTCONN` (`NotConnected`) where Linux and
/// Windows return success, and a peer that vanished can surface a reset or a
/// broken pipe instead. In all of those cases the half is already unusable —
/// the state the caller asked for — so a relay teardown must not report them
/// as failures.
pub fn is_benign_shutdown_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// [`SyncStream::shutdown`] that treats an already-closed half as success.
///
/// Streams that *wrap* a transport (VMess, Shadowsocks, WebSocket, TLS with a
/// socket half-close hook) forward to something that does not necessarily go
/// through [`SyncStream for TcpStream`], so they apply the same tolerance
/// here instead of relying on the socket implementation.
pub fn shutdown_lenient(stream: &dyn SyncStream, how: Shutdown) -> io::Result<()> {
    match stream.shutdown(how) {
        Err(error) if is_benign_shutdown_error(&error) => Ok(()),
        other => other,
    }
}

/// A stream with bytes that are already off the wire.
///
/// Any protocol that reads a preamble and then hands the socket over — an
/// HTTP `CONNECT` response, a `Banner`-first service behind a proxy — faces
/// the same hazard: the read that finds the end of the preamble can only be
/// satisfied by a buffer, and a buffer that is dropped takes whatever it read
/// past the delimiter with it. That data is gone: the peer already sent it and
/// will not send it again, so a MySQL handshake or an SMTP banner disappears
/// and the connection stalls until it times out.
///
/// `PrefixedStream` is the fix. The over-read bytes are kept and served
/// before the inner stream is touched again, so the caller can hand out a
/// stream that starts exactly where the preamble ended.
pub struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: BoxStream,
}

impl PrefixedStream {
    /// Wrap `inner`, serving `prefix` first.
    pub fn new(prefix: Vec<u8>, inner: BoxStream) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    /// Bytes still waiting to be delivered.
    pub fn remaining(&self) -> usize {
        self.prefix.len() - self.offset
    }

    /// The wrapped transport, with the prefix still undelivered if there is
    /// any. Callers that need the raw transport must have drained the prefix
    /// first, or use [`PrefixedStream::remaining`] to check.
    pub fn into_inner(mut self) -> (Vec<u8>, BoxStream) {
        if self.offset != 0 {
            self.prefix.drain(..self.offset);
        }
        (self.prefix, self.inner)
    }
}

impl Read for PrefixedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let n = (self.prefix.len() - self.offset).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            if self.offset == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl Write for PrefixedStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl SyncStream for PrefixedStream {
    fn relay_socket(&self) -> Option<&TcpStream> {
        self.inner.relay_socket()
    }

    fn prepare_socket_relay(&mut self) {
        self.inner.prepare_socket_relay();
    }

    fn relay_buffered_read(&self) -> bool {
        self.offset < self.prefix.len() || self.inner.relay_buffered_read()
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<PollSource> {
        self.inner.poll_source()
    }

    fn finish_write(&mut self) -> io::Result<()> {
        self.inner.finish_write()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.shutdown(how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr()
    }

    fn enable_tcp_keepalive(&self) {
        self.inner.enable_tcp_keepalive();
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    /// Deliberately `None`: the whole point of this wrapper is that `read`
    /// must run before the inner stream does. Handing out the inner transport's
    /// handle would let a relay read around the prefix, and the prefix is
    /// exactly the bytes the peer is waiting on. The serialized relay path
    /// calls `Read` here, which is correct.
    fn shared_handle(&self) -> Option<SharedStream> {
        None
    }
}

impl StreamHandle for TcpStream {
    #[cfg(any(unix, windows))]
    fn plain_tcp(&self) -> Option<&TcpStream> {
        Some(self)
    }

    /// `Read` is implemented for `&TcpStream` precisely so a socket can be read
    /// from one thread and written from another without a lock: the two
    /// operations touch the same file description but not the same state.
    fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut socket = self;
        socket.read(buf)
    }

    fn write_shared(&self, buf: &[u8]) -> io::Result<usize> {
        let mut socket = self;
        socket.write(buf)
    }

    fn shutdown_shared(&self, how: Shutdown) -> io::Result<()> {
        let result = shutdown_tcp(self, how);
        // Winsock may leave an issued recv blocked after shutdown. Full
        // teardown owns that I/O; a half-close leaves the other direction live.
        #[cfg(windows)]
        if how == Shutdown::Both {
            cancel_socket_io(self);
        }
        result
    }
}

fn shutdown_tcp(socket: &TcpStream, how: Shutdown) -> io::Result<()> {
    #[cfg(target_vendor = "apple")]
    if how != Shutdown::Both {
        allow_timeouts_after_shutdown(socket);
    }
    match TcpStream::shutdown(socket, how) {
        Err(error) if is_benign_shutdown_error(&error) => Ok(()),
        other => other,
    }
}

#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn allow_timeouts_after_shutdown(socket: &TcpStream) {
    use std::os::fd::AsRawFd;

    const SONPX_SETOPTSHUT: u32 = 1;
    // Arm this before our FIN so a framed relay can refresh its read timeout
    // while consuming data queued before the peer's FIN.
    let extensions = [SONPX_SETOPTSHUT, SONPX_SETOPTSHUT];
    // SAFETY: The borrowed stream owns the descriptor for this call. Darwin's
    // so_np_extensions consists of two u32 fields in flags, mask order.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NP_EXTENSIONS,
            extensions.as_ptr().cast(),
            std::mem::size_of_val(&extensions) as libc::socklen_t,
        )
    };
    if result != 0 {
        tracing::trace!(error = %io::Error::last_os_error(), "Could not allow a TCP timeout update after shutdown");
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn cancel_socket_io(socket: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::{Foundation::HANDLE, System::IO::CancelIoEx};
    // SAFETY: The stream keeps its Winsock handle live during the call. A null
    // OVERLAPPED selects pending I/O on that handle.
    let _ = unsafe { CancelIoEx(HANDLE(socket.as_raw_socket() as *mut _), None) };
}

impl SyncStream for TcpStream {
    fn relay_socket(&self) -> Option<&TcpStream> {
        Some(self)
    }

    /// Best-effort half-close, exactly as the trait promises: a repeated
    /// `shutdown(Write)` is `ENOTCONN` on macOS and a vanished peer can answer
    /// with a reset, but neither leaves the half usable.
    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        shutdown_tcp(self, how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        TcpStream::peer_addr(self).ok()
    }

    fn enable_tcp_keepalive(&self) {
        crate::common::socket::enable_tcp_keepalive(self);
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    /// A socket qualifies, and the handle is a duplicated descriptor pointing
    /// at the same connection. `SO_RCVTIMEO`/`SO_SNDTIMEO` are properties of
    /// the socket, not of the descriptor, so timeouts set through this handle
    /// or the original still agree.
    fn shared_handle(&self) -> Option<SharedStream> {
        TcpStream::try_clone(self).ok().map(SharedStream::new)
    }
}

impl<T: SyncStream + ?Sized> SyncStream for &mut T {
    fn relay_socket(&self) -> Option<&TcpStream> {
        (**self).relay_socket()
    }

    fn prepare_socket_relay(&mut self) {
        (**self).prepare_socket_relay();
    }

    fn relay_buffered_read(&self) -> bool {
        (**self).relay_buffered_read()
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<PollSource> {
        (**self).poll_source()
    }

    fn on_relay_ready(&mut self) -> io::Result<()> {
        (**self).on_relay_ready()
    }

    fn finish_write(&mut self) -> io::Result<()> {
        (**self).finish_write()
    }

    fn negotiated_protocol(&self) -> Option<Vec<u8>> {
        (**self).negotiated_protocol()
    }

    fn enable_tcp_keepalive(&self) {
        (**self).enable_tcp_keepalive();
    }

    fn shared_handle(&self) -> Option<SharedStream> {
        (**self).shared_handle()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        (**self).shutdown(how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        (**self).peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        (**self).set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        (**self).set_write_timeout(timeout)
    }
}

/// Opaque readiness handle. I/O must still go through the owning codec.
#[cfg(any(unix, windows))]
pub struct PollSource(pub(crate) Arc<TcpStream>);

impl SyncStream for Box<dyn SyncStream> {
    fn relay_socket(&self) -> Option<&TcpStream> {
        (**self).relay_socket()
    }

    fn prepare_socket_relay(&mut self) {
        (**self).prepare_socket_relay();
    }

    fn relay_buffered_read(&self) -> bool {
        (**self).relay_buffered_read()
    }

    fn setup_cancellation(&self) -> Option<CancellationToken> {
        (**self).setup_cancellation()
    }

    fn on_relay_ready(&mut self) -> io::Result<()> {
        (**self).on_relay_ready()
    }

    fn finish_write(&mut self) -> io::Result<()> {
        (**self).finish_write()
    }

    #[cfg(any(unix, windows))]
    fn poll_source(&self) -> Option<PollSource> {
        (**self).poll_source()
    }

    fn negotiated_protocol(&self) -> Option<Vec<u8>> {
        (**self).negotiated_protocol()
    }

    fn enable_tcp_keepalive(&self) {
        (**self).enable_tcp_keepalive();
    }

    fn shared_handle(&self) -> Option<SharedStream> {
        (**self).shared_handle()
    }

    fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        (**self).shutdown(how)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        (**self).peer_addr()
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        (**self).set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        (**self).set_write_timeout(timeout)
    }
}

/// Statistics for one [`relay`] run.
#[derive(Debug, Default, Clone, Copy)]
pub struct RelayStats {
    /// Bytes copied client → server.
    pub up: u64,
    /// Bytes copied server → client.
    pub down: u64,
}

/// Copy `src` → `dst` until EOF on `src`, an error, or cancellation.
///
/// On EOF the write half of `dst` is shut down (half-close) so the peer
/// observes end-of-stream immediately while the reverse direction keeps
/// flowing. `WouldBlock`/`TimedOut` are treated as "nothing happened" —
/// the loop re-checks cancellation and keeps going.
#[cfg_attr(not(test), allow(dead_code))]
fn copy_one_way(
    src: &mut dyn Read,
    dst: &mut dyn Write,
    dst_shutdown: &mut dyn FnMut(),
    token: &CancellationToken,
    stats: &mut u64,
) -> io::Result<()> {
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    loop {
        if token.is_cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        match checked_io_count(src.read(&mut buf), buf.len()) {
            Ok(0) => {
                dst_shutdown();
                return Ok(());
            }
            Ok(n) => {
                write_all_checked(dst, &buf[..n])?;
                *stats += n as u64;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                std::thread::sleep(RELAY_POLL_YIELD);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// One end of a relay.
///
/// The distinction is the whole point of the relay's design: a side that can be
/// used concurrently needs no bound on its reads and no lock to hand over,
/// while a side that cannot still has to give the other direction a turn.
enum Side {
    /// The transport exposes a [`SharedStream`], so both directions can read
    /// and write it without coordinating. Reads may park indefinitely: nothing
    /// is held while they wait, and cancellation shuts the transport down.
    Shared(SharedStream),
    /// Read and write go through one object behind one lock, so every
    /// operation has to be bounded by [`RELAY_READ_POLL`].
    Serialized {
        stream: Mutex<BoxStream>,
        #[cfg(any(unix, windows))]
        socket: Option<PollSource>,
    },
}

impl Side {
    fn prepare(stream: BoxStream, shared: Option<SharedStream>) -> io::Result<Arc<Self>> {
        // An unbounded serialized read could hold the codec lock indefinitely.
        // Include poll_source in the same boundary as the timeout callbacks.
        guard_relay(|| {
            stream.set_read_timeout(shared.is_none().then_some(RELAY_READ_POLL))?;
            stream.set_write_timeout(Some(RELAY_WRITE_TIMEOUT))?;
            Ok(Arc::new(Self::new(stream, shared)))
        })
    }

    fn new(stream: BoxStream, shared: Option<SharedStream>) -> Self {
        match shared {
            Some(shared) => Side::Shared(shared),
            None => Side::Serialized {
                #[cfg(any(unix, windows))]
                socket: stream.poll_source(),
                stream: Mutex::new(stream),
            },
        }
    }

    /// Whether this side took the concurrent path. Test-only: the relay does
    /// not branch on it, it just behaves differently.
    #[cfg(test)]
    fn is_shared(&self) -> bool {
        matches!(self, Side::Shared(_))
    }

    /// Release anything parked on this side, in both directions.
    ///
    /// Cancel owned socket I/O directly when the codec exposes its handle.
    /// Other serialized transports can release their codec when its lock is free.
    fn release(&self) {
        // A failing shutdown must leave the caller free to wake the other side.
        let _ = guard_relay(|| {
            // The transport can supply the error payload as well as the callback.
            let _ = match self {
                Side::Shared(shared) => shared.shutdown(Shutdown::Both),
                #[cfg(any(unix, windows))]
                Side::Serialized {
                    socket: Some(socket),
                    ..
                } => socket.0.shutdown_shared(Shutdown::Both),
                Side::Serialized { stream, .. } => match stream.try_lock() {
                    Ok(guard) => shutdown_lenient(&**guard, Shutdown::Both),
                    Err(std::sync::TryLockError::Poisoned(error)) => {
                        shutdown_lenient(&**error.into_inner(), Shutdown::Both)
                    }
                    Err(std::sync::TryLockError::WouldBlock) => Ok(()),
                },
            };
            Ok(())
        });
    }

    fn finish_write(&self) -> io::Result<()> {
        match self {
            Side::Shared(shared) => shared.shutdown(Shutdown::Write),
            Side::Serialized { stream, .. } => lock_stream(stream).finish_write(),
        }
    }

    /// Read one chunk. `Ok(None)` means "nothing to move yet, and any lock has
    /// been given back" — never "spinning on an empty socket".
    fn read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self {
            Side::Shared(shared) => match checked_io_count(shared.read(buf), buf.len()) {
                Ok(n) => Ok(Some(n)),
                Err(e) if is_read_interval_elapsed(&e) => {
                    std::thread::sleep(RELAY_POLL_YIELD);
                    Ok(None)
                }
                Err(e) => Err(e),
            },
            Side::Serialized { stream, .. } => {
                let mut guard = lock_stream(stream);
                match checked_io_count(guard.read(buf), buf.len()) {
                    Ok(n) => Ok(Some(n)),
                    Err(e) if is_read_interval_elapsed(&e) => {
                        drop(guard);
                        std::thread::sleep(RELAY_POLL_YIELD);
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    fn write_all(&self, data: &[u8], control: &RelayControl) -> io::Result<()> {
        let mut written = 0;
        while written < data.len() {
            let result = match self {
                Side::Shared(shared) => {
                    control.check_running()?;
                    shared.write(&data[written..])
                }
                Side::Serialized { stream, .. } => {
                    let mut guard = lock_stream(stream);
                    control.check_running()?;
                    guard.write(&data[written..])
                }
            };
            match checked_io_count(result, data.len() - written) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "relay write made no progress",
                    ));
                }
                Ok(n) => {
                    written += n;
                    control.record_activity()?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => std::thread::yield_now(),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

struct RelayDeadline {
    at: Instant,
    expired: bool,
    timer: Option<TimerHandle>,
}

struct RelayControl {
    token: CancellationToken,
    finished: AtomicBool,
    sides: [Weak<Side>; 2],
    timeout: Duration,
    idle: parking_lot::Mutex<RelayDeadline>,
}

impl RelayControl {
    fn new(a: &Arc<Side>, b: &Arc<Side>, token: CancellationToken, timeout: Duration) -> Self {
        Self {
            token,
            finished: AtomicBool::new(false),
            sides: [Arc::downgrade(a), Arc::downgrade(b)],
            timeout,
            idle: parking_lot::Mutex::new(RelayDeadline {
                at: Instant::now() + timeout,
                expired: false,
                timer: None,
            }),
        }
    }

    fn arm_idle_timer(self: &Arc<Self>, idle: &mut RelayDeadline) {
        let weak = Arc::downgrade(self);
        let delay = idle.at.saturating_duration_since(Instant::now());
        idle.timer = Some(timer::after(delay, move || {
            if let Some(control) = weak.upgrade() {
                control.on_idle_timer();
            }
        }));
    }

    fn on_idle_timer(self: &Arc<Self>) {
        {
            let mut idle = self.idle.lock();
            if self.finished.load(Ordering::Acquire) {
                return;
            }
            if Instant::now() < idle.at {
                self.arm_idle_timer(&mut idle);
                return;
            }
            idle.expired = true;
            self.finished.store(true, Ordering::Release);
        }
        for side in self.sides.iter().filter_map(Weak::upgrade) {
            side.release();
        }
    }

    fn record_activity(&self) -> io::Result<()> {
        let mut idle = self.idle.lock();
        let now = Instant::now();
        if now >= idle.at {
            idle.expired = true;
            return Err(relay_idle_error());
        }
        idle.at = now + self.timeout;
        Ok(())
    }

    fn check_running(&self) -> io::Result<()> {
        if self.token.is_cancelled() || self.finished.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "relay cancelled",
            ));
        }
        Ok(())
    }

    /// Only the direction initiating shutdown owns the terminal I/O error.
    /// Releasing the partner can itself produce a socket error on Windows.
    fn stop(&self) -> bool {
        if self.finished.swap(true, Ordering::AcqRel) {
            return false;
        }
        for side in self.sides.iter().filter_map(Weak::upgrade) {
            side.release();
        }
        true
    }
}

fn relay_idle_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "relay idle timeout")
}

/// `true` when a bounded read reports that its interval elapsed.
///
/// Linux surfaces `SO_RCVTIMEO` as `EAGAIN`, Windows as `WSAETIMEDOUT`, so both
/// kinds have to count as "the clock ran out" for the serialized path to work
/// on every platform.
fn is_read_interval_elapsed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Take a serialized side's lock, tolerating poisoning: a panic in one
/// direction must not turn the other direction's teardown into a panic.
fn lock_stream(stream: &Mutex<BoxStream>) -> std::sync::MutexGuard<'_, BoxStream> {
    stream.lock().unwrap_or_else(|e| e.into_inner())
}

type PrefixCallback = Box<dyn FnMut(&[u8]) -> bool + Send + Sync>;

/// Observe only a bounded prefix. Remove the callback as soon as it fires.
#[derive(Default)]
pub(crate) struct PrefixObserver(Option<PrefixCallback>);

impl PrefixObserver {
    pub(crate) fn new<const N: usize>(consume: impl Fn(&[u8; N]) + Send + Sync + 'static) -> Self {
        let mut prefix = [0; N];
        let mut used = 0;
        Self(Some(Box::new(move |bytes| {
            let n = bytes.len().min(N - used);
            prefix[used..used + n].copy_from_slice(&bytes[..n]);
            used += n;
            if used == N {
                consume(&prefix);
                return true;
            }
            false
        })))
    }

    fn observe(&mut self, bytes: &[u8]) {
        if self.0.as_mut().is_some_and(|f| f(bytes)) {
            self.0 = None;
        }
    }
}

/// Per-chunk accounting for a relay, for callers that report traffic.
///
/// The callbacks run on the relay's own copy threads, once per chunk, so an
/// implementation has to be cheap and must not block: it is on the data path.
#[derive(Clone, Default)]
pub struct RelayAccounting {
    /// Bytes copied client → upstream.
    pub upstream: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    /// Bytes copied upstream → client.
    pub downstream: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

impl RelayAccounting {
    fn record(&self, upstream: bool, bytes: u64) {
        let hook = if upstream {
            self.upstream.as_ref()
        } else {
            self.downstream.as_ref()
        };
        if let Some(hook) = hook {
            hook(bytes);
        }
    }
}

/// Copy `src` to `dst` until a side finishes, the relay is cancelled, or a
/// transport fails.
///
/// `finished` is the partner's guarantee that it will stop. It is set on every
/// ending except a clean half-close, and it exists because releasing the other
/// side is best effort: [`Side::release`] cannot take a lock that a write is
/// holding, so "shut the partner down" is not something this function may
/// depend on for its own termination.
fn copy_direction(
    src: Arc<Side>,
    dst: Arc<Side>,
    control: &RelayControl,
    stats: Arc<Mutex<RelayStats>>,
    accounting: RelayAccounting,
    upstream: bool,
    mut prefix: PrefixObserver,
) -> io::Result<()> {
    let mut buf = RELAY_BUFFERS.borrow();
    // A custom transport can touch the entire slice even on an error.
    buf.dirty = buf.bytes.len();
    loop {
        if control.token.is_cancelled() {
            control.stop();
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        if control.finished.load(Ordering::Acquire) {
            return Ok(());
        }

        let n = match src.read(&mut buf.bytes) {
            Ok(Some(0)) => {
                if control.token.is_cancelled() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "relay cancelled",
                    ));
                }
                if !control.finished.load(Ordering::Acquire)
                    && let Err(error) = dst.finish_write()
                    && control.stop()
                {
                    return Err(error);
                }
                return Ok(());
            }
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                std::thread::yield_now();
                continue;
            }
            Err(e) => {
                return if control.stop() { Err(e) } else { Ok(()) };
            }
        };

        prefix.observe(&buf.bytes[..n]);
        if let Err(e) = dst.write_all(&buf.bytes[..n], control) {
            return if control.stop() { Err(e) } else { Ok(()) };
        }

        {
            let mut stats = stats.lock().unwrap_or_else(|e| e.into_inner());
            if upstream {
                stats.up += n as u64;
            } else {
                stats.down += n as u64;
            }
        }
        accounting.record(upstream, n as u64);
    }
}

/// Copy bytes both ways between two transports until a side finishes or the
/// token is cancelled, recording per-chunk accounting as it goes.
///
/// [`relay`] is the same function with the default accounting.
///
/// # Why this is not just a pair of bounded copies
///
/// Sharing one `&mut` stream between the two directions is what forces a bound
/// on every read: a direction parked in `read` would otherwise hold the lock
/// forever and the opposite direction could never write to the same transport.
/// That bound is a poll interval in disguise — it wakes the thread, hands the
/// lock over, and makes the opposite direction's write wait for it — so it sits
/// in the middle of a power/latency trade-off with no good setting: shortening
/// it costs wake-ups, lengthening it costs latency, and neither end is
/// acceptable.
///
/// A transport that offers a [`SharedStream`] removes the premise. Both
/// directions then hold a handle, with no lock held across a read. Both
/// directions share one idle deadline, refreshed by payload progress. The
/// timer and [`CancellationToken::on_cancel`] wake parked shared reads by
/// shutting down the transport. Serialized transports continue to use
/// bounded reads to give writes a turn.
///
/// The two are not exclusive: a relay between a plain socket and a wrapped
/// transport gets the lock-free direction on the socket side as well.
///
/// # Worker ownership
///
/// On Unix and Windows plain TCP and compatible framed streams run on the
/// calling thread using nonblocking I/O. A stalled write only pauses reads in
/// its own direction.
/// Other transports run uploads on a worker and downloads on the caller. An
/// error or panic releases both sides before the worker is joined.
pub fn relay_with(
    a: BoxStream,
    b: BoxStream,
    token: CancellationToken,
    accounting: RelayAccounting,
) -> io::Result<RelayStats> {
    relay_with_idle_timeout(
        a,
        b,
        token,
        accounting,
        RELAY_IDLE_TIMEOUT,
        Default::default(),
    )
}

pub(crate) fn relay_with_idle_timeout(
    a: BoxStream,
    b: BoxStream,
    token: CancellationToken,
    accounting: RelayAccounting,
    idle_timeout: Duration,
    prefixes: [PrefixObserver; 2],
) -> io::Result<RelayStats> {
    let (a_shared, b_shared) = guard_relay(|| {
        a.enable_tcp_keepalive();
        b.enable_tcp_keepalive();
        Ok((a.shared_handle(), b.shared_handle()))
    })?;

    #[cfg(any(unix, windows))]
    if let (Some(client), Some(server)) = (&a_shared, &b_shared)
        && let (Some(left), Some(right)) =
            guard_relay(|| Ok((client.0.plain_tcp(), server.0.plain_tcp())))?
    {
        drop((a, b));
        let handles = [Arc::downgrade(&client.0), Arc::downgrade(&server.0)];
        let _registration = token.on_cancel_scoped(move || {
            for socket in handles.iter().filter_map(Weak::upgrade) {
                let _ = guard_relay(|| {
                    let _ = socket.shutdown_shared(Shutdown::Both);
                    Ok(())
                });
            }
        });
        return tcp::relay([left, right], &token, &accounting, idle_timeout, prefixes);
    }

    #[cfg(any(unix, windows))]
    if guard_relay(|| Ok(a.relay_socket().is_some() && b.relay_socket().is_some()))? {
        return tcp::relay_framed([a, b], token, accounting, idle_timeout, prefixes);
    }

    let [upload_prefix, download_prefix] = prefixes;
    let a = Side::prepare(a, a_shared)?;
    let b = Side::prepare(b, b_shared)?;

    if token.is_cancelled() {
        a.release();
        b.release();
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "relay cancelled",
        ));
    }

    let control = Arc::new(RelayControl::new(&a, &b, token, idle_timeout));
    // The tracker can retain its token after the relay and its sockets are gone.
    let weak = Arc::downgrade(&control);
    let _registration = control.token.on_cancel_scoped(move || {
        if let Some(control) = weak.upgrade() {
            control.stop();
        }
    });
    control.arm_idle_timer(&mut control.idle.lock());

    let stats = Arc::new(Mutex::new(RelayStats::default()));
    let (complete, upstream) = std::sync::mpsc::sync_channel(1);
    let started = {
        let src = Arc::clone(&a);
        let dst = Arc::clone(&b);
        let stats = Arc::clone(&stats);
        let control = Arc::clone(&control);
        let accounting = accounting.clone();
        UPLOAD_WORKERS.dispatch(move || {
            let result = guard_relay(|| {
                copy_direction(src, dst, &control, stats, accounting, true, upload_prefix)
            });
            if result.is_err() {
                control.stop();
            }
            drop(control);
            let _ = complete.send(result);
        })
    };

    if let Err(error) = started {
        control.stop();
        return Err(error);
    }

    let downstream = guard_relay(|| {
        copy_direction(
            Arc::clone(&b),
            Arc::clone(&a),
            &control,
            Arc::clone(&stats),
            accounting,
            false,
            download_prefix,
        )
    });
    if downstream.is_err() {
        control.stop();
    }

    // Wait for completion before any `?`, so a panic can never return early and
    // strand the other direction.
    let up = upstream
        .recv()
        .map_err(|_| io::Error::other("upstream relay worker exited"))?;

    if control.token.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "relay cancelled",
        ));
    }
    if control.idle.lock().expired {
        return Err(relay_idle_error());
    }
    up.and(downstream)?;

    let stats = Arc::try_unwrap(stats)
        .map(|m| m.into_inner().unwrap_or_default())
        .unwrap_or_default();
    Ok(stats)
}

/// Copy bytes both ways between two transports, reporting nothing.
///
/// Shorthand for [`relay_with`] with the default accounting.
pub fn relay(a: BoxStream, b: BoxStream, token: CancellationToken) -> io::Result<RelayStats> {
    relay_with(a, b, token, RelayAccounting::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_half_close_is_delivered_after_a_concurrent_read() {
        let (socket, mut peer) = socket_pair();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let side = Arc::new(Side::Serialized {
            stream: Mutex::new(Box::new(socket)),
            #[cfg(any(unix, windows))]
            socket: None,
        });
        let Side::Serialized { stream, .. } = &*side else {
            unreachable!()
        };
        let guard = stream.lock().unwrap();
        let worker_side = side.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            worker_side.finish_write().unwrap();
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        drop(guard);
        worker.join().unwrap();
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0, "missing TCP FIN");
    }
    use std::io::Cursor;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct SignalIo {
        reads: AtomicUsize,
        writes: AtomicUsize,
        output: Mutex<Vec<u8>>,
        half_closed: AtomicBool,
        cancel_on_read: Option<CancellationToken>,
        cancel_on_write: Option<CancellationToken>,
    }

    impl StreamHandle for Arc<SignalIo> {
        fn read_shared(&self, buf: &mut [u8]) -> io::Result<usize> {
            if let Some(token) = &self.cancel_on_read {
                token.cancel();
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.reads.fetch_add(1, Ordering::Relaxed) {
                0 | 2 => Err(io::ErrorKind::Interrupted.into()),
                1 | 3 => {
                    buf[..4].copy_from_slice(b"data");
                    Ok(4)
                }
                _ => Ok(0),
            }
        }
        fn write_shared(&self, buf: &[u8]) -> io::Result<usize> {
            if let Some(token) = &self.cancel_on_write {
                token.cancel();
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self
                .writes
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(2)
            {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = buf.len().min(3);
            self.output.lock().unwrap().extend_from_slice(&buf[..n]);
            Ok(n)
        }
        fn shutdown_shared(&self, how: Shutdown) -> io::Result<()> {
            if how == Shutdown::Write {
                self.half_closed.store(true, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    struct SignalStream(Arc<SignalIo>);
    impl Read for SignalStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_shared(buf)
        }
    }
    impl Write for SignalStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write_shared(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl SyncStream for SignalStream {
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.0.shutdown_shared(how)
        }
    }
    fn signal_side(io: &Arc<SignalIo>, shared: bool) -> Arc<Side> {
        Arc::new(Side::new(
            Box::new(SignalStream(io.clone())),
            shared.then(|| SharedStream::new(io.clone())),
        ))
    }

    #[test]
    fn relay_retries_signals_without_losing_or_duplicating_bytes() {
        for shared in [false, true] {
            let src = Arc::new(SignalIo::default());
            let dst = Arc::new(SignalIo::default());
            let stats = Arc::new(Mutex::new(RelayStats::default()));
            let a = signal_side(&src, shared);
            let b = signal_side(&dst, shared);
            let control = RelayControl::new(&a, &b, CancellationToken::new(), RELAY_IDLE_TIMEOUT);
            copy_direction(
                a,
                b,
                &control,
                stats.clone(),
                RelayAccounting::default(),
                true,
                PrefixObserver::default(),
            )
            .unwrap();
            assert_eq!(*dst.output.lock().unwrap(), b"datadata");
            assert_eq!(stats.lock().unwrap().up, 8);
            assert!(dst.half_closed.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn signal_retries_still_observe_cancellation() {
        for shared in [false, true] {
            for during_write in [false, true] {
                let token = CancellationToken::new();
                let src = Arc::new(SignalIo {
                    cancel_on_read: (!during_write).then(|| token.clone()),
                    ..Default::default()
                });
                let dst = Arc::new(SignalIo {
                    cancel_on_write: during_write.then(|| token.clone()),
                    ..Default::default()
                });
                let a = signal_side(&src, shared);
                let b = signal_side(&dst, shared);
                let control = RelayControl::new(&a, &b, token, RELAY_IDLE_TIMEOUT);
                let error = copy_direction(
                    a,
                    b,
                    &control,
                    Arc::new(Mutex::new(RelayStats::default())),
                    RelayAccounting::default(),
                    true,
                    PrefixObserver::default(),
                )
                .unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(dst.output.lock().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn copy_one_way_half_closes_on_eof() {
        let token = CancellationToken::new();
        let mut src = Cursor::new(b"hello world".to_vec());
        let mut dst = Cursor::new(Vec::new());
        let mut closed = false;
        let mut stats = 0u64;
        {
            let mut hook = || closed = true;
            copy_one_way(&mut src, &mut dst, &mut hook, &token, &mut stats).unwrap();
        }
        assert!(closed);
        assert_eq!(stats, 11);
        assert_eq!(dst.into_inner(), b"hello world");
    }

    #[test]
    fn copy_one_way_stops_on_cancel() {
        let token = CancellationToken::new();
        token.cancel();
        let mut src = Cursor::new(vec![0u8; 1024]);
        let mut dst = Cursor::new(Vec::new());
        let mut hook = || {};
        let mut stats = 0u64;
        let res = copy_one_way(&mut src, &mut dst, &mut hook, &token, &mut stats);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    /// Only errors that mean "this half is already closed" are tolerated:
    /// a genuine failure still has to reach the caller.
    #[test]
    fn benign_shutdown_errors_are_the_already_closed_ones() {
        for kind in [
            io::ErrorKind::NotConnected,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert!(
                is_benign_shutdown_error(&io::Error::new(kind, "closed")),
                "{kind:?} means the half is already closed"
            );
        }
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::InvalidInput] {
            assert!(
                !is_benign_shutdown_error(&io::Error::new(kind, "real failure")),
                "{kind:?} must reach the caller"
            );
        }
    }

    /// A second `shutdown(Write)` must stay `Ok` (macOS: `ENOTCONN`) —
    /// including after the peer is gone, which is the state a relay teardown
    /// half-closes in.
    #[test]
    fn tcp_half_close_is_idempotent() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        drop(server);

        assert!(SyncStream::shutdown(&client, Shutdown::Write).is_ok());
        assert!(SyncStream::shutdown(&client, Shutdown::Write).is_ok());
        assert!(SyncStream::shutdown(&client, Shutdown::Both).is_ok());
    }

    #[test]
    fn tcp_can_rearm_read_timeout_after_both_fins() {
        let (client, mut server) = socket_pair();
        let mut client: BoxStream = Box::new(client);
        let budget = Some(Duration::from_secs(3));
        server.set_read_timeout(budget).unwrap();
        server.set_write_timeout(budget).unwrap();
        client.set_read_timeout(budget).unwrap();
        client.finish_write().unwrap();

        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        server.write_all(b"reply after FIN").unwrap();
        server.shutdown(Shutdown::Write).unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"reply after FIN");
        client.set_read_timeout(budget).unwrap();
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
    }

    /// A connected pair of loopback sockets, as a client/proxy or proxy/server
    /// pair looks to a relay.
    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let connector = std::thread::spawn(move || TcpStream::connect(addr).expect("connect"));
        let (accepted, _peer) = listener.accept().expect("accept");
        let connected = connector.join().expect("connect thread");
        (accepted, connected)
    }

    /// A plain socket must advertise the concurrent path, because that is what
    /// decides whether a relay polls or parks.
    #[test]
    fn a_socket_offers_a_shared_handle() {
        let (socket, _peer) = socket_pair();
        let mut stream: BoxStream = Box::new(socket);
        assert!(SyncStream::shared_handle(&&mut *stream).is_some());
        let handle = stream
            .shared_handle()
            .expect("a boxed socket is concurrent");
        let side = Side::new(stream, Some(handle));
        assert!(side.is_shared());
    }

    /// Bytes must cross a socket relay in both directions, and — the point of
    /// the change — the direction back towards the client must not wait for a
    /// poll interval, because no lock stands between it and the socket.
    #[test]
    fn socket_relay_moves_data_both_ways() {
        let (proxy_client_side, client_peer) = socket_pair();
        let (proxy_server_side, server_peer) = socket_pair();

        client_peer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("client timeout");
        server_peer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("server timeout");

        let token = CancellationToken::new();
        let relay_token = token.clone();
        let relayed = std::thread::spawn(move || {
            relay(
                Box::new(proxy_client_side),
                Box::new(proxy_server_side),
                relay_token,
            )
        });

        let mut client_reader = &client_peer;
        let mut server_reader = &server_peer;
        let mut client_writer = &client_peer;
        let mut server_writer = &server_peer;

        client_writer.write_all(b"ping").expect("write up");
        let mut buf = [0u8; 4];
        server_reader.read_exact(&mut buf).expect("read up");
        assert_eq!(&buf, b"ping");

        server_writer.write_all(b"pong").expect("write down");
        let mut buf = [0u8; 4];
        client_reader.read_exact(&mut buf).expect("read down");
        assert_eq!(&buf, b"pong");

        let _ = client_peer.shutdown(Shutdown::Both);
        let _ = server_peer.shutdown(Shutdown::Both);

        let stats = relayed
            .join()
            .expect("relay thread")
            .expect("a clean close is not a relay failure");
        assert_eq!(stats.up, 4, "upstream bytes");
        assert_eq!(stats.down, 4, "downstream bytes");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn blocked_tcp_upload_preserves_reverse_traffic_and_drains_before_fin() {
        let (a, mut client) = socket_pair();
        let (b, mut server) = socket_pair();
        socket2::SockRef::from(&b)
            .set_send_buffer_size(8192)
            .unwrap();
        for peer in [&client, &server] {
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            peer.set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let accounting = RelayAccounting {
            upstream: Some(Arc::new(move |n| {
                let _ = tx.try_send(n);
            })),
            downstream: None,
        };
        let worker = std::thread::spawn(move || {
            relay_with(
                Box::new(a),
                Box::new(b),
                CancellationToken::new(),
                accounting,
            )
        });
        let mut upload = client.try_clone().unwrap();
        let bytes: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        let sender = std::thread::spawn(move || {
            upload.write_all(&bytes).unwrap();
            upload.shutdown(Shutdown::Write).unwrap();
            bytes
        });
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        server.write_all(b"reply").unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"reply");
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        assert_eq!(received, sender.join().unwrap());
        let stats = worker.join().unwrap().unwrap();
        assert_eq!((stats.up, stats.down), (received.len() as u64, 5));
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn cancelling_a_backpressured_relay_after_half_close_releases_the_writer() {
        let (a, mut client) = socket_pair();
        let (b, server) = socket_pair();
        socket2::SockRef::from(&b)
            .set_send_buffer_size(4096)
            .unwrap();
        socket2::SockRef::from(&server)
            .set_recv_buffer_size(4096)
            .unwrap();
        let token = CancellationToken::new();
        let stop = token.clone();
        let worker = std::thread::spawn(move || relay(Box::new(a), Box::new(b), stop));
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(client.read(&mut [0]).unwrap(), 0);
        client.set_nonblocking(true).unwrap();
        let block = vec![0; 64 * 1024];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            match client.write(&block) {
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("client write failed: {e}"),
            }
        }
        std::thread::sleep(Duration::from_millis(50));
        token.cancel();
        let start = Instant::now();
        while !worker.is_finished() && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            worker.is_finished(),
            "cancel did not release a write-only wait"
        );
        assert_eq!(
            worker.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn quiet_socket_relays_time_out_and_close_both_peers() {
        let timeout = Duration::from_millis(160);
        for prefixed in [false, true] {
            let (a, mut client) = socket_pair();
            let (b, mut server) = socket_pair();
            let accepted = (!prefixed).then(|| a.try_clone().unwrap());
            let a: BoxStream = if prefixed {
                Box::new(PrefixedStream::new(Vec::new(), Box::new(a)))
            } else {
                Box::new(a)
            };
            for peer in [&client, &server] {
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            }
            let start = Instant::now();
            let worker = std::thread::spawn(move || {
                relay_with_idle_timeout(
                    a,
                    Box::new(b),
                    CancellationToken::new(),
                    RelayAccounting::default(),
                    timeout,
                    Default::default(),
                )
            });
            assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
            assert_eq!(server.read(&mut [0; 1]).unwrap(), 0);
            let error = worker.join().unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
            assert!(start.elapsed() >= timeout);
            if let Some(accepted) = accepted {
                assert!(socket2::SockRef::from(&accepted).keepalive().unwrap());
            }
        }
    }

    #[test]
    fn one_way_payload_after_half_close_refreshes_the_idle_deadline() {
        let timeout = Duration::from_millis(500);
        for upstream in [false, true] {
            let (a, client) = socket_pair();
            let (b, server) = socket_pair();
            let (mut sender, mut receiver) = if upstream {
                (client, server)
            } else {
                (server, client)
            };
            for peer in [&sender, &receiver] {
                peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            }
            let worker = std::thread::spawn(move || {
                relay_with_idle_timeout(
                    Box::new(a),
                    Box::new(b),
                    CancellationToken::new(),
                    RelayAccounting::default(),
                    timeout,
                    Default::default(),
                )
            });
            receiver.shutdown(Shutdown::Write).unwrap();
            assert_eq!(sender.read(&mut [0; 1]).unwrap(), 0);
            for byte in 0..8u8 {
                std::thread::sleep(Duration::from_millis(100));
                sender.write_all(&[byte]).unwrap();
                let mut payload = [0; 1];
                receiver.read_exact(&mut payload).unwrap();
                assert_eq!(payload, [byte]);
            }
            sender.shutdown(Shutdown::Write).unwrap();
            assert_eq!(receiver.read(&mut [0; 1]).unwrap(), 0);
            let stats = worker.join().unwrap().unwrap();
            assert_eq!(
                (stats.up, stats.down),
                if upstream { (8, 0) } else { (0, 8) }
            );
        }
    }

    #[test]
    fn relay_buffer_reuse_is_bounded_and_clears_previous_payload() {
        let pool = RelayBuffers::new(RELAY_BUF_SIZE);
        let max_cached = RELAY_CACHE_BYTES / RELAY_BUF_SIZE;
        let mut buffer = pool.borrow();
        let allocation = buffer.bytes.as_ptr();
        buffer.bytes.fill(42);
        buffer.dirty = buffer.bytes.len();
        drop(buffer);

        let reused = pool.borrow();
        assert_eq!(reused.bytes.as_ptr(), allocation);
        assert!(reused.bytes.iter().all(|&byte| byte == 0));
        let concurrent: Vec<_> = (0..max_cached).map(|_| pool.borrow()).collect();
        drop(concurrent);
        assert!(pool.try_borrow(1).is_none());
        drop(reused);
        assert_eq!(pool.cache.lock().free.len(), max_cached);
        assert!(pool.try_borrow(1).is_some());
    }

    /// Cancellation must wake parked reads without waiting for the idle deadline.
    #[test]
    fn cancel_releases_a_socket_relay() {
        let (proxy_client_side, _client_peer) = socket_pair();
        let (proxy_server_side, _server_peer) = socket_pair();

        let token = CancellationToken::new();
        let relay_token = token.clone();
        let relayed = std::thread::spawn(move || {
            relay(
                Box::new(proxy_client_side),
                Box::new(proxy_server_side),
                relay_token,
            )
        });

        std::thread::sleep(Duration::from_millis(50));
        let started = std::time::Instant::now();
        token.cancel();
        while !relayed.is_finished() && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            relayed.is_finished(),
            "cancellation depended on peer shutdown"
        );
        let outcome = relayed.join().expect("relay thread");
        assert!(outcome.is_err(), "a cancelled relay reports interruption");
    }

    /// A transport that has nothing to hand over until it is released, and that
    /// reports when it is finally dropped.
    ///
    /// `WouldBlock` rather than a parked syscall keeps the copy thread inside
    /// the relay's own loop, so the thread is alive for exactly as long as the
    /// relay owns it — which is the property under test. The drop flag is the
    /// only cross-platform way to tell a joined thread from a stray one: a
    /// thread that outlives `relay` still holds its `Arc<Side>`, and therefore
    /// still holds the transport. `reads` counts calls so a test can watch the
    /// poll rate instead of the CPU it burned.
    struct Parking {
        released: std::sync::Arc<std::sync::atomic::AtomicBool>,
        dropped: std::sync::Arc<std::sync::atomic::AtomicBool>,
        panic_on_read: bool,
        reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Read for Parking {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(
                !self.panic_on_read,
                "the upstream direction was told to panic"
            );
            if self.released.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(0);
            }
            Err(io::Error::new(io::ErrorKind::WouldBlock, "nothing yet"))
        }
    }

    impl Write for Parking {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Parking {
        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            self.released
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    impl Drop for Parking {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// A transport whose `write` parks until it is opened, and whose `read`
    /// never produces anything. It stands in for a transport whose write is
    /// blocked on a peer that has stopped reading — the case that holds a
    /// serialized side's lock for up to `RELAY_WRITE_TIMEOUT`.
    struct Gate {
        state: std::sync::Mutex<GateState>,
        cv: std::sync::Condvar,
    }

    #[derive(Default)]
    struct GateState {
        entered: bool,
        opened: bool,
    }

    impl Gate {
        fn new() -> Self {
            Self {
                state: std::sync::Mutex::new(GateState::default()),
                cv: std::sync::Condvar::new(),
            }
        }

        fn wait_until_entered(&self, timeout: Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            while !state.entered {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return false;
                }
                let (guard, _) = self
                    .cv
                    .wait_timeout(state, left)
                    .unwrap_or_else(|e| e.into_inner());
                state = guard;
            }
            true
        }

        fn open(&self) {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).opened = true;
            self.cv.notify_all();
        }

        fn enter_and_wait(&self) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.entered = true;
            self.cv.notify_all();
            while !state.opened {
                state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    struct GateTransport(Arc<Gate>);

    impl Read for GateTransport {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "nothing yet"))
        }
    }

    impl Write for GateTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.enter_and_wait();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for GateTransport {
        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    /// A transport with a fixed number of bytes to give, then nothing.
    struct Slab {
        left: usize,
    }

    impl Slab {
        fn new(left: usize) -> Self {
            Self { left }
        }
    }

    impl Read for Slab {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.left.min(buf.len());
            self.left -= n;
            if n == 0 {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "drained"))
            } else {
                Ok(n)
            }
        }
    }

    impl Write for Slab {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Slab {
        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    /// Cancelling must not wait for a write to finish.
    ///
    /// The cancellation contract is that a hook *releases* a blocked worker
    /// rather than waiting for one, and `cancel()` runs its hooks on the thread
    /// that called it — which for a teardown is the thread every other
    /// connection is waiting on. A serialized side holds its lock across a
    /// write bounded by `RELAY_WRITE_TIMEOUT`, so a release that took that lock
    /// would park the canceller for up to a minute.
    ///
    /// Nothing depends on that release for liveness: a serialized read is
    /// bounded by `RELAY_READ_POLL`, and both directions watch the finished
    /// flag, so the partner still leaves on its own.
    #[test]
    fn cancel_does_not_wait_for_a_write_holding_the_relay_lock() {
        let gate = Arc::new(Gate::new());

        let token = CancellationToken::new();
        let cancel_from = token.clone();
        let relay_gate = Arc::clone(&gate);
        let relay_thread = std::thread::spawn(move || {
            let source: BoxStream = Box::new(Slab::new(8));
            let sink: BoxStream = Box::new(GateTransport(relay_gate));
            relay(source, sink, cancel_from)
        });

        assert!(
            gate.wait_until_entered(Duration::from_secs(5)),
            "the relay never reached the write"
        );
        let opener = {
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                gate.open();
            })
        };

        let started = std::time::Instant::now();
        token.cancel();
        let elapsed = started.elapsed();

        opener.join().expect("opener thread");
        let outcome = relay_thread.join().expect("relay thread");

        assert!(outcome.is_err(), "cancellation is reported as an error");
        assert!(
            elapsed < Duration::from_secs(1),
            "cancel() waited {elapsed:?}: it took a lock a write was holding"
        );
    }

    /// A direction that unwinds must not leave its partner parked.
    ///
    /// This is the leak that turned into a storm on device: `relay_with`
    /// returned on the panicking join without joining the other thread, so that
    /// thread kept both transports (and their sockets) for the life of the
    /// process, and a failing spawn did the same to a thread that had not even
    /// started working yet. Both transports being dropped is the proof that no
    /// thread is still holding them.
    ///
    /// Both shapes are run: a panic in the spawned direction and a panic in
    /// the direction that runs on the caller's thread. Each has to release the
    /// survivor before unwinding, or the survivor parks in a read that never
    /// returns and this test hangs instead of failing.
    #[test]
    fn a_panicking_direction_does_not_strand_its_partner() {
        for panic_on_upstream in [true, false] {
            let up_dropped = Arc::new(AtomicBool::new(false));
            let down_dropped = Arc::new(AtomicBool::new(false));

            let upstream: BoxStream = Box::new(Parking {
                released: Arc::new(AtomicBool::new(false)),
                dropped: Arc::clone(&up_dropped),
                panic_on_read: panic_on_upstream,
                reads: Arc::new(AtomicUsize::new(0)),
            });
            let downstream: BoxStream = Box::new(Parking {
                released: Arc::new(AtomicBool::new(false)),
                dropped: Arc::clone(&down_dropped),
                panic_on_read: !panic_on_upstream,
                reads: Arc::new(AtomicUsize::new(0)),
            });

            let outcome = relay(upstream, downstream, CancellationToken::new());

            assert!(
                outcome.is_err(),
                "a panicking direction has to fail the relay (panic_on_upstream={panic_on_upstream})"
            );
            assert!(
                up_dropped.load(Ordering::SeqCst),
                "the upstream transport is still owned by a live thread \
                 (panic_on_upstream={panic_on_upstream})"
            );
            assert!(
                down_dropped.load(Ordering::SeqCst),
                "the downstream transport is still owned by a live thread \
                 (panic_on_upstream={panic_on_upstream})"
            );
        }
    }

    /// A relay that never sees data must poll, not spin: the no-progress path
    /// has to sleep, so a silent connection costs a wake-up per poll interval
    /// rather than a saturated core.
    ///
    /// These mock reads immediately report WouldBlock. Side::read yields for
    /// RELAY_POLL_YIELD on each call, so the count remains bounded even without
    /// a socket timeout. Read counts exclude CPU used by other tests.
    #[test]
    fn a_silent_relay_parks_between_polls() {
        let upstream_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let downstream_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream: BoxStream = Box::new(Parking {
            released: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dropped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            panic_on_read: false,
            reads: std::sync::Arc::clone(&upstream_reads),
        });
        let downstream: BoxStream = Box::new(Parking {
            released: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dropped: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            panic_on_read: false,
            reads: std::sync::Arc::clone(&downstream_reads),
        });

        let token = CancellationToken::new();
        let relay_token = token.clone();
        let relayed = std::thread::spawn(move || relay(upstream, downstream, relay_token));

        // Let both directions settle into their loops, then sample the rate.
        std::thread::sleep(Duration::from_millis(50));
        let count = || {
            upstream_reads.load(std::sync::atomic::Ordering::SeqCst)
                + downstream_reads.load(std::sync::atomic::Ordering::SeqCst)
        };
        let before = count();
        std::thread::sleep(Duration::from_millis(300));
        let reads = count().saturating_sub(before);

        token.cancel();
        let _ = relayed.join().expect("relay thread");

        assert!(
            reads < 2_000,
            "a silent relay read {reads} times in 300 ms: the no-progress path is not sleeping"
        );
    }

    /// A stream that hands out fixed bytes and then EOFs, refusing to be read
    /// again once drained.
    struct Chunk {
        data: std::collections::VecDeque<u8>,
        writes: Arc<Mutex<Vec<u8>>>,
    }

    impl Chunk {
        fn new(data: &[u8]) -> (Self, Arc<Mutex<Vec<u8>>>) {
            let writes = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    data: data.iter().copied().collect(),
                    writes: writes.clone(),
                },
                writes,
            )
        }
    }

    impl Read for Chunk {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.data.len().min(buf.len());
            for slot in buf.iter_mut().take(n) {
                *slot = self.data.pop_front().expect("len checked");
            }
            Ok(n)
        }
    }

    impl Write for Chunk {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes
                .lock()
                .expect("test lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Chunk {
        fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn extracting_a_prefixed_stream_reuses_the_allocation_and_only_returns_unread_bytes() {
        for n in [0, 2, 4] {
            let (inner, _) = Chunk::new(b"body");
            let prefix = b"head".to_vec();
            let ptr = prefix.as_ptr();
            let mut stream = PrefixedStream::new(prefix, Box::new(inner));
            stream.read_exact(&mut [0; 4][..n]).unwrap();
            let (rest, mut inner) = stream.into_inner();
            assert_eq!(rest, &b"head"[n..]);
            if n < 4 {
                assert_eq!(rest.as_ptr(), ptr);
            }
            let mut body = [0; 4];
            inner.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"body");
        }
    }

    #[test]
    fn a_prefixed_stream_serves_the_prefix_before_the_transport() {
        let (inner, _) = Chunk::new(b"world");
        let mut stream = PrefixedStream::new(b"hello ".to_vec(), Box::new(inner));
        assert_eq!(stream.remaining(), 6);

        let mut all = Vec::new();
        stream.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"hello world");
        assert_eq!(stream.remaining(), 0);
    }

    #[test]
    fn a_prefix_is_delivered_across_short_reads_without_loss() {
        let (inner, _) = Chunk::new(b"abcdef");
        let mut stream = PrefixedStream::new(b"0123".to_vec(), Box::new(inner));

        let mut got = Vec::new();
        for _ in 0..6 {
            let mut one = [0u8; 1];
            if stream.read(&mut one).unwrap() == 0 {
                break;
            }
            got.push(one[0]);
        }
        assert_eq!(got, b"0123ab");
    }

    #[test]
    fn writes_bypass_the_prefix_and_reach_the_transport() {
        let (inner, writes) = Chunk::new(b"");
        let mut stream = PrefixedStream::new(b"held".to_vec(), Box::new(inner));
        stream.write_all(b"outgoing").unwrap();
        assert_eq!(&writes.lock().expect("test lock")[..], b"outgoing");
        assert_eq!(stream.remaining(), 4, "writing must not consume the prefix");
    }

    /// The relay prefers a transport's own concurrency over a lock, so a
    /// wrapper that skipped this would let a shared-handle relay read *around*
    /// the prefix — and the prefix is data the peer is already waiting for.
    #[test]
    fn a_prefixed_stream_refuses_to_offer_a_shared_handle() {
        let (left, _right) = socket_pair();
        let mut stream = PrefixedStream::new(b"x".to_vec(), Box::new(left));
        assert!(stream.shared_handle().is_none());
        let mut one = [0u8; 1];
        assert_eq!(stream.read(&mut one).unwrap(), 1);
        assert_eq!(one[0], b'x');
    }
}
