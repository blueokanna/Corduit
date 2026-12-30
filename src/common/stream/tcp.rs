//! Readiness-driven TCP for blocking callers and shared relay workers. Only unsent
//! bytes pin a buffer across readiness waits.

#[cfg(all(windows, feature = "relay-diagnostics"))]
mod probe;
#[cfg(all(windows, feature = "relay-diagnostics"))]
pub use probe::{WindowsRelayIoStats, windows_relay_io_stats};
mod pool;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod splice;
pub(crate) use pool::{handoff_framed, handoff_tcp};

use super::{
    BoxStream, CancellationToken, RELAY_WRITE_TIMEOUT, RelayAccounting, RelayBuffer, RelayBuffers,
    RelayStats, StreamHandle, SyncStream, relay_idle_error,
};
use crate::common::readiness::{self, Events};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

static TCP_BUFFERS: RelayBuffers = RelayBuffers::new(32 * 1024);
// Keep both busy and idle bulk storage within the same process-wide budget.
// Windows reserves half for long single-stream reads and half for one-MSS
// transfers. No lease is pinned to an idle connection.
const BULK_SIZE: usize = if cfg!(windows) { 128 * 1024 } else { 64 * 1024 };
static BULK_BUFFERS: RelayBuffers = RelayBuffers::new(BULK_SIZE);
const BURST: usize = 512 * 1024 / BULK_SIZE;

#[cfg(windows)]
static SEGMENT_BUFFERS: RelayBuffers = RelayBuffers::new(BULK_SIZE / 2);

#[cfg(windows)]
fn borrow_bulk<'a>(
    limit: usize,
    full: &'a RelayBuffers,
    segment: &'a RelayBuffers,
) -> Option<RelayBuffer<'a>> {
    const HALF: usize = super::RELAY_CACHE_BYTES / 2;
    let wide = || full.try_borrow(HALF / full.size);
    let narrow = || segment.try_borrow(HALF / segment.size);
    if limit <= segment.size {
        narrow().or_else(wide)
    } else {
        wide().or_else(narrow)
    }
}

const INITIAL_POLL_BACKOFF: Duration = Duration::from_millis(5);
const MAX_POLL_BACKOFF: Duration = Duration::from_millis(100);

struct PollBackoff(Duration);

impl PollBackoff {
    fn new() -> Self {
        Self(INITIAL_POLL_BACKOFF)
    }

    fn waiting_for_resources(&self) -> bool {
        self.0 > INITIAL_POLL_BACKOFF
    }

    fn complete<T>(
        &mut self,
        result: io::Result<T>,
        deadline: Instant,
        wait: impl FnOnce(Duration),
    ) -> io::Result<Option<T>> {
        match result {
            Ok(value) => {
                self.0 = INITIAL_POLL_BACKOFF;
                Ok(Some(value))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
            Err(error) if readiness::temporarily_unavailable(&error) => {
                if !self.waiting_for_resources() {
                    tracing::warn!(%error, "TCP relay waiting for polling resources");
                }
                let delay = self
                    .0
                    .min(deadline.saturating_duration_since(Instant::now()));
                self.0 = (2 * self.0).min(MAX_POLL_BACKOFF);
                if !delay.is_zero() {
                    wait(delay);
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// Scratch state belongs to the polling loop, never to an idle connection.
#[derive(Default)]
struct Pump {
    #[cfg(all(windows, feature = "relay-diagnostics"))]
    probe: probe::Probe,
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    splice: splice::Cache,
}

struct Pending {
    buf: RelayBuffer<'static>,
    offset: usize,
    end: usize,
    deadline: Instant,
    #[cfg(all(windows, feature = "relay-diagnostics"))]
    started: Instant,
}

#[derive(Default)]
struct Direction {
    pending: Option<Pending>,
    prefix: super::PrefixObserver,
    eof: bool,
    bulk: bool,
    #[cfg(windows)]
    loopback_mss: Option<std::num::NonZeroU16>,
    #[cfg(windows)]
    short_frame: bool,
    transferred: u64,
}

trait Endpoint: Read + Write {
    const PLAIN_TCP: bool = false;

    fn read_chunk(&mut self, buf: &mut RelayBuffer<'_>, size: usize) -> io::Result<usize> {
        // A wrapper may have touched the full slice before a short read, an
        // error or a panic. Mark it before entering external code so Drop also
        // clears those bytes during unwinding. TCP only fills the returned prefix.
        let bytes = &mut buf.bytes[..size];
        if !Self::PLAIN_TCP {
            buf.dirty = buf.dirty.max(size);
        }
        let n = super::checked_io_count(self.read(bytes), size)?;
        if Self::PLAIN_TCP {
            buf.dirty = buf.dirty.max(n);
        }
        Ok(n)
    }

    fn write_chunk(&mut self, bytes: &[u8]) -> io::Result<usize> {
        super::checked_io_count(self.write(bytes), bytes.len())
    }

    fn finish_send(&mut self) -> io::Result<()>;

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn splice_socket(&self) -> Option<&TcpStream> {
        None
    }
}

impl Endpoint for &TcpStream {
    const PLAIN_TCP: bool = true;

    fn finish_send(&mut self) -> io::Result<()> {
        self.shutdown_shared(Shutdown::Write)
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    fn splice_socket(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl Endpoint for BoxStream {
    fn finish_send(&mut self) -> io::Result<()> {
        self.finish_write()
    }
}

impl Direction {
    fn interest(&self, reverse: &Self) -> Events {
        Events {
            read: !self.eof && self.pending.is_none(),
            write: reverse.pending.is_some(),
        }
    }

    fn pump<S: Endpoint>(
        &mut self,
        src: &mut S,
        dst: &mut S,
        token: &CancellationToken,
        _pump: &mut Pump,
    ) -> io::Result<()> {
        #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
        if self.bulk
            && self.pending.is_none()
            && self.prefix.0.is_none()
            && let (Some(src), Some(dst)) = (src.splice_socket(), dst.splice_socket())
            && _pump.splice.transfer(self, src, dst, token)?
        {
            return Ok(());
        }
        #[cfg(windows)]
        let limit = pool::read_limit(self.bulk, self.loopback_mss);
        let burst = BURST;
        #[cfg(windows)]
        let burst = if S::PLAIN_TCP && limit <= SEGMENT_BUFFERS.size {
            // One-MSS reads should get the same byte budget as wide reads.
            // Even when the pool is busy, a turn remains bounded to eight iterations.
            2 * burst
        } else {
            burst
        };
        let mut scratch: Option<RelayBuffer<'static>> = None;
        // Cap the burst so other tunnels and the reverse direction get a turn.
        for _ in 0..burst {
            if token.is_cancelled() {
                break;
            }
            if self.pending.is_none() {
                let mut buf = scratch.take().unwrap_or_else(|| {
                    // Backpressured downloads cannot grow the bulk pool.
                    if self.bulk {
                        #[cfg(windows)]
                        let buffer = borrow_bulk(limit, &BULK_BUFFERS, &SEGMENT_BUFFERS);
                        #[cfg(not(windows))]
                        let buffer = BULK_BUFFERS.try_borrow(super::RELAY_CACHE_BYTES / BULK_SIZE);
                        if let Some(buf) = buffer {
                            return buf;
                        }
                        #[cfg(all(windows, feature = "relay-diagnostics"))]
                        if let Some(stats) = &mut _pump.probe.stats {
                            stats.bulk_buffer_misses += 1;
                        }
                    }
                    TCP_BUFFERS.borrow()
                });
                let size = buf.bytes.len();
                #[cfg(windows)]
                let size = if !S::PLAIN_TCP && self.short_frame {
                    // The whole slice exposed to a codec must be scrubbed on
                    // return. A full read immediately restores the usual size.
                    size.min(super::SHORT_READ)
                } else {
                    size.min(limit)
                };
                #[cfg(all(windows, feature = "relay-diagnostics"))]
                if let Some(stats) = &mut _pump.probe.stats {
                    stats.read_calls += 1;
                }
                let end = match src.read_chunk(&mut buf, size) {
                    Ok(0) => {
                        self.eof = true;
                        return dst.finish_send();
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                #[cfg(windows)]
                if !S::PLAIN_TCP {
                    self.short_frame = super::yield_after_read(end);
                }
                self.prefix.observe(&buf.bytes[..end]);
                // The common case needs neither a write deadline nor a retained buffer.
                let result = dst.write_chunk(&buf.bytes[..end]);
                #[cfg(all(windows, feature = "relay-diagnostics"))]
                if let Some(stats) = &mut _pump.probe.stats {
                    stats.write(&result, end);
                }
                let offset = match result {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(n) => {
                        self.transferred += n as u64;
                        if n == end {
                            self.bulk = S::PLAIN_TCP
                                && self.transferred >= 256 * 1024
                                && end >= TCP_BUFFERS.size / 2;
                            if super::yield_after_read(end) {
                                break;
                            }
                            scratch = Some(buf);
                            continue;
                        }
                        n
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        0
                    }
                    Err(e) => return Err(e),
                };
                self.bulk = false;
                let started = Instant::now();
                self.pending = Some(Pending {
                    buf,
                    offset,
                    end,
                    deadline: started + RELAY_WRITE_TIMEOUT,
                    #[cfg(all(windows, feature = "relay-diagnostics"))]
                    started,
                });
                if offset == 0 {
                    break;
                }
                continue;
            }
            let pending = self.pending.as_mut().unwrap();
            let remaining = &pending.buf.bytes[pending.offset..pending.end];
            let result = dst.write_chunk(remaining);
            #[cfg(all(windows, feature = "relay-diagnostics"))]
            if let Some(stats) = &mut _pump.probe.stats {
                stats.write(&result, remaining.len());
            }
            match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    pending.offset += n;
                    self.transferred += n as u64;
                    if pending.offset == pending.end {
                        #[cfg(all(windows, feature = "relay-diagnostics"))]
                        if let Some(stats) = &mut _pump.probe.stats {
                            stats.drained(pending.started);
                        }
                        scratch = self.pending.take().map(|p| p.buf);
                    } else {
                        pending.deadline = Instant::now() + RELAY_WRITE_TIMEOUT;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

pub(super) fn relay(
    sockets: [&TcpStream; 2],
    token: &CancellationToken,
    accounting: &RelayAccounting,
    idle_timeout: Duration,
    prefixes: [super::PrefixObserver; 2],
) -> io::Result<RelayStats> {
    let result = super::guard_relay(|| run(sockets, token, accounting, idle_timeout, prefixes));
    if result.is_err() {
        for socket in sockets {
            let _ = socket.shutdown_shared(Shutdown::Both);
        }
    }
    if token.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "relay cancelled",
        ));
    }
    result
}

pub(super) fn relay_framed(
    streams: [BoxStream; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    idle_timeout: Duration,
    prefixes: [super::PrefixObserver; 2],
) -> io::Result<RelayStats> {
    pool::run_framed(streams, token, accounting, idle_timeout, prefixes)
}

fn run(
    sockets: [&TcpStream; 2],
    token: &CancellationToken,
    accounting: &RelayAccounting,
    idle_timeout: Duration,
    prefixes: [super::PrefixObserver; 2],
) -> io::Result<RelayStats> {
    for socket in sockets {
        socket.set_nonblocking(true)?;
    }
    let mut duplex = Duplex::new(idle_timeout, prefixes);
    let mut pump = Pump::default();
    let mut sockets = sockets;
    let mut backoff = PollBackoff::new();
    while !token.is_cancelled() {
        let deadline = duplex.deadline();
        let timeout = deadline.saturating_duration_since(Instant::now());
        let ready = backoff
            .complete(
                readiness::wait(sockets, duplex.interests(), timeout),
                deadline,
                |delay| {
                    token.wait(delay);
                },
            )?
            .unwrap_or_default();
        #[cfg(all(windows, feature = "relay-diagnostics"))]
        pump.probe.ready_after_wait(false);
        if !duplex.advance(&mut sockets, ready, token, accounting, &mut pump)? {
            break;
        }
    }
    Ok(duplex.stats())
}

struct Duplex {
    directions: [Direction; 2],
    idle: Instant,
    idle_timeout: Duration,
}

impl Duplex {
    fn new(idle_timeout: Duration, prefixes: [super::PrefixObserver; 2]) -> Self {
        Self {
            directions: prefixes.map(|prefix| Direction {
                prefix,
                ..Direction::default()
            }),
            idle: Instant::now() + idle_timeout,
            idle_timeout,
        }
    }

    fn stats(&self) -> RelayStats {
        RelayStats {
            up: self.directions[0].transferred,
            down: self.directions[1].transferred,
        }
    }

    fn interests(&self) -> [Events; 2] {
        let [up, down] = &self.directions;
        [up.interest(down), down.interest(up)]
    }

    fn deadline(&self) -> Instant {
        self.directions
            .iter()
            .filter_map(|d| d.pending.as_ref().map(|p| p.deadline))
            .fold(self.idle, Instant::min)
    }

    fn advance<S: Endpoint>(
        &mut self,
        sockets: &mut [S; 2],
        ready: [Events; 2],
        token: &CancellationToken,
        accounting: &RelayAccounting,
        pump: &mut Pump,
    ) -> io::Result<bool> {
        if token.is_cancelled() {
            return Ok(false);
        }
        let deadline = self.deadline();
        if Instant::now() >= deadline {
            return Err(if deadline == self.idle {
                relay_idle_error()
            } else {
                io::Error::new(io::ErrorKind::TimedOut, "relay write timeout")
            });
        }
        let interests = self.interests();
        let [left, right] = sockets;
        for (i, direction) in self.directions.iter_mut().enumerate() {
            let other = 1 - i;
            if (interests[i].read && ready[i].read)
                || (interests[other].write && ready[other].write)
            {
                let before = direction.transferred;
                let (src, dst) = if i == 0 {
                    (&mut *left, &mut *right)
                } else {
                    (&mut *right, &mut *left)
                };
                #[cfg(all(windows, feature = "relay-diagnostics"))]
                if let Some(stats) = &mut pump.probe.stats {
                    stats.ready(pump.probe.observed);
                }
                let result = direction.pump(src, dst, token, pump);
                // Publish successful writes even if the last syscall in the burst failed.
                let written = direction.transferred - before;
                if written != 0 {
                    self.idle = Instant::now() + self.idle_timeout;
                    accounting.record(i == 0, written);
                }
                #[cfg(all(windows, feature = "relay-diagnostics"))]
                pump.probe.flush();
                result?;
            }
        }
        Ok(!self.directions.iter().all(|d| d.eof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct WrappedReader(fn(usize) -> io::Result<usize>);

    impl Read for WrappedReader {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            bytes.fill(0xa5);
            (self.0)(bytes.len())
        }
    }

    impl Write for WrappedReader {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len() + 1)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl super::super::SyncStream for WrappedReader {
        fn shutdown(&self, _: Shutdown) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    #[cfg(windows)]
    fn bulk_leases_share_a_fixed_budget_and_scrub_both_sizes() {
        let full = RelayBuffers::new(BULK_SIZE);
        let segment = RelayBuffers::new(BULK_SIZE / 2);
        for (limit, sizes) in [
            (65495, [64, 64, 64, 64, 128, 128]),
            (130990, [128, 128, 64, 64, 64, 64]),
        ] {
            let mut leases = Vec::new();
            for size in sizes {
                let mut buf = borrow_bulk(limit, &full, &segment).unwrap();
                assert_eq!(buf.bytes.len(), size * 1024);
                assert!(buf.bytes.iter().all(|&b| b == 0));
                buf.bytes.fill(42);
                buf.dirty = buf.bytes.len();
                leases.push(buf);
            }
            assert!(borrow_bulk(limit, &full, &segment).is_none());
            assert_eq!(
                leases.iter().map(|b| b.bytes.len()).sum::<usize>(),
                crate::common::stream::RELAY_CACHE_BYTES
            );
        }
    }

    #[test]
    fn framed_reads_clear_every_exposed_byte_on_return_error_and_unwind() {
        let pool = RelayBuffers::new(256);
        for (reader, expected) in [
            (WrappedReader(|_| Ok(1)), Some(Ok(1))),
            (WrappedReader(|_| Ok(0)), Some(Ok(0))),
            (
                WrappedReader(|_| Err(io::ErrorKind::WouldBlock.into())),
                Some(Err(io::ErrorKind::WouldBlock)),
            ),
            (WrappedReader(|_| panic!("interrupted wrapper")), None),
        ] {
            let mut stream: BoxStream = Box::new(reader);
            let mut buf = pool.borrow();
            let allocation = buf.bytes.as_ptr();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                stream.read_chunk(&mut buf, 256).map_err(|e| e.kind())
            }));
            assert_eq!(result.ok(), expected);
            let recycled = pool.borrow();
            assert_eq!(recycled.bytes.as_ptr(), allocation);
            assert!(recycled.bytes.iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn invalid_counts_cannot_overrun_a_pool_buffer_or_a_pending_write() {
        let pool = RelayBuffers::new(256);
        let mut buf = pool.borrow();
        let mut stream: BoxStream = Box::new(WrappedReader(|n| Ok(n + 1)));
        assert_eq!(
            stream.read_chunk(&mut buf, 128).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            stream.write_chunk(&buf.bytes[1..3]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(buf);
        assert!(pool.borrow().bytes.iter().all(|&byte| byte == 0));
    }

    #[cfg(windows)]
    #[test]
    fn a_full_framed_read_restores_capacity_in_the_same_burst() {
        #[derive(Default)]
        struct Codec {
            offered: Vec<usize>,
            output: Vec<u8>,
            closed: bool,
        }

        impl Read for Codec {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.offered.push(bytes.len());
                let n = match self.offered.len() {
                    1 => 1,
                    2 | 3 => bytes.len(),
                    _ => return Ok(0),
                };
                bytes[..n].fill(self.offered.len() as u8);
                Ok(n)
            }
        }

        impl Write for Codec {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.output.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        impl Endpoint for Codec {
            fn finish_send(&mut self) -> io::Result<()> {
                self.closed = true;
                Ok(())
            }
        }

        let (mut src, mut dst) = (Codec::default(), Codec::default());
        let mut dir = Direction::default();
        let mut pump = Pump::default();
        let token = CancellationToken::new();
        dir.pump(&mut src, &mut dst, &token, &mut pump).unwrap();
        assert_eq!(src.offered, [TCP_BUFFERS.size]);
        assert_eq!(dst.output, [1]);
        dir.pump(&mut src, &mut dst, &token, &mut pump).unwrap();
        let size = TCP_BUFFERS.size;
        let short = super::super::SHORT_READ;
        assert_eq!(src.offered, [size, short, size, size]);
        assert!(dst.closed && dir.eof);
        assert_eq!(dir.transferred, (1 + short + size) as u64);
        assert_eq!(
            dst.output,
            [vec![1], vec![2; short], vec![3; size]].concat()
        );
    }

    #[test]
    fn poll_resource_exhaustion_retries_with_a_bounded_delay() {
        let mut backoff = PollBackoff::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delays = Vec::new();
        for _ in 0..8 {
            let result = Err::<(), _>(io::ErrorKind::OutOfMemory.into());
            assert_eq!(
                backoff
                    .complete(result, deadline, |d| delays.push(d))
                    .unwrap(),
                None
            );
        }
        assert_eq!(
            delays,
            [5, 10, 20, 40, 80, 100, 100, 100].map(Duration::from_millis)
        );
        let result = Err::<(), _>(io::ErrorKind::Interrupted.into());
        assert_eq!(
            backoff
                .complete(result, deadline, |_| panic!("interruption must not sleep"))
                .unwrap(),
            None
        );
        assert_eq!(
            backoff
                .complete(Ok(true), deadline, |_| unreachable!())
                .unwrap(),
            Some(true)
        );
        assert!(!backoff.waiting_for_resources());
        let result = Err::<(), _>(io::ErrorKind::InvalidInput.into());
        assert_eq!(
            backoff
                .complete(result, deadline, |_| unreachable!())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let result = Err::<(), _>(io::ErrorKind::OutOfMemory.into());
        assert_eq!(
            backoff
                .complete(result, Instant::now(), |_| panic!(
                    "deadline already reached"
                ))
                .unwrap(),
            None
        );
    }
}
