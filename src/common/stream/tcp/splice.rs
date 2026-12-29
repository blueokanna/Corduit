//! Linux bulk TCP. Only an empty pipe may cross a tunnel boundary. On
//! backpressure the unsent tail moves to the ordinary bounded write queue.
use super::{
    BURST, CancellationToken, Direction, Pending, RELAY_WRITE_TIMEOUT, StreamHandle, TCP_BUFFERS,
};
use crate::common::budget::{Budget, Permit};
use std::io::{self, PipeReader, PipeWriter, Read};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

static PIPES: Budget = Budget::new(32);

struct Pipe {
    reader: PipeReader,
    writer: PipeWriter,
    _permit: Permit,
}

impl Pipe {
    fn open() -> Option<Self> {
        let permit = PIPES.acquire()?;
        if !SignalGuard::can_wait() {
            return None;
        }
        let (reader, writer) = io::pipe().ok()?;
        Some(Self {
            reader,
            writer,
            _permit: permit,
        })
    }

    fn save_tail(&mut self, direction: &mut Direction, remaining: usize) -> io::Result<()> {
        let mut buf = TCP_BUFFERS.borrow();
        buf.dirty = remaining;
        self.reader.read_exact(&mut buf.bytes[..remaining])?;
        direction.bulk = false;
        direction.pending = Some(Pending {
            buf,
            offset: 0,
            end: remaining,
            deadline: Instant::now() + RELAY_WRITE_TIMEOUT,
        });
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Cache {
    empty: Option<Pipe>,
    retry: Option<Instant>,
}

fn unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EINVAL
                | libc::ENOSYS
                | libc::EOPNOTSUPP
                | libc::EPERM
                | libc::EACCES
                | libc::ENOMEM
                | libc::ENOBUFS
        )
    )
}

impl Cache {
    /// `false` leaves the source untouched for the buffered pump. Once a
    /// splice consumes data, only the exact unwritten suffix can be retried.
    pub(super) fn transfer(
        &mut self,
        direction: &mut Direction,
        src: &TcpStream,
        dst: &TcpStream,
        token: &CancellationToken,
    ) -> io::Result<bool> {
        if self.retry.is_some_and(|at| Instant::now() < at) {
            return Ok(false);
        }
        // Take ownership before the first read. A failed write or unwind
        // closes both ends instead of leaking bytes to another flow.
        let Some(mut pipe) = self.empty.take().or_else(Pipe::open) else {
            self.defer();
            return Ok(false);
        };
        let Some(_guard) = SignalGuard::block() else {
            self.defer();
            return Ok(false);
        };
        self.retry = None;
        for turn in 0..BURST {
            if token.is_cancelled() {
                break;
            }
            let count = match splice(src, &pipe.writer, TCP_BUFFERS.size) {
                Ok(0) => {
                    direction.eof = true;
                    dst.shutdown_shared(Shutdown::Write)?;
                    break;
                }
                Ok(n) => n,
                Err(e) if unavailable(&e) => {
                    self.defer();
                    return Ok(turn != 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            let sent = match splice(&pipe.reader, dst, count) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => n,
                Err(e) if unavailable(&e) => {
                    self.defer();
                    pipe.save_tail(direction, count)?;
                    return Ok(true);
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
            direction.transferred += sent as u64;
            if sent != count {
                pipe.save_tail(direction, count - sent)?;
                break;
            }
            if count < TCP_BUFFERS.size / 2 {
                direction.bulk = false;
                break;
            }
        }
        self.empty = Some(pipe);
        Ok(true)
    }

    fn defer(&mut self) {
        self.retry = Some(Instant::now() + Duration::from_secs(1));
    }
}

#[allow(unsafe_code)]
fn splice(input: &impl AsFd, output: &impl AsFd, size: usize) -> io::Result<usize> {
    // SAFETY: both descriptors are borrowed for the call. One end is a
    // private pipe, both offsets are null and the TCP endpoint is nonblocking.
    let result = unsafe {
        libc::splice(
            input.as_fd().as_raw_fd(),
            std::ptr::null_mut(),
            output.as_fd().as_raw_fd(),
            std::ptr::null_mut(),
            size,
            libc::SPLICE_F_NONBLOCK,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

// splice has no MSG_NOSIGNAL flag. Do not change the host's process-wide
// signal disposition or consume a SIGPIPE already blocked by the caller.
struct SignalGuard(libc::sigset_t);

#[allow(unsafe_code)]
impl SignalGuard {
    const NO_WAIT: libc::timespec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    fn can_wait() -> bool {
        // Some sandboxes permit signal masking but deny rt_sigtimedwait.
        // Test an empty set once per pipe, before consuming any TCP bytes.
        // SAFETY: the set is initialized and cannot consume a host signal.
        unsafe {
            let mut empty = std::mem::zeroed();
            libc::sigemptyset(&mut empty) == 0
                && libc::sigtimedwait(&empty, std::ptr::null_mut(), &Self::NO_WAIT) < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
        }
    }

    fn block() -> Option<Self> {
        // SAFETY: sigemptyset initializes the set and pthread_sigmask writes
        // the previous mask on success. This guard never leaves this thread.
        unsafe {
            let mut set = std::mem::zeroed();
            let mut old = std::mem::zeroed();
            if libc::sigemptyset(&mut set) != 0
                || libc::sigaddset(&mut set, libc::SIGPIPE) != 0
                || libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old) != 0
                || libc::sigismember(&old, libc::SIGPIPE) != 0
            {
                return None;
            }
            Some(Self(set))
        }
    }
}

#[allow(unsafe_code)]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: only SIGPIPE was added to this thread's mask. Consume a
        // pending notification before unblocking it, without waiting.
        unsafe {
            while libc::sigtimedwait(&self.0, std::ptr::null_mut(), &Self::NO_WAIT) < 0
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &self.0, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Pump;
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (socket, peer)
    }

    fn bulk() -> Direction {
        Direction {
            bulk: true,
            ..Default::default()
        }
    }

    #[test]
    fn cancellation_leaves_source_bytes_and_an_empty_pipe_for_the_next_flow() {
        let (src, mut writer) = pair();
        let (dst, mut reader) = pair();
        writer.write_all(b"pending").unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut pump = Pump::default();
        let mut dir = bulk();
        dir.pump(&mut &src, &mut &dst, &cancelled, &mut pump)
            .unwrap();
        assert!(!dir.eof && dir.pending.is_none());
        assert_eq!(dir.transferred, 0);
        let live = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.eof {
            assert!(Instant::now() < deadline);
            dir.pump(&mut &src, &mut &dst, &live, &mut pump).unwrap();
        }
        let mut received = Vec::new();
        reader.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"pending");
        assert_eq!(dir.transferred, 7);
    }

    #[test]
    fn duplex_switches_after_the_bulk_threshold_and_bills_each_byte_once() {
        use super::super::{Duplex, Events, RelayAccounting};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU64, Ordering};

        let (src, mut writer) = pair();
        let (dst, mut reader) = pair();
        writer.set_nodelay(true).unwrap();
        let bytes = Arc::new(AtomicU64::new(0));
        let meter = bytes.clone();
        let accounting = RelayAccounting {
            upstream: Some(Arc::new(move |n| {
                meter.fetch_add(n, Ordering::Relaxed);
            })),
            downstream: None,
        };
        let mut duplex = Duplex::new(Duration::from_secs(10), Default::default());
        let mut pump = Pump::default();
        let token = CancellationToken::new();
        let mut buf = vec![0; 16 * 1024];
        let deadline = Instant::now() + Duration::from_secs(10);
        for block in 1..=18 {
            let data = vec![block; buf.len()];
            writer.write_all(&data).unwrap();
            // Make the read size deterministic even when TCP split the block.
            loop {
                assert!(Instant::now() < deadline);
                match src.peek(&mut buf) {
                    Ok(n) if n == buf.len() => break,
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => panic!("{e}"),
                    _ => std::thread::yield_now(),
                }
            }
            let expected = u64::from(block) * buf.len() as u64;
            while bytes.load(Ordering::Relaxed) < expected {
                assert!(Instant::now() < deadline);
                let ready = [Events {
                    read: true,
                    write: true,
                }; 2];
                assert!(
                    duplex
                        .advance(&mut [&src, &dst], ready, &token, &accounting, &mut pump)
                        .unwrap()
                );
            }
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(buf, data);
            assert_eq!(bytes.load(Ordering::Relaxed), expected);
            assert_eq!(pump.splice.empty.is_some(), block > 16);
        }
    }

    #[test]
    fn transfers_in_kernel_and_reuses_only_empty_pipes() {
        let mut pump = Pump::default();
        let token = CancellationToken::new();
        let mut first = None;
        for byte in [0x5a, 0xa5] {
            let (src, mut writer) = pair();
            let (dst, mut reader) = pair();
            let mut dir = bulk();
            let data = [byte; 4096];
            writer.write_all(&data).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !dir.eof {
                assert!(Instant::now() < deadline);
                dir.pump(&mut &src, &mut &dst, &token, &mut pump).unwrap();
                let fd = pump
                    .splice
                    .empty
                    .as_ref()
                    .expect("splice path")
                    .reader
                    .as_raw_fd();
                assert_eq!(*first.get_or_insert(fd), fd);
            }
            let mut received = Vec::new();
            reader.read_to_end(&mut received).unwrap();
            assert_eq!(received, data);
            assert_eq!(dir.transferred, data.len() as u64);
            reader.write_all(b"reply").unwrap();
            dst.set_nonblocking(false).unwrap();
            dst.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reply = [0; 5];
            (&dst).read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"reply");
        }
    }

    #[test]
    fn backpressure_preserves_the_exact_unwritten_suffix() {
        let (src, mut writer) = pair();
        let (dst, mut reader) = pair();
        socket2::SockRef::from(&dst)
            .set_send_buffer_size(4096)
            .unwrap();
        let mut pump = Pump::default();
        let token = CancellationToken::new();
        let mut dir = bulk();
        let data: Vec<u8> = (0..1024 * 1024).map(|n| (n % 251) as u8).collect();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                writer.write_all(&data).unwrap();
                writer.shutdown(Shutdown::Write).unwrap();
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            while dir.pending.is_none() {
                assert!(!dir.eof && Instant::now() < deadline);
                assert!(pump.splice.transfer(&mut dir, &src, &dst, &token).unwrap());
            }
            let pending = dir.pending.as_ref().unwrap();
            let start = dir.transferred as usize;
            assert_eq!(
                &pending.buf.bytes[..pending.end],
                &data[start..start + pending.end]
            );
            assert!(pump.splice.empty.is_some());
            let drain = scope.spawn(move || {
                let mut received = Vec::new();
                reader.read_to_end(&mut received).unwrap();
                received
            });
            while !dir.eof {
                assert!(Instant::now() < deadline);
                dir.pump(&mut &src, &mut &dst, &token, &mut pump).unwrap();
                std::thread::yield_now();
            }
            assert_eq!(drain.join().unwrap(), data);
            assert_eq!(dir.transferred, data.len() as u64);
        });
    }

    #[test]
    #[allow(unsafe_code)]
    fn broken_pipe_cannot_terminate_an_embedding_process() {
        const CHILD: &str = "CORDUIT_TEST_SIGPIPE_CHILD";
        let args = [
            "--exact",
            "common::stream::tcp::splice::tests::broken_pipe_cannot_terminate_an_embedding_process",
        ];
        if std::env::var_os(CHILD).is_none() || !std::env::args_os().skip(1).eq(args) {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(args)
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
            return;
        }
        // SAFETY: this is the sole test in a disposable child. SIG_DFL is
        // a kernel disposition and does not install a Rust signal handler.
        unsafe {
            assert_ne!(libc::signal(libc::SIGPIPE, libc::SIG_DFL), libc::SIG_ERR);
        }
        broken_destination_discards_the_pipe_and_restores_signal_mask();
    }

    #[test]
    fn broken_destination_discards_the_pipe_and_restores_signal_mask() {
        let (src, mut writer) = pair();
        let (dst, _reader) = pair();
        let mut cache = Cache::default();
        let mut dir = bulk();
        let token = CancellationToken::new();
        dst.shutdown(Shutdown::Write).unwrap();
        writer.write_all(b"private").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline);
            match cache.transfer(&mut dir, &src, &dst, &token) {
                Ok(true) => continue,
                Err(e) => assert_eq!(e.kind(), io::ErrorKind::BrokenPipe),
                Ok(false) => panic!("unexpected buffered fallback"),
            }
            break;
        }
        assert!(cache.empty.is_none());
        assert_eq!(dir.transferred, 0);
        let _mask = SignalGuard::block().expect("SIGPIPE mask was restored");
        assert!(!cache.transfer(&mut dir, &src, &dst, &token).unwrap());
        assert!(
            SignalGuard::block().is_none(),
            "keep the caller's blocked mask"
        );
    }

    #[test]
    fn observation_and_fallback_do_not_consume_unchecked_bytes() {
        let token = CancellationToken::new();
        let mut pump = Pump::default();
        for inspect in [true, false] {
            let (src, mut writer) = pair();
            let (dst, mut reader) = pair();
            let mut dir = bulk();
            if inspect {
                dir.prefix = crate::common::stream::PrefixObserver::new::<4>(|bytes| {
                    assert_eq!(bytes, b"head")
                });
            } else {
                pump.splice.retry = Some(Instant::now() + Duration::from_secs(60));
            }
            writer.write_all(b"headbody").unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !dir.eof {
                assert!(Instant::now() < deadline);
                dir.pump(&mut &src, &mut &dst, &token, &mut pump).unwrap();
            }
            let mut received = Vec::new();
            reader.read_to_end(&mut received).unwrap();
            assert_eq!(received, b"headbody");
            assert!(dir.prefix.0.is_none() && pump.splice.empty.is_none());
        }
    }
}
