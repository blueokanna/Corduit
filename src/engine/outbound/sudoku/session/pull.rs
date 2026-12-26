use super::*;
use crate::common::cancel::CancelRegistration;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};

// The upstream encoder reads up to 32 KiB at a time. Intermediaries may
// split or combine its HTTP chunks independently of the Base64 line ends.
const MAX_LINE: usize = 4 * (32usize << 10).div_ceil(3);

#[derive(Default)]
pub(super) struct Lines {
    partial: Vec<u8>,
    decoded: Vec<u8>,
    at: usize,
}

impl Lines {
    /// Consume up to one line. Either boundary may be inside an HTTP frame.
    pub(super) fn feed(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let complete = bytes.iter().position(|b| *b == b'\n');
        let n = complete.unwrap_or(bytes.len());
        if self.partial.len() + n > MAX_LINE {
            return Err(invalid());
        }
        self.partial.extend_from_slice(&bytes[..n]);
        if complete.is_some() && !self.partial.is_empty() {
            self.at = 0;
            self.decoded.clear();
            base64::decode_into(&self.partial, &mut self.decoded).map_err(|_| invalid())?;
            self.partial.clear();
            if self.decoded.len() > 32 << 10 {
                return Err(invalid());
            }
        }
        Ok(n + usize::from(complete.is_some()))
    }

    pub(super) fn finish(&self) -> io::Result<()> {
        if !self.partial.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn take(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.decoded.len() - self.at);
        dst[..n].copy_from_slice(&self.decoded[self.at..self.at + n]);
        self.at += n;
        n
    }
}

pub(super) struct Pull {
    body: BufReader<stream::HttpStream>,
    lines: Option<Lines>,
    _registration: Option<CancelRegistration>,
}

impl Pull {
    pub fn new(
        body: stream::HttpStream,
        poll: bool,
        registration: Option<CancelRegistration>,
    ) -> Self {
        Self {
            body: BufReader::with_capacity(if poll { 8192 } else { 0 }, body),
            lines: poll.then(Lines::default),
            _registration: registration,
        }
    }

    pub fn remote_eof(&self) -> bool {
        self.body.get_ref().remote_eof
    }

    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let Some(lines) = &mut self.lines else {
            return self.body.get_mut().read(dst);
        };
        loop {
            let n = lines.take(dst);
            if n != 0 || dst.is_empty() {
                return Ok(n);
            }
            let bytes = self.body.fill_buf()?;
            if bytes.is_empty() {
                lines.finish()?;
                return Ok(0);
            }
            let used = lines.feed(bytes)?;
            self.body.consume(used);
        }
    }
}

// The server may block an upload until the echo of the previous batch has
// drained. Bound queued octets regardless of how a proxy splits HTTP chunks.
pub(super) const MAX_BUFFERED: usize = 512 << 10;

#[derive(Default)]
struct State {
    bytes: VecDeque<u8>,
    result: Option<io::Result<()>>,
}

#[derive(Default)]
pub(super) struct Downlink {
    state: Mutex<State>,
    ready: Condvar,
}

impl Downlink {
    pub fn start(
        self: &Arc<Self>,
        first: Pull,
        client: Arc<Client>,
        cancel: CancellationToken,
    ) -> io::Result<()> {
        static WORKERS: LazyLock<Arc<BlockingWorkers>> =
            LazyLock::new(|| BlockingWorkers::new("corduit-sudoku-pull", 2 << 20));
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let queue = self.clone();
        let weak = Arc::downgrade(self);
        let hook = cancel.on_cancel_scoped(move || {
            if let Some(queue) = weak.upgrade() {
                let _guard = queue.state.lock();
                queue.ready.notify_all();
            }
        });
        dispatch(&WORKERS, &ACTIVE, 128, move || {
            let _hook = hook;
            let result = queue.pump(first, &client, &cancel);
            queue.state.lock().result = Some(result);
            queue.ready.notify_all();
        })
    }

    fn pump(&self, mut pull: Pull, client: &Client, cancel: &CancellationToken) -> io::Result<()> {
        let mut bytes = [0; 32 << 10];
        while !cancel.is_cancelled() {
            let n = pull.read(&mut bytes)?;
            client.check_network()?;
            if n == 0 {
                if pull.remote_eof() {
                    return Ok(());
                }
                drop(pull);
                if cancel.wait(Duration::from_millis(25)) {
                    break;
                }
                pull = client
                    .pull(cancel, Instant::now() + TIMEOUT)
                    .map_err(http::transport_error)?;
                continue;
            }
            let mut state = self.state.lock();
            self.ready.wait_while(&mut state, |s| {
                s.bytes.len() + n > MAX_BUFFERED && !cancel.is_cancelled()
            });
            if cancel.is_cancelled() {
                break;
            }
            client.check_network()?;
            state.bytes.extend(&bytes[..n]);
            self.ready.notify_one();
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }

    pub fn read(
        &self,
        dst: &mut [u8],
        end: Option<Instant>,
        cancel: &CancellationToken,
    ) -> io::Result<usize> {
        let mut state = self.state.lock();
        loop {
            if cancel.is_cancelled() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            if !state.bytes.is_empty() {
                let n = state.bytes.read(dst)?;
                self.ready.notify_one();
                return Ok(n);
            }
            if let Some(result) = &state.result {
                return match result {
                    Ok(()) => Ok(0),
                    Err(e) => Err(io::Error::other(format!("Sudoku downlink failed: {e}"))),
                };
            }
            if let Some(deadline) = end {
                left(deadline)?;
                self.ready.wait_until(&mut state, deadline);
            } else {
                self.ready.wait(&mut state);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturated_worker_slots_reject_work_and_recover_after_release() {
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        let workers = BlockingWorkers::new("sudoku-worker-limit-test", 2 << 20);
        let (release, wait) = std::sync::mpsc::channel();
        dispatch(&workers, &ACTIVE, 1, move || {
            wait.recv_timeout(Duration::from_secs(3)).unwrap();
        })
        .unwrap();
        let err = dispatch(&workers, &ACTIVE, 1, || panic!("over limit")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ResourceBusy);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while ACTIVE.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        let (tx, rx) = std::sync::mpsc::channel();
        dispatch(&workers, &ACTIVE, 1, move || tx.send(()).unwrap()).unwrap();
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
    }

    #[test]
    fn network_change_interrupts_a_full_queue_and_stops_cached_delivery() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let socket = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n1\r\ny\r\n0\r\n\r\n").unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        let body = stream::HttpStream::response(Box::new(socket), end, true).unwrap();
        let queue = Arc::new(Downlink::default());
        let client = Arc::new(Client::fixture(addr, false));
        let cancel = CancellationToken::new();
        let changes = socket::transport::NetworkChanges::default();
        let _hook = changes.watch(cancel.clone());
        let retired = CancellationToken::new();
        drop(changes.watch(retired.clone()));
        queue.state.lock().bytes.resize(MAX_BUFFERED - 1, 0);
        queue
            .start(Pull::new(body, false, None), client, cancel.clone())
            .unwrap();
        {
            let mut state = queue.state.lock();
            queue
                .ready
                .wait_while_until(&mut state, |s| s.bytes.len() < MAX_BUFFERED, end);
            assert_eq!(state.bytes.back(), Some(&b'x'));
        }
        changes.rotate(|| {});
        assert!(!retired.is_cancelled());
        let next = CancellationToken::new();
        let _next_hook = changes.watch(next.clone());
        assert!(!next.is_cancelled());
        let mut out = [0xff];
        assert_eq!(
            queue.read(&mut out, Some(end), &cancel).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(out, [0xff]);
        let mut state = queue.state.lock();
        queue
            .ready
            .wait_while_until(&mut state, |s| s.result.is_none(), end);
        assert_eq!(state.bytes.len(), MAX_BUFFERED);
        assert_eq!(
            state.result.take().unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        changes.rotate(|| {});
        assert!(next.is_cancelled());
    }

    #[test]
    fn expired_http1_session_never_delivers_queued_data_or_sends_commands() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        for poll in [false, true] {
            let queue = Arc::new(Downlink::default());
            queue.state.lock().bytes.extend(b"ab");
            let mut session = Session {
                client: Arc::new(Client::fixture(listener.local_addr().unwrap(), poll)),
                cancel: CancellationToken::new(),
                _network_hook: None,
                channel: Channel::Http1(queue.clone()),
                eof: false,
                finished: false,
                seq: 1,
                encoded: String::new(),
                read_timeout: Cell::new(Some(Duration::from_secs(1))),
                write_timeout: Cell::new(Some(Duration::from_secs(1))),
            };
            let mut byte = [0];
            session.read_exact(&mut byte).unwrap();
            assert_eq!(byte, [b'a']);
            Arc::get_mut(&mut session.client).unwrap().expire_for_test();
            assert_eq!(
                session.read(&mut byte).unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(byte, [b'a']);
            assert_eq!(queue.state.lock().bytes.front(), Some(&b'b'));
            assert_eq!(
                session.write(b"new").unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(
                session.finish_write().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(session.seq, 1);
            assert!(!session.finished);
            drop(session);
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn poll_lines_span_arbitrary_frames_and_enforce_decoded_limits() {
        let wire = b"\nYWI=\n\nYw==\nZGVm\n";
        for width in 1..=wire.len() {
            let mut lines = Lines::default();
            let mut out = Vec::new();
            for mut frame in wire.chunks(width) {
                while !frame.is_empty() {
                    let n = lines.feed(frame).unwrap();
                    frame = &frame[n..];
                    let mut byte = [0];
                    while lines.take(&mut byte) > 0 {
                        out.push(byte[0]);
                    }
                }
            }
            lines.finish().unwrap();
            assert_eq!(out, b"abcdef");
        }
        let mut truncated = Lines::default();
        truncated.feed(b"YWI=").unwrap();
        assert!(truncated.finish().is_err());
        for bad in ["YWI!\n", "ZB==\n", "AAAA=\n"] {
            assert!(Lines::default().feed(bad.as_bytes()).is_err());
        }
        for size in [32768, 32769, 32770] {
            let input = vec![42; size];
            let text = base64::encode(&input) + "\n";
            let mut lines = Lines::default();
            let result = lines.feed(text.as_bytes());
            assert_eq!(result.is_ok(), size == 32768);
            if result.is_ok() {
                assert_eq!(lines.decoded, input);
            }
        }
    }

    #[test]
    fn timed_out_read_can_resume_and_pending_bytes_precede_failure() {
        let queue = Downlink::default();
        let cancel = CancellationToken::new();
        let mut out = [0; 3];
        let deadline = Instant::now() + Duration::from_millis(2);
        assert_eq!(
            queue
                .read(&mut out, Some(deadline), &cancel)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        {
            let mut state = queue.state.lock();
            state.bytes.extend(b"abc");
            state.result = Some(Err(invalid()));
        }
        assert_eq!(queue.read(&mut out, None, &cancel).unwrap(), 3);
        assert_eq!(&out, b"abc");
        assert!(queue.read(&mut out, None, &cancel).is_err());
        cancel.cancel();
        assert_eq!(
            queue.read(&mut out, None, &cancel).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
}
