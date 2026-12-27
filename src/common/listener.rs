//! A bounded listener for blocking handshakes and long-lived tunnels.
//!
//! Each accepted connection owns a permit. A handler can transfer that
//! permit with its socket to a shared relay worker. The listener applies
//! backpressure until a connection actually closes.
//!
//! Acceptance waits on socket readiness and a dedicated stop signal. The
//! signal is allocated at startup so stopping still works under descriptor
//! exhaustion. Resource failures back off until a descriptor becomes free.

use std::io::{self, Read, Write};
#[cfg(any(unix, windows))]
use std::net::{Ipv4Addr, UdpSocket};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::common::cancel::{CancelRegistration, CancellationToken};
use crate::common::exec::BlockingWorkers;
use crate::common::stream::StreamHandle;

const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

/// Stack budget for a connection thread.
///
/// The thread runs the inbound protocol and the relay. The copy buffers
/// live on the heap, leaving this stack for protocol and I/O frames.
const CONNECTION_THREAD_STACK: usize = 512 * 1024;

/// A shared admission counter for live connections.
struct Slots {
    max: usize,
    active: AtomicUsize,
    wake: (Mutex<()>, Condvar),
    /// Connections currently withholding a response for a denied peer.
    waiting: AtomicUsize,
    #[cfg(any(unix, windows))]
    stop_socket: std::sync::OnceLock<std::sync::Weak<UdpSocket>>,
}

/// A permit for one live connection; releases its slot on drop.
pub(crate) struct Slot(Arc<Slots>, CancellationToken);

/// Independent of the socket lifetime. A multiplexed connection returns
/// its permit as soon as the last silent stream closes.
pub(crate) struct SilentPermit<'a>(&'a AtomicUsize);

impl Drop for SilentPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Slot {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.1.is_cancelled()
    }

    pub(crate) fn cancel_session(&self, token: CancellationToken) -> Option<CancelRegistration> {
        self.1.on_cancel_scoped(move || token.cancel())
    }

    pub(crate) fn silent_permit(&self) -> Option<SilentPermit<'_>> {
        if self.1.is_cancelled() {
            return None;
        }
        self.0
            .waiting
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 32).then_some(n + 1)
            })
            .ok()?;
        Some(SilentPermit(&self.0.waiting))
    }

    /// Stop must interrupt the same Winsock handle that is reading or writing.
    /// Removing the hook never keeps a completed connection open.
    pub(crate) fn watch_socket(&self, socket: &Arc<TcpStream>) -> Option<CancelRegistration> {
        let socket = Arc::downgrade(socket);
        self.1.on_cancel_scoped(move || {
            if let Some(socket) = socket.upgrade() {
                let _ = socket.shutdown_shared(Shutdown::Both);
            }
        })
    }

    pub(crate) fn handshake<'a>(
        &'a self,
        stream: &'a TcpStream,
        timeout: Duration,
    ) -> io::Result<SocketHandshake<'a>> {
        stream.set_nonblocking(true)?;
        Ok(SocketHandshake {
            slot: self,
            stream,
            deadline: Instant::now() + timeout,
        })
    }
}

/// Temporary nonblocking I/O with one deadline and the listener's stop signal.
pub(crate) struct SocketHandshake<'a> {
    slot: &'a Slot,
    stream: &'a TcpStream,
    deadline: Instant,
}

impl SocketHandshake<'_> {
    fn run<T>(
        &self,
        writing: bool,
        mut operation: impl FnMut(&TcpStream) -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            if self.slot.is_cancelled() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let remaining = crate::common::stream::handshake::left(self.deadline)?;
            match operation(self.stream) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                result => return result,
            }
            #[cfg(any(unix, windows))]
            {
                use crate::common::readiness::{Events, wait};
                let io = Events {
                    read: !writing,
                    write: writing,
                };
                let stream = socket2::SockRef::from(self.stream);
                let result = if let Some(stop) = self
                    .slot
                    .0
                    .stop_socket
                    .get()
                    .and_then(std::sync::Weak::upgrade)
                {
                    let stop = socket2::SockRef::from(&*stop);
                    wait::<socket2::Socket, 2>(
                        [&stream, &stop],
                        [
                            io,
                            Events {
                                read: true,
                                write: false,
                            },
                        ],
                        remaining,
                    )
                    .map(|_| ())
                } else if self.slot.is_cancelled() {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                } else {
                    wait([self.stream], [io], remaining).map(|_| ())
                };
                match result {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                    result => result?,
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = writing;
                self.slot.1.wait(remaining.min(INITIAL_BACKOFF));
            }
        }
    }

    pub(crate) fn peek(&self, bytes: &mut [u8]) -> io::Result<usize> {
        self.run(false, |socket| socket.peek(bytes))
    }

    pub(crate) fn wait_for_more(&self, delay: Duration) -> io::Result<()> {
        self.slot
            .1
            .wait(delay.min(crate::common::stream::handshake::left(self.deadline)?));
        Ok(())
    }
}

impl Read for SocketHandshake<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.run(false, |mut socket| socket.read(bytes))
    }
}

impl Write for SocketHandshake<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.run(true, |mut socket| socket.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for SocketHandshake<'_> {
    fn drop(&mut self) {
        let _ = self.stream.set_nonblocking(false);
    }
}

pub(crate) struct Accepted {
    pub stream: TcpStream,
    pub peer: SocketAddr,
    pub slot: Slot,
}

#[cfg(test)]
impl Accepted {
    pub(crate) fn for_test(stream: TcpStream) -> Self {
        Self {
            peer: stream.peer_addr().unwrap(),
            stream,
            slot: Slots::acquire(&Slots::new(1), &CancellationToken::new()).unwrap(),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl Slots {
    fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max: max.max(1),
            active: AtomicUsize::new(0),
            wake: (Mutex::new(()), Condvar::new()),
            waiting: AtomicUsize::new(0),
            #[cfg(any(unix, windows))]
            stop_socket: std::sync::OnceLock::new(),
        })
    }

    /// Wait for a free slot and take it.
    ///
    /// Returns `None` when the listener is cancelled while waiting: without
    /// that check a stop request against a listener at its concurrency limit
    /// would block the accept thread (and the `stop`/`drop` join) until a
    /// live connection happened to finish.
    ///
    /// The wait carries no timeout. It is released by [`Slots::release`] the
    /// moment a slot frees, and by the listener's cancel hook, so the only
    /// thing a tick could add is wake-ups.
    fn acquire(slots: &Arc<Self>, cancel: &CancellationToken) -> Option<Slot> {
        let (lock, cond) = &slots.wake;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !cancel.is_cancelled() && slots.active.load(Ordering::Acquire) >= slots.max {
            guard = cond.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if cancel.is_cancelled() {
            return None;
        }
        slots.active.fetch_add(1, Ordering::AcqRel);
        Some(Slot(Arc::clone(slots), cancel.clone()))
    }

    fn release(&self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
        let (lock, cond) = &self.wake;
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        cond.notify_one();
    }

    /// Release every waiter. Used by the cancel hook: a worker parked in
    /// [`Slots::acquire`] is not in `accept`, so the wake-up connection cannot
    /// reach it.
    fn wake_all(&self) {
        let (lock, cond) = &self.wake;
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        cond.notify_all();
    }
}

#[derive(Clone, Copy)]
enum FirstIo {
    Blocking,
    Handshake,
}

/// A listener serving connections on dedicated threads, with graceful stop.
pub struct ConnectionListener {
    addr: SocketAddr,
    listener: Option<TcpListener>,
    cancel: CancellationToken,
    running: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    slots: Arc<Slots>,
}

impl ConnectionListener {
    /// Wrap a bound listener.
    ///
    /// `max_sessions` bounds how many connections may be served at once; the
    /// accept loop blocks until a slot frees, so the surplus waits in the
    /// kernel's backlog instead of spawning unbounded threads.
    ///
    /// A caller may hand over a listener in either socket mode.
    pub fn new(listener: TcpListener, addr: SocketAddr, max_sessions: usize) -> Self {
        Self {
            addr,
            listener: Some(listener),
            cancel: CancellationToken::new(),
            running: Arc::new(AtomicBool::new(false)),
            accept_thread: None,
            slots: Slots::new(max_sessions),
        }
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether the accept loop is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Connections currently being served.
    pub fn active(&self) -> usize {
        self.slots.active.load(Ordering::Acquire)
    }

    /// Start accepting. `handler` runs on a thread of its own per connection;
    /// `thread_name` labels those threads.
    pub fn start<F>(&mut self, thread_name: &'static str, handler: F) -> io::Result<()>
    where
        F: Fn(TcpStream, SocketAddr) + Send + Sync + 'static,
    {
        self.start_owned(thread_name, move |client| {
            handler(client.stream, client.peer)
        })
    }

    pub(crate) fn start_owned<F>(&mut self, thread_name: &'static str, handler: F) -> io::Result<()>
    where
        F: Fn(Accepted) + Send + Sync + 'static,
    {
        self.start_handler(thread_name, FirstIo::Blocking, handler)
    }

    /// The first socket operation must go through `Slot::handshake`. That
    /// guard sets the mode explicitly on every OS and restores blocking I/O
    /// on drop. Skip the redundant mode change immediately after accept.
    pub(crate) fn start_with_handshake<F>(
        &mut self,
        thread_name: &'static str,
        handler: F,
    ) -> io::Result<()>
    where
        F: Fn(Accepted) + Send + Sync + 'static,
    {
        self.start_handler(thread_name, FirstIo::Handshake, handler)
    }

    fn start_handler<F>(
        &mut self,
        thread_name: &'static str,
        first_io: FirstIo,
        handler: F,
    ) -> io::Result<()>
    where
        F: Fn(Accepted) + Send + Sync + 'static,
    {
        if self.accept_thread.is_some() {
            return Ok(());
        }
        let listener = self
            .listener
            .take()
            .ok_or_else(|| io::Error::other("listener already consumed"))?;

        if self.cancel.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "listener already stopped",
            ));
        }
        #[cfg(any(unix, windows))]
        let wake = {
            listener.set_nonblocking(true)?;
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            socket.connect(socket.local_addr()?)?;
            socket.set_nonblocking(true)?;
            let socket = Arc::new(socket);
            self.slots
                .stop_socket
                .set(Arc::downgrade(&socket))
                .expect("listener starts once");
            socket
        };
        #[cfg(not(any(unix, windows)))]
        listener.set_nonblocking(true)?;

        let cancel = self.cancel.clone();
        let running = Arc::clone(&self.running);
        let slots = Arc::clone(&self.slots);
        let handler = Arc::new(handler);
        let workers = BlockingWorkers::new(thread_name, CONNECTION_THREAD_STACK);
        let addr = self.addr;

        let waking_slots = Arc::clone(&self.slots);
        #[cfg(any(unix, windows))]
        let waking_socket = Arc::downgrade(&wake);
        let registration = cancel.on_cancel_scoped(move || {
            waking_slots.wake_all();
            #[cfg(any(unix, windows))]
            if let Some(socket) = waking_socket.upgrade()
                && socket.send(&[1]).is_err()
            {
                let _ = socket2::SockRef::from(&*socket).shutdown(Shutdown::Both);
            }
        });

        running.store(true, Ordering::SeqCst);
        let thread = std::thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                let _registration = registration;
                let mut backoff = INITIAL_BACKOFF;
                while !cancel.is_cancelled() {
                    let result = match listener.accept() {
                            Ok((stream, peer)) => {
                                if cancel.is_cancelled() {
                                    drop(stream);
                                    break;
                                }
                                let Some(slot) = Slots::acquire(&slots, &cancel) else {
                                    break;
                                };
                                let prepared = match first_io {
                                    FirstIo::Blocking => stream.set_nonblocking(false),
                                    FirstIo::Handshake => Ok(()),
                                };
                                prepared.and_then(|()| {
                                    let _ = stream.set_nodelay(true);
                                    let handler = Arc::clone(&handler);
                                    workers.dispatch(move || handler(Accepted { stream, peer, slot }))
                                })
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::Interrupted
                                ) => continue,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                #[cfg(any(unix, windows))]
                                let result = wait_for_connection(&listener, &wake);
                                #[cfg(not(any(unix, windows)))]
                                let result = { cancel.wait(INITIAL_BACKOFF); Ok(()) };
                                result
                            }
                            Err(error) if terminal_accept_error(&error) => {
                                tracing::error!(%addr, %error, "TCP listener stopped after a permanent error");
                                break;
                            }
                            #[cfg(all(test, target_os = "linux"))]
                            Err(error) if error.raw_os_error() == Some(libc::EMFILE) => {
                                if let Some(signal) = tests::ACCEPT_EXHAUSTED.get() {
                                    let _ = signal.send(());
                                }
                                Err(error)
                            }
                            Err(e) => Err(e),
                    };
                    match result {
                        Ok(()) => backoff = INITIAL_BACKOFF,
                        Err(_) if cancel.is_cancelled() => break,
                        Err(error) => {
                            if backoff == INITIAL_BACKOFF {
                                tracing::warn!(%addr, %error, "TCP listener temporarily cannot accept connections");
                            }
                            cancel.wait(backoff);
                            backoff = (2 * backoff).min(MAX_BACKOFF);
                        }
                    }
                }
                cancel.cancel();
                running.store(false, Ordering::SeqCst);
            });
        match thread {
            Ok(thread) => self.accept_thread = Some(thread),
            Err(error) => {
                self.running.store(false, Ordering::SeqCst);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Stop accepting and wait for the accept loop to exit. Connections
    /// already running retain their permits until they finish.
    pub fn stop(&mut self) {
        self.cancel.cancel();
        self.listener.take();
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ConnectionListener {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(any(unix, windows))]
fn wait_for_connection(listener: &TcpListener, wake: &UdpSocket) -> io::Result<()> {
    use crate::common::readiness::{Events, wait};
    let read = Events {
        read: true,
        write: false,
    };
    match wait::<socket2::Socket, 2>(
        [
            &socket2::SockRef::from(listener),
            &socket2::SockRef::from(wake),
        ],
        [read; 2],
        Duration::MAX,
    ) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(()),
        Err(error) => Err(error),
    }
}

fn terminal_accept_error(error: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(10038) {
        // WSAENOTSOCK
        return true;
    }
    error.kind() == io::ErrorKind::InvalidInput
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn listener_stop_releases_a_partially_read_handshake() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let mut listener = ConnectionListener::new(socket, addr, 1);
        let (entered, ready) = std::sync::mpsc::channel();
        let (finished, result) = std::sync::mpsc::channel();
        listener
            .start_with_handshake("test-handshake-stop", move |client| {
                let mut handshake = client
                    .slot
                    .handshake(&client.stream, Duration::from_secs(30))
                    .unwrap();
                handshake.read_exact(&mut [0]).unwrap();
                entered.send(()).unwrap();
                let error = handshake.read_exact(&mut [0]).unwrap_err();
                finished.send(error.kind()).unwrap();
            })
            .unwrap();
        let mut peer = TcpStream::connect(addr).unwrap();
        peer.write_all(b"\x05").unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        listener.stop();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(2)).unwrap(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn expired_handshake_restores_blocking_io_on_the_accepted_socket() {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let mut listener = ConnectionListener::new(socket, addr, 1);
        let (ready_tx, ready) = std::sync::mpsc::channel();
        let (done, result) = std::sync::mpsc::channel();
        let timeout = Duration::from_secs(5);
        listener
            .start_with_handshake("test-handshake-timeout", move |mut client| {
                let mut byte = [0];
                let error = client
                    .slot
                    .handshake(&client.stream, Duration::from_millis(20))
                    .unwrap()
                    .read(&mut byte)
                    .unwrap_err();
                client.stream.set_read_timeout(Some(timeout)).unwrap();
                ready_tx.send(error.kind()).unwrap();
                let read = client.stream.read(&mut byte);
                done.send((read, byte)).unwrap();
            })
            .unwrap();
        let mut peer = TcpStream::connect(addr).unwrap();
        assert_eq!(
            ready.recv_timeout(timeout).unwrap(),
            io::ErrorKind::TimedOut
        );
        assert!(matches!(
            result.recv_timeout(Duration::from_millis(30)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        peer.write_all(b"x").unwrap();
        let (read, byte) = result.recv_timeout(timeout).unwrap();
        assert_eq!((read.unwrap(), byte), (1, *b"x"));
        listener.stop();
    }

    #[test]
    fn stopped_listener_interrupts_waiting_reads_and_refuses_late_registration() {
        use std::io::Read;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut listener = ConnectionListener::new(listener, addr, 1);
        let (started, ready) = std::sync::mpsc::channel();
        let (done, stopped) = std::sync::mpsc::channel();
        listener
            .start_owned("test-denied", move |accepted| {
                let waiter = Arc::new(accepted.stream);
                let _watch = accepted.slot.watch_socket(&waiter).unwrap();
                waiter
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                started.send(()).unwrap();
                let result = waiter.as_ref().read(&mut [0]);
                assert!(matches!(result, Ok(0) | Err(_)));
                assert!(accepted.slot.watch_socket(&waiter).is_none());
                assert!(accepted.slot.silent_permit().is_none());
                drop(accepted.slot);
                done.send(()).unwrap();
            })
            .unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        listener.stop();
        stopped.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(listener.active(), 0);
    }

    #[test]
    fn waiting_budget_is_per_listener_and_independent_of_socket_lifetime() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let Accepted { stream, slot, .. } = Accepted::for_test(listener.accept().unwrap().0);
        let socket = Arc::new(stream);
        let mut active: Vec<_> = (0..32).map(|_| slot.silent_permit().unwrap()).collect();
        assert!(slot.silent_permit().is_none());
        let _watch = slot.watch_socket(&socket).unwrap();
        let other = Slots::acquire(&Slots::new(1), &CancellationToken::new()).unwrap();
        assert!(other.silent_permit().is_some());
        active.pop();
        assert!(slot.silent_permit().is_some());
    }

    /// The whole point of the blocking design: an idle listener must cost
    /// nothing, and stopping it must still be immediate. This test would hang
    /// rather than fail if the wake-up stopped working.
    #[test]
    fn stop_is_immediate_while_idle() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut listener = ConnectionListener::new(listener, addr, 8);

        let served = Arc::new(AtomicUsize::new(0));
        let counter = served.clone();
        listener
            .start("test-accept", move |_stream, _peer| {
                counter.fetch_add(1, Ordering::AcqRel);
            })
            .expect("start");

        assert!(listener.is_running());

        let began = std::time::Instant::now();
        listener.stop();
        let elapsed = began.elapsed();

        assert!(
            !listener.is_running(),
            "the accept thread must have left the loop"
        );
        assert_eq!(served.load(Ordering::Acquire), 0, "nothing connected");
        assert!(
            elapsed < Duration::from_millis(500),
            "an idle listener took {elapsed:?} to stop; it must not wait out a poll interval"
        );
    }

    /// A real connection must still be accepted, and accepted promptly: the
    /// blocking loop has no tick to wait for.
    #[test]
    fn accepts_a_connection_after_starting() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut listener = ConnectionListener::new(listener, addr, 8);

        let (tx, rx) = std::sync::mpsc::channel();
        listener
            .start("test-accept", move |_stream, peer| {
                let _ = tx.send(peer);
            })
            .expect("start");

        let client = TcpStream::connect(addr).expect("connect");
        let peer = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the listener should hand the connection to a worker");
        assert_eq!(
            peer.port(),
            client.local_addr().expect("client addr").port()
        );

        listener.stop();
    }

    /// Stopping a listener that was never started must not hang or panic: the
    /// hook has nothing to wake, and `stop` still has to be safe.
    #[test]
    fn stop_without_start_is_a_noop() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut listener = ConnectionListener::new(listener, addr, 2);
        listener.stop();
        listener.stop();
    }

    #[test]
    fn descriptor_exhaustion_keeps_the_accept_loop_alive() {
        #[cfg(unix)]
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(!terminal_accept_error(&io::Error::from_raw_os_error(code)));
        }
        #[cfg(windows)]
        for code in [10024, 10055] {
            // WSAEMFILE, WSAENOBUFS
            assert!(!terminal_accept_error(&io::Error::from_raw_os_error(code)));
        }
    }

    // Only the isolated limit-test child installs this observer.
    #[cfg(target_os = "linux")]
    pub(super) static ACCEPT_EXHAUSTED: std::sync::OnceLock<std::sync::mpsc::Sender<()>> =
        std::sync::OnceLock::new();

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_accepts_again_after_descriptor_exhaustion() {
        use std::io::Read;
        use std::process::Command;
        const CHILD: &str = "CORDUIT_TEST_DESCRIPTOR_LIMIT_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "common::listener::tests::listener_accepts_again_after_descriptor_exhaustion",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            return;
        }

        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let mut listener = ConnectionListener::new(socket, addr, 8);
        let (accepted, signal) = std::sync::mpsc::channel();
        let (exhausted, observed) = std::sync::mpsc::channel();
        ACCEPT_EXHAUSTED.set(exhausted).unwrap();
        listener
            .start("test-descriptor-limit", move |_, _| {
                accepted.send(()).unwrap()
            })
            .unwrap();
        let client =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();

        // Keep existing sockets usable but prevent any new descriptor. Filling
        // the table with files races transient descriptors in other threads.
        let mut original = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        #[allow(unsafe_code)]
        {
            // SAFETY: The output pointer is valid and this child owns its limits.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut original) },
                0
            );
        }
        let set_limit = |soft| {
            let limit = libc::rlimit {
                rlim_cur: soft,
                rlim_max: original.rlim_max,
            };
            #[allow(unsafe_code)]
            // SAFETY: The initialized limit stays live through the syscall. Only
            // the soft limit of the isolated child changes.
            let status = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
            assert_eq!(status, 0);
        };
        // The harness owns descriptors 0..=2. Keeping the limit at three
        // also permits poll(2) to wait on the listener and wake socket.
        set_limit(3);
        client
            .connect_timeout(&addr.into(), Duration::from_secs(2))
            .unwrap();
        observed.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(signal.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        assert!(listener.is_running());
        set_limit(original.rlim_cur);
        signal.recv_timeout(Duration::from_secs(3)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!((&client).read(&mut [0]).unwrap(), 0);
        set_limit(3);
        listener.stop();
        set_limit(original.rlim_cur);
        assert!(!listener.is_running());
    }

    /// The slot gate releases waiters through a condvar that now has no
    /// timeout, so cancellation has to notify it explicitly.
    #[test]
    fn cancel_releases_a_thread_waiting_for_a_slot() {
        let slots = Slots::new(1);
        let cancel = CancellationToken::new();
        let held = Slots::acquire(&slots, &cancel).expect("first slot");

        let waiter_cancel = cancel.clone();
        let waiter_slots = Arc::clone(&slots);
        let waiter =
            std::thread::spawn(move || Slots::acquire(&waiter_slots, &waiter_cancel).is_none());

        std::thread::sleep(Duration::from_millis(20));
        cancel.on_cancel({
            let slots = Arc::clone(&slots);
            move || slots.wake_all()
        });
        cancel.cancel();

        assert!(
            waiter.join().expect("waiter thread"),
            "a cancelled listener must not leave a thread waiting for a slot"
        );
        drop(held);
    }
}
