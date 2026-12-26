//! A bounded listener for blocking handshakes and long-lived tunnels.
//!
//! Each accepted connection owns a permit. A handler can transfer that
//! permit with its socket to a shared relay worker. The listener applies
//! backpressure until a connection actually closes.
//!
//! # The accept loop does not poll
//!
//! A listener sits idle for almost all of its life, so the cost of accepting
//! nothing has to be zero. The obvious implementation — a non-blocking
//! listener plus a short sleep on `WouldBlock` — spends a wake-up on every idle
//! tick forever (a 10 ms tick is a hundred a second, per listener, whether or
//! not anyone connects), keeps the CPU out of its deep idle states, and
//! *still* delays a connection that arrives just after a tick by the rest of
//! the interval.
//!
//! This loop instead blocks in `accept` and is released by
//! [`CancellationToken::on_cancel`]: stopping the listener connects to its own
//! address, the kernel wakes the blocked `accept`, the loop sees the flag and
//! leaves. Idle cost is zero and the stop is immediate, both because the event
//! that ends the wait is the event that asked for it.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::common::cancel::{CancelRegistration, CancellationToken};
use crate::common::exec::BlockingWorkers;
use crate::common::stream::StreamHandle;

/// Budget for the single connect that releases a blocked `accept`.
///
/// Loopback handshakes complete in microseconds; the budget only exists so a
/// listener that has already closed cannot stall the stop path.
const WAKE_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);

/// Pause after an `accept` that failed transiently in a way the loop cannot
/// interpret. Unreachable on a blocking listener, and deliberately paced so a
/// listener that somehow ends up non-blocking backs off instead of spinning.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(5);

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
    /// A caller may hand over a listener in any mode — [`start`](Self::start)
    /// switches it to blocking, because the accept loop parks in `accept` and
    /// is released by cancellation rather than by a tick.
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
        if self.accept_thread.is_some() {
            return Ok(());
        }
        let listener = self
            .listener
            .take()
            .ok_or_else(|| io::Error::other("listener already consumed"))?;

        listener.set_nonblocking(false)?;

        let cancel = self.cancel.clone();
        let running = Arc::clone(&self.running);
        let slots = Arc::clone(&self.slots);
        let handler = Arc::new(handler);
        let workers = BlockingWorkers::new(thread_name, CONNECTION_THREAD_STACK);
        let addr = self.addr;

        let wake_address = wake_target(addr);
        let waking_slots = Arc::clone(&self.slots);
        cancel.on_cancel(move || {
            wake_accept(&wake_address);
            waking_slots.wake_all();
        });

        running.store(true, Ordering::SeqCst);
        self.accept_thread = Some(
            std::thread::Builder::new()
                .name(thread_name.into())
                .spawn(move || {
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        match listener.accept() {
                            Ok((stream, peer)) => {
                                if cancel.is_cancelled() {
                                    drop(stream);
                                    break;
                                }
                                if let Err(error) = stream.set_nonblocking(false) {
                                    tracing::warn!("accepted socket keeps its mode: {error}");
                                }
                                let _ = stream.set_nodelay(true);
                                let Some(slot) = Slots::acquire(&slots, &cancel) else {
                                    drop(stream);
                                    break;
                                };
                                let handler = Arc::clone(&handler);
                                if let Err(error) = workers.dispatch(move || {
                                    handler(Accepted { stream, peer, slot });
                                }) {
                                    tracing::error!("failed to start a connection thread: {error}");
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::ConnectionAborted
                                        | io::ErrorKind::ConnectionReset
                                        | io::ErrorKind::Interrupted
                                ) => {}
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                std::thread::sleep(ACCEPT_ERROR_PAUSE);
                            }
                            Err(e) => {
                                if !cancel.is_cancelled() {
                                    tracing::error!("accept error on {}: {}", addr, e);
                                }
                                break;
                            }
                        }
                    }
                    running.store(false, Ordering::SeqCst);
                })
                .map_err(|e| io::Error::other(format!("failed to spawn accept thread: {e}")))?,
        );
        Ok(())
    }

    /// Stop accepting and wait for the accept loop to exit. Connections
    /// already running retain their permits until they finish.
    pub fn stop(&mut self) {
        self.cancel.cancel();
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

/// The address a wake-up connection should be aimed at.
///
/// A listener bound to a wildcard address does not answer at the wildcard
/// address, so the wake-up goes to the loopback of the same family instead.
fn wake_target(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        _ => addr,
    }
}

/// Release a worker parked in a blocking `accept` by connecting to the
/// listener it owns. The connection is accepted and dropped; its only job is
/// to make `accept` return so the loop can read the cancellation flag.
///
/// One attempt with a short budget is deliberate. Once the accept thread has
/// already left, the port is closed — and a closed loopback port is not
/// refused on every platform, it can sit until the connect budget expires.
/// Paying that once, bounded, is better than retrying into a longer stall on
/// the stop path, and it cannot lose the wake-up in the case that matters:
/// while the thread *is* parked in `accept`, the handshake completes in
/// microseconds.
fn wake_accept(target: &SocketAddr) {
    let Ok(stream) = TcpStream::connect_timeout(target, WAKE_CONNECT_TIMEOUT) else {
        return;
    };
    let _ = stream.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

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
    fn wildcard_addresses_are_woken_on_loopback() {
        let v4: SocketAddr = "0.0.0.0:8080".parse().expect("addr");
        assert_eq!(
            wake_target(v4),
            "127.0.0.1:8080".parse::<SocketAddr>().expect("addr")
        );
        let v6: SocketAddr = "[::]:8080".parse().expect("addr");
        assert_eq!(
            wake_target(v6),
            "[::1]:8080".parse::<SocketAddr>().expect("addr")
        );
        let specific: SocketAddr = "10.0.0.5:8080".parse().expect("addr");
        assert_eq!(wake_target(specific), specific);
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
