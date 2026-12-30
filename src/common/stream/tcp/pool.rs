//! Bounded groups of TCP tunnels. Each worker owns both endpoints and any
//! framing state. DNS, dialing and negotiation finish before admission.

use super::{
    BoxStream, CancellationToken, Duplex, Events, PollBackoff, Pump, RelayAccounting, RelayStats,
};
use crate::common::cancel::CancelRegistration;
use crate::common::readiness::PollSet;
use crate::common::stream::{PrefixObserver, RELAY_THREAD_STACK, SyncStream, guard_relay};
use parking_lot::Mutex;
use std::io;
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(windows)]
mod notifications;
#[cfg(windows)]
mod window;
#[cfg(windows)]
pub(super) use window::read_limit;

const MAX_SLOTS: usize = 128;
const PLAIN_SLOTS: usize = 4;
const FRAMED_WORKERS: usize = 4;
const TCP_WORKERS: usize = 8;
const IDLE_WORKER: Duration = Duration::from_secs(1);
const WAKE_RECHECK: Duration = Duration::from_secs(30);
static WORKERS: Mutex<Vec<Mailbox>> = Mutex::new(Vec::new());
static PARALLELISM: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(TCP_WORKERS))
});

struct Tunnel {
    io: TunnelIo,
    token: CancellationToken,
    accounting: RelayAccounting,
    duplex: Duplex,
    indices: [Option<usize>; 2],
    buffered: [bool; 2],
    #[cfg(windows)]
    subscription: notifications::Subscription,
    #[cfg(windows)]
    windows: window::ReceiveWindows,
    _lifetime: Box<dyn Send>,
    wake_hook: Option<CancelRegistration>,
}

enum TunnelIo {
    Plain([TcpStream; 2]),
    Framed(Framed),
}

struct Framed {
    streams: [BoxStream; 2],
    // These numbers are only for comparison. I/O always borrows the original
    // socket through the codec, including after an intervening poll fallback.
    sources: [usize; 2],
}

fn source_id(socket: &TcpStream) -> usize {
    #[cfg(unix)]
    {
        std::os::fd::AsRawFd::as_raw_fd(socket) as usize
    }
    #[cfg(windows)]
    {
        std::os::windows::io::AsRawSocket::as_raw_socket(socket) as usize
    }
}

impl Framed {
    fn prepare(mut streams: [BoxStream; 2]) -> io::Result<Self> {
        guard_relay(|| {
            let mut sources = [0; 2];
            for (id, stream) in sources.iter_mut().zip(&mut streams) {
                stream.set_read_timeout(None)?;
                stream.set_write_timeout(None)?;
                let socket = stream.relay_socket().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "relay requires a TCP socket")
                })?;
                socket.set_nonblocking(true)?;
                *id = source_id(socket);
                stream.prepare_socket_relay();
            }
            Ok(Self { streams, sources })
        })
    }

    fn readiness(&self, interests: [Events; 2]) -> io::Result<([&TcpStream; 2], [bool; 2])> {
        // Complete the callbacks before adding either entry. A replacement
        // socket might be blocking, or have no matching Winsock registration.
        guard_relay(|| {
            let buffered =
                [0, 1].map(|i| interests[i].read && self.streams[i].relay_buffered_read());
            let [Some(left), Some(right)] = self.streams.each_ref().map(|s| s.relay_socket())
            else {
                return Err(io::Error::other("relay socket disappeared"));
            };
            let sockets = [left, right];
            if sockets.map(source_id) != self.sources {
                return Err(io::Error::other("TCP relay changed its readiness source"));
            }
            Ok((sockets, buffered))
        })
    }
}

impl Tunnel {
    fn new(
        io: TunnelIo,
        token: CancellationToken,
        accounting: RelayAccounting,
        duplex: Duplex,
        lifetime: impl Send + 'static,
    ) -> Self {
        Self {
            io,
            token,
            accounting,
            duplex,
            indices: [None; 2],
            buffered: [false; 2],
            #[cfg(windows)]
            subscription: Default::default(),
            #[cfg(windows)]
            windows: Default::default(),
            _lifetime: Box::new(lifetime),
            wake_hook: None,
        }
    }

    fn slots(&self) -> usize {
        match &self.io {
            TunnelIo::Plain(_) => PLAIN_SLOTS,
            TunnelIo::Framed(_) => 1,
        }
    }

    fn poll_deadline(&self) -> Instant {
        let deadline = self.duplex.deadline();
        #[cfg(windows)]
        if let Some(at) = self.windows.reclaim_at(&self.duplex) {
            return deadline.min(at);
        }
        deadline
    }

    #[cfg(windows)]
    fn reclaim(&mut self, now: Instant) {
        if let TunnelIo::Plain(sockets) = &self.io {
            self.windows.reclaim(sockets, &mut self.duplex, now);
        }
    }

    fn watch(&mut self, poll: &mut PollSet) -> io::Result<bool> {
        let interests = self.duplex.interests();
        let sockets = match &self.io {
            TunnelIo::Plain(sockets) => sockets.each_ref(),
            TunnelIo::Framed(framed) => {
                let (sockets, buffered) = framed.readiness(interests)?;
                self.buffered = buffered;
                sockets
            }
        };
        self.indices = [0, 1].map(|i| poll.watch(sockets[i], interests[i]));
        Ok(self.buffered.contains(&true))
    }

    fn ready(&self, poll: &PollSet) -> [Events; 2] {
        // Nothing can consume a codec's buffered input while this worker is
        // waiting. The direct notification path refreshes it after doing I/O.
        [0, 1].map(|i| {
            let mut events = poll.ready(self.indices[i]);
            events.read |= self.buffered[i];
            events
        })
    }

    fn advance(&mut self, ready: [Events; 2], pump: &mut Pump) -> io::Result<bool> {
        match &mut self.io {
            TunnelIo::Plain(sockets) => {
                let running = self.duplex.advance(
                    &mut sockets.each_ref(),
                    ready,
                    &self.token,
                    &self.accounting,
                    pump,
                )?;
                #[cfg(windows)]
                self.windows.update(sockets, &mut self.duplex);
                Ok(running)
            }
            TunnelIo::Framed(framed) => self.duplex.advance(
                &mut framed.streams,
                ready,
                &self.token,
                &self.accounting,
                pump,
            ),
        }
    }

    fn service(&mut self, ready: [Events; 2], pump: &mut Pump) -> bool {
        match guard_relay(|| self.advance(ready, pump)) {
            Ok(running) => running,
            Err(error) => {
                tracing::debug!("TCP relay ended: {error}");
                false
            }
        }
    }

    fn wake_on_cancel(&mut self, socket: &Arc<UdpSocket>) {
        let wake = Arc::downgrade(socket);
        self.wake_hook = self.token.on_cancel_scoped(move || {
            if let Some(wake) = wake.upgrade() {
                let _ = wake.send(&[1]);
            }
        });
    }
}

struct Mailbox {
    wake: Arc<UdpSocket>,
    pending: Vec<Tunnel>,
    used_slots: usize,
}

impl Mailbox {
    fn start() -> io::Result<Self> {
        let wake = open_wake_socket()?;
        let reader = Arc::clone(&wake);
        std::thread::Builder::new()
            .name("corduit-tcp-relay".into())
            .stack_size(RELAY_THREAD_STACK)
            .spawn(move || {
                let worker = Worker(reader);
                if let Err(error) = worker.run() {
                    tracing::warn!("TCP relay readiness wait failed: {error}");
                }
            })?;
        Ok(Self {
            wake,
            pending: Vec::new(),
            used_slots: 0,
        })
    }
}

fn open_wake_socket() -> io::Result<Arc<UdpSocket>> {
    let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    wake.connect(wake.local_addr()?)?;
    wake.set_nonblocking(true)?;
    Ok(Arc::new(wake))
}

/// Hand over connected TCP sockets after admission and socket options are set.
pub(crate) fn handoff_tcp(
    endpoints: [crate::common::socket::ConnectedTcp; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    idle_timeout: Duration,
    lifetime: impl Send + 'static,
) -> io::Result<()> {
    #[cfg(windows)]
    let windows = window::ReceiveWindows::new(endpoints.each_ref().map(|end| end.address.ip()));
    let sockets = endpoints.map(|end| end.stream);
    for socket in &sockets {
        socket.set_nonblocking(true)?;
    }
    let tunnel = Tunnel::new(
        TunnelIo::Plain(sockets),
        token,
        accounting,
        Duplex::new(idle_timeout, Default::default()),
        lifetime,
    );
    #[cfg(windows)]
    let tunnel = Tunnel { windows, ..tunnel };
    handoff(tunnel)
}

pub(crate) fn handoff_framed(
    streams: [BoxStream; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    idle_timeout: Duration,
    lifetime: impl Send + 'static,
) -> io::Result<()> {
    guard_relay(|| {
        for stream in &streams {
            stream.enable_tcp_keepalive();
        }
        Ok(())
    })?;
    handoff(Tunnel::new(
        TunnelIo::Framed(Framed::prepare(streams)?),
        token,
        accounting,
        Duplex::new(idle_timeout, Default::default()),
        lifetime,
    ))
}

pub(super) fn run_framed(
    streams: [BoxStream; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    idle_timeout: Duration,
    prefixes: [PrefixObserver; 2],
) -> io::Result<RelayStats> {
    // relay_with_idle_timeout already applied keepalive before selecting a backend.
    run_on_caller(Tunnel::new(
        TunnelIo::Framed(Framed::prepare(streams)?),
        token,
        accounting,
        Duplex::new(idle_timeout, prefixes),
        (),
    ))
}

fn run_on_caller(mut tunnel: Tunnel) -> io::Result<RelayStats> {
    let wake = open_wake_socket().ok();
    if let Some(wake) = &wake {
        tunnel.wake_on_cancel(wake);
    }
    let mut poll = PollSet::default();
    let mut pump = Pump::default();
    let mut backoff = PollBackoff::new();
    loop {
        if tunnel.token.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "relay cancelled",
            ));
        }
        poll.clear();
        if let Some(wake) = &wake {
            poll.watch(
                &**wake,
                Events {
                    read: true,
                    write: false,
                },
            );
        }
        #[cfg(windows)]
        tunnel.reclaim(Instant::now());
        let deadline = tunnel.poll_deadline();
        let delay = if tunnel.watch(&mut poll)? {
            Duration::ZERO
        } else {
            let recheck = if wake.is_some() {
                WAKE_RECHECK
            } else {
                Duration::from_millis(250)
            };
            deadline
                .saturating_duration_since(Instant::now())
                .min(recheck)
        };
        let result = poll.poll(delay);
        #[cfg(all(windows, feature = "relay-diagnostics"))]
        pump.probe.ready_after_wait(false);
        let polled = backoff
            .complete(result, deadline, |delay| {
                tunnel.token.wait(delay);
            })?
            .is_some();
        let ready = if polled {
            tunnel.ready(&poll)
        } else {
            [Events::default(); 2]
        };
        if !guard_relay(|| tunnel.advance(ready, &mut pump))? {
            if tunnel.token.is_cancelled() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "relay cancelled",
                ));
            }
            return Ok(tunnel.duplex.stats());
        }
    }
}

fn handoff(mut tunnel: Tunnel) -> io::Result<()> {
    if tunnel.token.is_cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "relay cancelled",
        ));
    }
    let preferred_workers = match &tunnel.io {
        TunnelIo::Plain(_) => *PARALLELISM,
        TunnelIo::Framed(_) => (*PARALLELISM).min(FRAMED_WORKERS),
    };
    let slots = tunnel.slots();
    let mut workers = WORKERS.lock();
    // Spread adjacent dials across cores before filling the bounded groups.
    let least = workers
        .iter()
        .enumerate()
        .min_by_key(|(_, m)| m.used_slots)
        .filter(|(_, m)| m.used_slots + slots <= MAX_SLOTS)
        .map(|(i, _)| i);
    let mailbox = if let Some(i) = least
        && (workers[i].used_slots == 0 || workers.len() >= preferred_workers)
    {
        &mut workers[i]
    } else {
        match Mailbox::start() {
            Ok(m) => {
                workers.push(m);
                workers.last_mut().unwrap()
            }
            Err(error) => {
                let Some(i) = least else {
                    drop(workers);
                    tracing::debug!("Using connection thread for TCP relay: {error}");
                    return run_on_caller(tunnel).map(|_| ());
                };
                &mut workers[i]
            }
        }
    };
    tunnel.wake_on_cancel(&mailbox.wake);
    mailbox.pending.push(tunnel);
    mailbox.used_slots += slots;
    if mailbox.pending.len() == 1 {
        let wake = Arc::clone(&mailbox.wake);
        drop(workers);
        let _ = wake.send(&[1]);
    }
    Ok(())
}

fn watch_active(
    active: &mut Vec<Tunnel>,
    poll: &mut PollSet,
    mut deadline: Instant,
) -> (Instant, bool) {
    let mut buffered = false;
    #[cfg(windows)]
    let now = Instant::now();
    active.retain_mut(|tunnel| {
        // A cancellation wake may have been drained while this tunnel was still queued.
        if tunnel.token.is_cancelled() {
            return false;
        }
        #[cfg(windows)]
        tunnel.reclaim(now);
        deadline = deadline.min(tunnel.poll_deadline());
        match tunnel.watch(poll) {
            Ok(ready) => {
                buffered |= ready;
                true
            }
            Err(error) => {
                tracing::debug!(%error, "TCP relay lost its readiness source");
                false
            }
        }
    });
    (deadline, buffered)
}

struct Worker(Arc<UdpSocket>);

impl Worker {
    fn position(&self, workers: &[Mailbox]) -> Option<usize> {
        workers.iter().position(|m| Arc::ptr_eq(&m.wake, &self.0))
    }

    fn collect(&self, active: &mut Vec<Tunnel>, retire_idle: bool) -> bool {
        let mut workers = WORKERS.lock();
        let index = self.position(&workers).unwrap();
        let mailbox = &mut workers[index];
        active.append(&mut mailbox.pending);
        mailbox.used_slots = active.iter().map(Tunnel::slots).sum();
        if active.is_empty() && (retire_idle || workers.len() > *PARALLELISM) {
            workers.swap_remove(index);
            return false;
        }
        true
    }

    fn run(&self) -> io::Result<()> {
        #[cfg(windows)]
        let mut notifications = notifications::Readers::new();
        let mut active = Vec::new();
        let mut pump = super::Pump::default();
        let mut poll = PollSet::default();
        let mut next_check = Instant::now();
        let mut collect = true;
        let mut backoff = PollBackoff::new();
        loop {
            // A lost notification cannot strand a queued tunnel indefinitely.
            if collect || Instant::now() >= next_check {
                let retire_idle =
                    active.is_empty() && (!collect || backoff.waiting_for_resources());
                if !self.collect(&mut active, retire_idle) {
                    return Ok(());
                }
                next_check = Instant::now()
                    + if active.is_empty() {
                        IDLE_WORKER
                    } else {
                        WAKE_RECHECK
                    };
            }
            poll.clear();
            let wake = poll.watch(
                &*self.0,
                Events {
                    read: true,
                    write: false,
                },
            );
            let before = active.len();
            let (deadline, buffered) = watch_active(&mut active, &mut poll, next_check);
            if active.len() != before {
                collect = true;
                continue;
            }
            let delay = || {
                if buffered {
                    Duration::ZERO
                } else {
                    deadline.saturating_duration_since(Instant::now())
                }
            };
            #[cfg(windows)]
            let result = if !buffered
                && notifications.service(&mut poll, &mut active, deadline, &mut pump)
            {
                Ok(())
            } else {
                let result = poll.poll(delay());
                #[cfg(feature = "relay-diagnostics")]
                pump.probe.ready_after_wait(false);
                result
            };
            #[cfg(not(windows))]
            let result = poll.poll(delay());
            let polled = backoff
                .complete(result, deadline, std::thread::sleep)?
                .is_some();
            let woke = polled && poll.ready(wake).read;
            collect = woke || !polled;
            if woke {
                for _ in 0..=MAX_SLOTS {
                    if self.0.recv(&mut [0]).is_err() {
                        break;
                    }
                }
            }
            let now = Instant::now();
            active.retain_mut(|tunnel| {
                let ready = if polled {
                    tunnel.ready(&poll)
                } else {
                    [Events::default(); 2]
                };
                if !ready.iter().any(|e| e.read || e.write)
                    && !tunnel.token.is_cancelled()
                    && now < tunnel.duplex.deadline()
                {
                    return true;
                }
                tunnel.service(ready, &mut pump)
            });
            collect |= active.len() != before;
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let mut workers = WORKERS.lock();
        if let Some(index) = self.position(&workers) {
            let mailbox = workers.swap_remove(index);
            drop(workers);
            drop(mailbox);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener};

    const TIMEOUT: Duration = Duration::from_secs(5);

    #[derive(Clone, Copy, Debug)]
    enum Fault {
        Buffered,
        Socket,
        Missing,
    }

    // A wrapper can fail before the wait or immediately after a successful read.
    struct Wrapper {
        socket: TcpStream,
        fault: Fault,
        calls_left: Cell<usize>,
    }

    impl Read for Wrapper {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.socket.read(buf)
        }
    }

    impl Write for Wrapper {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.socket.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl SyncStream for Wrapper {
        fn shutdown(&self, how: Shutdown) -> io::Result<()> {
            self.socket.shutdown(how)
        }

        fn relay_buffered_read(&self) -> bool {
            assert!(self.calls_left.get() != 0 || !matches!(self.fault, Fault::Buffered));
            false
        }

        fn relay_socket(&self) -> Option<&TcpStream> {
            if self.calls_left.get() == 0 {
                assert!(!matches!(self.fault, Fault::Socket));
                return None;
            }
            self.calls_left.set(self.calls_left.get() - 1);
            Some(&self.socket)
        }
    }

    fn connection(fault: Fault, calls: usize) -> (Tunnel, TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let pair = || {
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            peer.set_read_timeout(Some(TIMEOUT)).unwrap();
            let socket = listener.accept().unwrap().0;
            socket.set_nonblocking(true).unwrap();
            (socket, peer)
        };
        let (left, client) = pair();
        let (socket, server) = pair();
        let sources = [&left, &socket].map(source_id);
        let right = Wrapper {
            socket,
            fault,
            calls_left: Cell::new(calls),
        };
        let tunnel = Tunnel::new(
            TunnelIo::Framed(Framed {
                streams: [Box::new(left), Box::new(right)],
                sources,
            }),
            CancellationToken::new(),
            RelayAccounting::default(),
            Duplex::new(TIMEOUT, Default::default()),
            (),
        );
        (tunnel, client, server)
    }

    #[test]
    fn a_panicking_socket_query_during_setup_returns_an_error_and_closes_both_peers() {
        for calls in 0..=2 {
            let (tunnel, mut client, mut server) = connection(Fault::Socket, calls);
            let TunnelIo::Framed(Framed {
                streams: [left, right],
                ..
            }) = tunnel.io
            else {
                unreachable!()
            };
            let result = crate::common::stream::relay(left, right, CancellationToken::new());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
            for peer in [&mut client, &mut server] {
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            }
        }
    }

    #[test]
    fn replacing_either_socket_between_polls_rejects_the_tunnel_before_registration() {
        for side in 0..2 {
            let (mut tunnel, _client, _server) = connection(Fault::Missing, usize::MAX);
            let mut poll = PollSet::default();
            assert!(!tunnel.watch(&mut poll).unwrap());
            poll.clear();
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let replacement = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let TunnelIo::Framed(framed) = &mut tunnel.io else {
                unreachable!()
            };
            framed.streams[side] = Box::new(replacement);
            assert!(tunnel.watch(&mut poll).is_err());
            let (mut good, _client, _server) = connection(Fault::Missing, 1);
            assert!(!good.watch(&mut poll).unwrap());
            assert_eq!(good.indices, [Some(0), Some(1)]);
        }
    }

    #[test]
    fn failed_readiness_queries_leave_the_other_tunnel_intact() {
        for fault in [Fault::Buffered, Fault::Socket, Fault::Missing] {
            let (bad, _client, _server) = connection(fault, 0);
            let (good, mut client, mut server) = connection(Fault::Buffered, 1);
            let mut active = vec![bad, good];
            let mut poll = PollSet::default();
            watch_active(&mut active, &mut poll, Instant::now() + TIMEOUT);
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].indices, [Some(0), Some(1)]);
            client.write_all(b"a").unwrap();
            poll.poll(TIMEOUT).unwrap();
            let ready = active[0].ready(&poll);
            assert!(ready[0].read);
            assert!(active[0].service(ready, &mut Pump::default()));
            let mut data = [0];
            server.read_exact(&mut data).unwrap();
            assert_eq!(data, [b'a']);
        }
    }

    #[test]
    fn cancelled_handoff_drops_lifetime_before_polling() {
        let (mut cancelled, _cancelled_client, _cancelled_server) = connection(Fault::Missing, 1);
        let (live, _live_client, _live_server) = connection(Fault::Missing, 1);
        let (permit, released) = std::sync::mpsc::channel::<()>();
        cancelled._lifetime = Box::new(permit);
        // Model a cancellation whose wake was already drained before collection.
        cancelled.token.cancel();
        let mut active = vec![cancelled, live];
        let mut poll = PollSet::default();
        watch_active(&mut active, &mut poll, Instant::now() + TIMEOUT);

        assert_eq!(
            released.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        );
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].indices, [Some(0), Some(1)]);
    }

    #[cfg(windows)]
    #[test]
    fn failing_rearm_drops_only_the_faulty_codec() {
        for fault in [Fault::Buffered, Fault::Socket, Fault::Missing] {
            // A live socket stays associated with its original notification
            // port. Give each independent worker its own wake socket as well.
            let wake = open_wake_socket().unwrap();
            let mut readers = notifications::Readers::new();
            let (bad, mut sender, mut receiver) = connection(fault, 1);
            let (good, mut client, mut server) = connection(Fault::Missing, usize::MAX);
            let mut active = vec![bad, good];
            let mut poll = PollSet::default();
            poll.watch(
                &*wake,
                Events {
                    read: true,
                    write: false,
                },
            );
            for tunnel in &mut active {
                assert!(!tunnel.watch(&mut poll).unwrap());
            }
            sender.write_all(b"x").unwrap();
            let mut pump = Pump::default();
            if !readers.service(&mut poll, &mut active, Instant::now() + TIMEOUT, &mut pump) {
                return; // Windows without ProcessSocketNotifications.
            }
            assert_eq!(active.len(), 1, "fault {fault:?}");
            let mut data = [0];
            receiver.read_exact(&mut data).unwrap();
            assert_eq!(data, [b'x']);
            poll.clear();
            assert!(!active[0].watch(&mut poll).unwrap());
            client.write_all(b"y").unwrap();
            poll.poll(TIMEOUT).unwrap();
            let ready = active[0].ready(&poll);
            assert!(active[0].service(ready, &mut pump));
            server.read_exact(&mut data).unwrap();
            assert_eq!(data, [b'y']);
        }
    }
}
