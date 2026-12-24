//! Bounded groups of DIRECT tunnels. Dialing, DNS and protocol negotiation
//! finish before admission, so a worker only handles nonblocking socket I/O.

use super::{CancellationToken, Duplex, Events, RelayAccounting};
use crate::common::readiness::PollSet;
use crate::common::stream::{RELAY_IDLE_TIMEOUT, RELAY_THREAD_STACK, SyncStream, relay_with};
use parking_lot::Mutex;
use std::io;
use std::net::{Ipv4Addr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_TUNNELS: usize = 32;
const RECHECK: Duration = Duration::from_secs(1);
static WORKERS: Mutex<Vec<Mailbox>> = Mutex::new(Vec::new());
static PARALLELISM: std::sync::LazyLock<usize> =
    std::sync::LazyLock::new(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(8)));

struct Tunnel {
    sockets: [TcpStream; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    duplex: Duplex,
    indices: [Option<usize>; 2],
    _lifetime: Box<dyn Send>,
}

struct Mailbox {
    wake: Arc<UdpSocket>,
    pending: Vec<Tunnel>,
    live: usize,
}

impl Mailbox {
    fn start() -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        let wake = Arc::new(socket);
        let reader = Arc::clone(&wake);
        std::thread::Builder::new()
            .name("corduit-direct-tcp".into())
            .stack_size(RELAY_THREAD_STACK)
            .spawn(move || {
                let worker = Worker(reader);
                if let Err(error) = worker.run() {
                    tracing::warn!("DIRECT socket polling failed: {error}");
                }
            })?;
        Ok(Self {
            wake,
            pending: Vec::new(),
            live: 0,
        })
    }
}

pub(crate) fn handoff_tcp(
    sockets: [TcpStream; 2],
    token: CancellationToken,
    accounting: RelayAccounting,
    lifetime: impl Send + 'static,
) -> io::Result<()> {
    for socket in &sockets {
        socket.enable_tcp_keepalive();
    }
    let mut workers = WORKERS.lock();
    // Spread adjacent dials across cores before filling the bounded groups.
    let least = workers
        .iter()
        .enumerate()
        .min_by_key(|(_, m)| m.live)
        .filter(|(_, m)| m.live < MAX_TUNNELS)
        .map(|(i, _)| i);
    let mailbox = if let Some(i) = least
        && (workers[i].live == 0 || workers.len() >= *PARALLELISM)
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
                    tracing::debug!("Using connection thread for DIRECT relay: {error}");
                    let [client, server] = sockets;
                    return relay_with(Box::new(client), Box::new(server), token, accounting)
                        .map(|_| ());
                };
                &mut workers[i]
            }
        }
    };
    for socket in &sockets {
        socket.set_nonblocking(true)?;
    }
    let wake = Arc::downgrade(&mailbox.wake);
    token.on_cancel(move || {
        if let Some(wake) = wake.upgrade() {
            let _ = wake.send(&[1]);
        }
    });
    mailbox.pending.push(Tunnel {
        sockets,
        token,
        accounting,
        duplex: Duplex::new(RELAY_IDLE_TIMEOUT),
        indices: [None; 2],
        _lifetime: Box::new(lifetime),
    });
    mailbox.live += 1;
    if mailbox.pending.len() == 1 {
        let wake = Arc::clone(&mailbox.wake);
        drop(workers);
        let _ = wake.send(&[1]);
    }
    Ok(())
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
        mailbox.live = active.len();
        if active.is_empty() && (retire_idle || workers.len() > *PARALLELISM) {
            workers.swap_remove(index);
            return false;
        }
        true
    }

    fn run(&self) -> io::Result<()> {
        let mut active = Vec::new();
        let mut pump = super::Pump::default();
        let mut poll = PollSet::default();
        let mut next_check = Instant::now();
        let mut collect = true;
        loop {
            // A lost notification cannot strand a queued tunnel indefinitely.
            if collect || Instant::now() >= next_check {
                let retire_idle = active.is_empty() && !collect;
                if !self.collect(&mut active, retire_idle) {
                    return Ok(());
                }
                next_check = Instant::now() + RECHECK;
            }
            poll.clear();
            let wake = poll.watch(
                &*self.0,
                Events {
                    read: true,
                    write: false,
                },
            );
            let mut deadline = next_check;
            for tunnel in &mut active {
                deadline = deadline.min(tunnel.duplex.deadline());
                let interests = tunnel.duplex.interests();
                tunnel.indices =
                    std::array::from_fn(|i| poll.watch(&tunnel.sockets[i], interests[i]));
            }
            match poll.poll(deadline.saturating_duration_since(Instant::now())) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
            collect = poll.ready(wake).read;
            if collect {
                for _ in 0..=MAX_TUNNELS {
                    if self.0.recv(&mut [0]).is_err() {
                        break;
                    }
                }
            }
            let before = active.len();
            let now = Instant::now();
            active.retain_mut(|tunnel| {
                let ready = tunnel.indices.map(|index| poll.ready(index));
                if !ready.iter().any(|e| e.read || e.write)
                    && !tunnel.token.is_cancelled()
                    && now < tunnel.duplex.deadline()
                {
                    return true;
                }
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    tunnel.duplex.advance(
                        tunnel.sockets.each_ref(),
                        ready,
                        &tunnel.token,
                        &tunnel.accounting,
                        &mut pump,
                    )
                }));
                match result {
                    Ok(Ok(running)) => running,
                    Err(_) => {
                        tracing::error!("DIRECT tunnel panicked, closing both sockets");
                        false
                    }
                    Ok(Err(error)) => {
                        tracing::debug!("DIRECT tunnel ended: {error}");
                        false
                    }
                }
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
