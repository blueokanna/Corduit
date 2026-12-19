//! A worker owns the receive cursors. Writers only borrow the codec for the
//! duration of a send and notify the worker if it skipped a busy stream.
use super::{Association, Frame, Progress, Result};
use crate::common::readiness::{Events, PollSet};
use crate::common::stream::{PollSource, RELAY_THREAD_STACK};
use crate::engine::outbound::udp_sessions::{Register, Registration};
use parking_lot::Mutex;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

const GROUP_SIZE: usize = 32;
const READ_INTEREST: Events = Events {
    read: true,
    write: false,
};
static GROUPS: Mutex<Vec<Group>> = Mutex::new(Vec::new());

#[derive(Default)]
pub(super) struct Notification {
    socket: OnceLock<Weak<UdpSocket>>,
    waiting: AtomicBool,
    pending: AtomicBool,
}

impl Notification {
    pub(super) fn wake(&self, buffered: bool) {
        if (self.waiting.swap(false, Ordering::AcqRel) || buffered)
            && !self.pending.swap(true, Ordering::AcqRel)
            && let Some(socket) = self.socket.get().and_then(Weak::upgrade)
        {
            let _ = socket.send(&[1]);
        }
    }
}

struct Reader {
    session: Arc<Association>,
    source: PollSource,
    frame: Frame,
    index: Option<usize>,
    more: bool,
    _guard: Registration<Association>,
}

impl Reader {
    fn service(&mut self, poll: &PollSet, sweep: bool) -> bool {
        let signal = &self.session.notification;
        let notified =
            signal.pending.load(Ordering::Acquire) && signal.pending.swap(false, Ordering::AcqRel);
        let ready = notified || self.more || poll.ready(self.index).read;
        if !ready && !sweep {
            return true;
        }
        self.more = false;
        for _ in 0..16 {
            // Set before try_lock so an overlapping writer cannot miss the wakeup.
            signal.waiting.store(true, Ordering::Release);
            let Some(state) = self.session.stream.try_lock() else {
                return true;
            };
            signal.waiting.store(false, Ordering::Release);
            match self.frame.step(&self.session, state, ready) {
                Progress::Pending => return true,
                Progress::Closed => return false,
                Progress::More => (),
            }
        }
        self.more = true;
        true
    }
}

struct Group {
    wake: Arc<UdpSocket>,
    new: Vec<Reader>,
    count: usize,
}

pub(super) fn schedule(
    session: Arc<Association>,
    source: PollSource,
    register: Register<Association>,
) -> Result<()> {
    let mut groups = GROUPS.lock();
    let group = if let Some(group) = groups.iter_mut().find(|g| g.count < GROUP_SIZE) {
        group
    } else {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(socket.local_addr()?)?;
        socket.set_nonblocking(true)?;
        let wake = Arc::new(socket);
        let reader = wake.clone();
        std::thread::Builder::new()
            .name("corduit-vless-udp".into())
            .stack_size(RELAY_THREAD_STACK)
            .spawn(move || {
                let worker = Worker(reader);
                if let Err(error) = worker.run() {
                    tracing::warn!("VLESS UDP polling failed: {error}");
                }
            })?;
        groups.push(Group {
            wake,
            new: Vec::new(),
            count: 0,
        });
        groups.last_mut().unwrap()
    };
    let _ = session.notification.socket.set(Arc::downgrade(&group.wake));
    group.new.push(Reader {
        session,
        source,
        frame: Frame::new(),
        index: None,
        more: true,
        _guard: register(),
    });
    group.count += 1;
    if group.new.len() == 1 {
        let _ = group.wake.send(&[1]);
    }
    Ok(())
}

struct Worker(Arc<UdpSocket>);

impl Worker {
    fn run(&self) -> io::Result<()> {
        let mut readers = Vec::new();
        let mut poll = PollSet::default();
        let sweep_interval = Duration::from_millis(500);
        let mut last_sweep = std::time::Instant::now();
        loop {
            {
                let mut groups = GROUPS.lock();
                let index = groups
                    .iter()
                    .position(|g| Arc::ptr_eq(&g.wake, &self.0))
                    .unwrap();
                let group = &mut groups[index];
                readers.append(&mut group.new);
                group.count = readers.len();
                if readers.is_empty() {
                    groups.swap_remove(index);
                    return Ok(());
                }
            }
            poll.clear();
            let wake = poll.watch(self.0.as_ref(), READ_INTEREST);
            let mut timeout = sweep_interval.saturating_sub(last_sweep.elapsed());
            for reader in &mut readers {
                reader.index = if reader.session.notification.waiting.load(Ordering::Acquire) {
                    None
                } else {
                    poll.watch(reader.source.0.as_ref(), READ_INTEREST)
                };
                if reader.more || reader.session.notification.pending.load(Ordering::Acquire) {
                    timeout = Duration::ZERO;
                }
            }
            if let Err(e) = poll.poll(timeout) {
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if poll.ready(wake).read {
                for _ in 0..GROUP_SIZE {
                    if self.0.recv(&mut [0]).is_err() {
                        break;
                    }
                }
            }
            let sweep = last_sweep.elapsed() >= sweep_interval;
            if sweep {
                last_sweep = std::time::Instant::now();
            }
            readers.retain_mut(|reader| {
                // A host-provided sink must not tear down unrelated clients.
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    reader.service(&poll, sweep)
                }))
                .unwrap_or_else(|_| {
                    reader.session.stream.lock().closed = true;
                    tracing::error!("VLESS UDP reader panicked, closing association");
                    false
                })
            });
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Release registrations after unlocking the global list. Admission
        // takes the per-outbound table lock first.
        let orphaned = {
            let mut groups = GROUPS.lock();
            groups
                .iter()
                .position(|g| Arc::ptr_eq(&g.wake, &self.0))
                .map(|i| groups.swap_remove(i))
        };
        drop(orphaned);
    }
}
