use super::{padding::Scheme, session::Session};
use crate::common::stream::handshake::left;
use crate::common::{exec, timer};
use crate::engine::config::OutboundConfig;
use crate::engine::error::{Error, Result};
use courierust::courierust_net::outbound::generation;
use parking_lot::{Mutex, RwLock};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Weak};
use std::time::{Duration, Instant};

const MAX_IDLE: usize = 32;
// Only the immutable initial scheme is shared. Server updates replace the
// owning pool's Arc without changing other pools or leases in flight.
static DEFAULT_SCHEME: LazyLock<Arc<Scheme>> = LazyLock::new(|| Arc::new(Scheme::default()));

pub(super) struct Pool {
    pub(super) scheme: RwLock<Arc<Scheme>>,
    state: Mutex<State>,
    sockets: Mutex<HashMap<u64, Weak<TcpStream>>>,
    interval: Duration,
    timeout: Duration,
    retain: usize,
}

struct State {
    next: u64,
    active: Option<Arc<AtomicBool>>,
    idle: BTreeMap<u64, Arc<Idle>>,
    last_check: Instant,
    timer: Option<timer::TimerHandle>,
    checking: bool,
}

struct Idle {
    since: Instant,
    session: Mutex<Option<Session>>,
}

// A weak registration lets disconnect wake both a dial and a blocked relay.
// Dropping an old stream must never return it to a reconnected pool.
pub(super) struct Registration {
    pub(super) pool: Weak<Pool>,
    seq: u64,
    pub(super) dial: Dial,
    pub(super) socket: Arc<TcpStream>,
}

#[derive(Clone)]
pub(super) struct Dial {
    active: Arc<AtomicBool>,
    network: u64,
}

impl Dial {
    pub(super) fn check(&self) -> io::Result<()> {
        if self.network != generation() || !self.active.load(Ordering::Acquire) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            pool.sockets.lock().remove(&self.seq);
        }
    }
}

impl Pool {
    pub(super) fn new(config: &OutboundConfig) -> Result<Arc<Self>> {
        let number = |name: &str, default, min, max| {
            config.options.get(name).map_or(Ok(default), |v| {
                v.as_u64()
                    .filter(|n| (min..=max).contains(n))
                    .ok_or_else(|| Error::config(format!("AnyTLS {name} must be in {min}..={max}")))
            })
        };
        Ok(Arc::new(Self {
            scheme: RwLock::new(Arc::clone(&DEFAULT_SCHEME)),
            state: Mutex::new(State {
                next: 0,
                active: None,
                idle: BTreeMap::new(),
                last_check: Instant::now(),
                timer: None,
                checking: false,
            }),
            sockets: Mutex::new(HashMap::new()),
            interval: Duration::from_secs(number("idle-session-check-interval", 30, 1, 86400)?),
            timeout: Duration::from_secs(number("idle-session-timeout", 60, 1, 86400)?),
            retain: number("min-idle-session", 0, 0, MAX_IDLE as u64)? as usize,
        }))
    }

    // Capture before checkout or DNS. One flag shared by all leases also
    // invalidates plaintext already buffered above a shut-down socket.
    pub(super) fn begin_dial(&self) -> Dial {
        let mut state = self.state.lock();
        Dial {
            active: state
                .active
                .get_or_insert_with(|| Arc::new(AtomicBool::new(true)))
                .clone(),
            network: generation(),
        }
    }

    pub(super) fn register(
        self: &Arc<Self>,
        tcp: &TcpStream,
        dial: Dial,
    ) -> io::Result<Registration> {
        let socket = Arc::new(tcp.try_clone()?);
        let mut state = self.state.lock();
        dial.check()?;
        state.next = state
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("AnyTLS session sequence exhausted"))?;
        self.sockets
            .lock()
            .insert(state.next, Arc::downgrade(&socket));
        Ok(Registration {
            pool: Arc::downgrade(self),
            seq: state.next,
            dial,
            socket,
        })
    }

    pub(super) fn disconnect(&self) {
        let mut state = self.state.lock();
        if let Some(active) = state.active.take() {
            active.store(false, Ordering::Release);
        }
        state.timer = None;
        for socket in self.sockets.lock().drain().filter_map(|(_, s)| s.upgrade()) {
            let _ = socket.shutdown(Shutdown::Both);
        }
        state.idle.clear();
    }

    pub(super) fn take(&self, dial: &Dial, end: Instant) -> io::Result<Option<Session>> {
        loop {
            let idle = {
                let mut state = self.state.lock();
                dial.check()?;
                self.expire(&mut state, Instant::now());
                let slot = state.idle.pop_last();
                if state.idle.is_empty() {
                    state.timer = None;
                }
                slot
            };
            let Some((_, slot)) = idle else {
                return Ok(None);
            };
            let mut guard = slot
                .session
                .try_lock_until(end)
                .ok_or(io::ErrorKind::TimedOut)?;
            if let Some(mut session) = guard.take() {
                drop(guard);
                // Consume queued alerts and EOF before handing a reused session
                // to UoT v2, where SYNACK is deferred until the first write.
                let healthy = match session.poll_idle(end) {
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(error);
                    }
                    result => result.is_ok(),
                };
                left(end)?;
                dial.check()?;
                if healthy && session.registration.dial.check().is_ok() {
                    return Ok(Some(session));
                }
            }
        }
    }

    pub(super) fn put(self: &Arc<Self>, session: Session) {
        let mut state = self.state.lock();
        let seq = session.registration.seq;
        if session.registration.dial.check().is_err() {
            return;
        }
        state.idle.insert(
            seq,
            Arc::new(Idle {
                since: Instant::now(),
                session: Mutex::new(Some(session)),
            }),
        );
        if state.idle.len() > MAX_IDLE {
            state.idle.pop_first();
        }
        if state.timer.is_none() {
            let weak = Arc::downgrade(self);
            state.timer = Some(timer::every(Duration::from_secs(1), move || {
                if let Some(pool) = weak.upgrade() {
                    pool.schedule();
                }
            }));
        }
    }

    fn expire(&self, state: &mut State, now: Instant) {
        let limit = state.idle.len().saturating_sub(self.retain);
        let mut order = 0;
        state.idle.retain(|_, slot| {
            order += 1;
            order > limit || now.saturating_duration_since(slot.since) < self.timeout
        });
    }

    fn schedule(self: Arc<Self>) {
        let mut state = self.state.lock();
        if state.checking {
            return;
        }
        if state.last_check.elapsed() >= self.interval {
            state.last_check = Instant::now();
            self.expire(&mut state, Instant::now());
        }
        if state.idle.is_empty() {
            state.timer = None;
            return;
        }
        state.checking = true;
        let slots: Vec<_> = state
            .idle
            .iter()
            .map(|(&seq, slot)| (seq, Arc::downgrade(slot)))
            .collect();
        drop(state);
        // Never poll a TLS socket on the timer thread or under the pool lock.
        exec::spawn(move || {
            for (seq, slot) in slots {
                let Some(slot) = slot.upgrade() else {
                    continue;
                };
                let mut guard = slot.session.lock();
                if let Some(session) = guard.as_mut()
                    && session
                        .poll_idle(Instant::now() + Duration::from_secs(1))
                        .is_err()
                {
                    guard.take();
                    drop(guard);
                    self.state.lock().idle.remove(&seq);
                }
            }
            self.state.lock().checking = false;
        });
    }
}

#[test]
fn stale_dials_and_idle_sessions_cannot_cross_a_pool_or_network_change() {
    let (listener, client) = super::tests::setup();
    let pool = &client.pool;
    let old = pool.begin_dial();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _peer = listener.accept().unwrap();
    pool.disconnect();
    assert!(pool.register(&socket, old).is_err());
    let mut stale = pool.begin_dial();
    stale.network = stale.network.wrapping_sub(1);
    assert!(pool.register(&socket, stale).is_err());
    let make_session = || {
        Session::new(
            pool.register(&socket, pool.begin_dial()).unwrap(),
            Box::new(socket.try_clone().unwrap()),
            pool.scheme.read().clone(),
        )
    };
    let mut retired = make_session();
    retired.registration.dial.network = generation().wrapping_sub(1);
    pool.put(retired);
    assert!(pool.state.lock().idle.is_empty());
    pool.put(make_session());
    let idle = pool.state.lock().idle.values().next().unwrap().clone();
    idle.session
        .lock()
        .as_mut()
        .unwrap()
        .registration
        .dial
        .network = generation().wrapping_sub(1);
    assert!(
        pool.take(&pool.begin_dial(), Instant::now() + Duration::from_secs(1))
            .unwrap()
            .is_none()
    );
    assert!(pool.sockets.lock().is_empty());
    let pending = pool.begin_dial();
    pool.disconnect();
    pool.put(make_session());
    assert!(
        matches!(pool.take(&pending, Instant::now() + Duration::from_secs(1)), Err(e) if e.kind() == io::ErrorKind::NotConnected)
    );
    assert!(
        pool.take(&pool.begin_dial(), Instant::now() + Duration::from_secs(1))
            .unwrap()
            .is_some()
    );
}
