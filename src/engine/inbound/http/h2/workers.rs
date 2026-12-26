//! Only the connection thread touches the client TLS session and HTTP/2 codec.
//! Scoped workers may finish in any order and own one origin exchange each.
use super::*;
use crate::common::{cancel::CancellationToken, driver_wake::DriverWake};
use parking_lot::Mutex;
use std::{collections::VecDeque, sync::OnceLock, thread::Scope};

const PER_CONNECTION: usize = 4;
const PROCESS_LIMIT: usize = 128;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Permit;

impl Permit {
    fn acquire() -> Option<Self> {
        ACTIVE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < PROCESS_LIMIT).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(in crate::engine::inbound) struct Signal {
    wake: OnceLock<DriverWake>,
    ready: Mutex<VecDeque<Reply>>,
    deadline: Mutex<Option<Instant>>,
}

impl Signal {
    pub(in crate::engine::inbound) fn reader<'a>(
        &'a self,
        socket: &'a TcpStream,
    ) -> impl Read + 'a {
        Transport {
            signal: self,
            socket,
        }
    }

    fn publish(&self, reply: Reply) {
        self.ready.lock().push_back(reply);
        if let Some(wake) = self.wake.get() {
            wake.notify();
        }
    }
}

struct Transport<'a> {
    signal: &'a Signal,
    socket: &'a TcpStream,
}

impl Read for Transport<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        // Wait below the TLS reader, after all buffered frames and records
        // have been consumed. A wake during a partial record is resumable.
        let deadline = *self.signal.deadline.lock();
        if let Some(deadline) = deadline {
            let delay = deadline.saturating_duration_since(Instant::now());
            let wake = self.signal.wake.get_or_init(DriverWake::new);
            let delay = {
                let ready = self.signal.ready.lock();
                if !ready.is_empty() || delay.is_zero() {
                    return Err(Error::new(ErrorKind::WouldBlock));
                }
                // Check the queue and arm under one lock to avoid lost wakes.
                wake.arm(delay, delay.min(Duration::from_millis(25)))
            };
            if !wake.tcp_readable(self.socket, delay)? {
                return Err(Error::new(ErrorKind::WouldBlock));
            }
        }
        self.socket.read(buf)
    }
}

type Handler<'a> =
    dyn Fn(Incoming, &mut Budget, &CancellationToken) -> Option<Response<Body>> + Sync + 'a;

struct Pending {
    id: u32,
    req: Incoming,
    budget: Budget,
}

pub(super) struct Workers<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    signal: &'scope Signal,
    handle: &'scope Handler<'scope>,
    queued: VecDeque<Pending>,
    running: HashMap<u32, CancellationToken>,
}

impl<'scope, 'env> Workers<'scope, 'env> {
    pub(super) fn new(
        scope: &'scope Scope<'scope, 'env>,
        signal: &'scope Signal,
        handle: &'scope Handler<'scope>,
    ) -> Self {
        Self {
            scope,
            signal,
            handle,
            queued: VecDeque::new(),
            running: HashMap::new(),
        }
    }

    fn start(&mut self) {
        while self.running.len() < PER_CONNECTION && !self.queued.is_empty() {
            let permit = Permit::acquire();
            if permit.is_none() && !self.running.is_empty() {
                // Our next completion releases a permit and retries the queue.
                break;
            }
            let Pending {
                id,
                req,
                mut budget,
            } = self.queued.pop_front().unwrap();
            let head = req.request.method == Method::HEAD;
            let cancel = CancellationToken::new();
            self.running.insert(id, cancel.clone());
            let signal = self.signal;
            let handle = self.handle;
            if let Some(permit) = permit {
                let worker = std::thread::Builder::new()
                    .name("corduit-h2-exchange".into())
                    .stack_size(crate::common::stream::RELAY_THREAD_STACK)
                    .spawn_scoped(self.scope, move || {
                        let response = if cancel.is_cancelled() {
                            None
                        } else {
                            handle(req, &mut budget, &cancel)
                        };
                        let reply = Reply::new(id, head, response, budget);
                        drop(permit);
                        signal.publish(reply);
                    });
                if worker.is_ok() {
                    continue;
                }
            }
            // REFUSED_STREAM is only valid before processing has started.
            signal.publish(Reply {
                id,
                response: Err(ErrorCode::RefusedStream),
                budget: Budget::default(),
            });
        }
    }
}

impl Dispatch for Workers<'_, '_> {
    fn submit(&mut self, id: u32, req: Incoming, budget: Budget) {
        self.queued.push_back(Pending { id, req, budget });
        self.start();
    }

    fn ready(&mut self) -> Option<Reply> {
        loop {
            let reply = self.signal.ready.lock().pop_front()?;
            let cancel = self.running.remove(&reply.id)?;
            self.start();
            if !cancel.is_cancelled() {
                return Some(reply);
            }
        }
    }

    fn cancel(&mut self, id: u32) {
        if let Some(token) = self.running.get(&id) {
            token.cancel();
        } else {
            self.queued.retain(|job| job.id != id);
        }
    }

    fn before_read(&self, deadline: Instant) {
        *self.signal.deadline.lock() = (!self.running.is_empty()).then_some(deadline);
    }
}

impl Drop for Workers<'_, '_> {
    fn drop(&mut self) {
        for token in self.running.values() {
            token.cancel();
        }
    }
}

#[cfg(test)]
#[test]
fn reset_drops_queued_work_and_shutdown_cancels_the_active_streams() {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel();
    let signal = Signal::default();
    let mut total = Budget::default();
    let handle = |req: Incoming, _: &mut Budget, cancel: &CancellationToken| {
        let id = req.request.body.as_bytes().unwrap()[0];
        tx.send(id).unwrap();
        assert!(cancel.wait(Duration::from_secs(5)));
        Some(Response::with_status(StatusCode::OK))
    };
    std::thread::scope(|scope| {
        let mut workers = Workers::new(scope, &signal, &handle);
        for id in [1, 3, 5, 7, 9, 11] {
            let mut budget = total.take(0);
            assert!(budget.resize(1));
            let req = request(
                super::tests::fields("POST", "a.test"),
                Body::from(vec![id as u8]),
                false,
            )
            .unwrap();
            workers.submit(id, Incoming::new(req, Vec::new()).unwrap(), budget);
        }
        let mut ids = (0..PER_CONNECTION)
            .map(|_| rx.recv_timeout(Duration::from_secs(2)).unwrap())
            .collect::<Vec<_>>();
        ids.sort();
        assert_eq!(ids, [1, 3, 5, 7]);
        assert_eq!(workers.queued.len(), 2);
        workers.cancel(9);
        assert_eq!(total.used.load(Ordering::Relaxed), 5);
        workers.cancel(1);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        while !workers.queued.is_empty() {
            assert!(Instant::now() < until);
            workers.before_read(until);
            assert_eq!(
                signal.reader(&client).read(&mut [0]).unwrap_err().kind,
                ErrorKind::WouldBlock
            );
            assert!(workers.ready().is_none());
        }
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), 11);
    });
    assert!(rx.try_recv().is_err());
    assert_eq!(total.used.load(Ordering::Relaxed), 0);
}
