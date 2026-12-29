//! Bounded upstream DNS execution. Local answers are completed by the stack.

use crate::common::timer::{self, TimerHandle};
use crate::netstack::solidtcp::SolidStack;
use crate::netstack::solidtcp::stack::UdpDnsLookup;
use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const WORKERS: usize = 4;
const CAPACITY: usize = 64;
const IDLE: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(super) struct DnsDispatch(Arc<Pool>);

#[derive(Default)]
struct Pool {
    queue: Mutex<Queue>,
    ready: Condvar,
}

#[derive(Default)]
struct Queue {
    pending: VecDeque<(Arc<Job>, TimerHandle)>,
    closed: bool,
    workers: usize,
    idle: usize,
}

struct Job {
    query: UdpDnsLookup,
    stack: Arc<SolidStack>,
    deadline: Instant,
    answered: AtomicBool,
}

impl DnsDispatch {
    pub(super) fn submit(&self, stack: &Arc<SolidStack>, query: UdpDnsLookup, arrived: Instant) {
        let Some(deadline) = arrived.checked_add(query.budget()) else {
            let _ = query.fail(stack);
            return;
        };
        let mut queue = self.0.queue.lock();
        if queue.closed {
            return;
        }
        if Instant::now() >= deadline {
            drop(queue);
            stack.stats().record_dns_upstream_deadline();
            let _ = query.fail(stack);
            return;
        }
        if queue.pending.len() >= CAPACITY {
            drop(queue);
            stack.stats().record_dns_upstream_rejected();
            let _ = query.fail(stack);
            return;
        }
        if queue.idle <= queue.pending.len() && queue.workers < WORKERS {
            let pool = Arc::clone(&self.0);
            match std::thread::Builder::new()
                .name("tun-dns-upstream".into())
                .spawn(move || pool.run())
            {
                Ok(_) => {
                    queue.workers += 1;
                    queue.idle += 1;
                }
                Err(error) if queue.workers == 0 => {
                    drop(queue);
                    tracing::warn!(%error, "Could not start a TUN DNS worker");
                    stack.stats().record_dns_upstream_rejected();
                    let _ = query.fail(stack);
                    return;
                }
                Err(_) => (),
            }
        }

        let job = Arc::new(Job {
            query,
            deadline,
            stack: Arc::clone(stack),
            answered: false.into(),
        });
        let weak_pool = Arc::downgrade(&self.0);
        let expiring = Arc::clone(&job);
        let timer = timer::at(deadline, move || {
            if let Some(pool) = weak_pool.upgrade() {
                pool.expire(&expiring);
            }
        });
        queue.pending.push_back((job, timer));
        self.0.ready.notify_one();
    }

    pub(super) fn stop(&self) {
        let mut queue = self.0.queue.lock();
        queue.closed = true;
        let pending = std::mem::take(&mut queue.pending);
        self.0.ready.notify_all();
        drop(queue);
        drop(pending);
    }

    #[cfg(test)]
    pub(super) fn occupancy(&self) -> (usize, usize) {
        let queue = self.0.queue.lock();
        (queue.workers - queue.idle, queue.pending.len())
    }
}

impl Pool {
    fn run(&self) {
        let mut queue = self.queue.lock();
        loop {
            self.ready
                .wait_while_for(&mut queue, |q| q.pending.is_empty() && !q.closed, IDLE);
            queue.idle -= 1;
            let Some((job, timer)) = queue.pending.pop_front() else {
                queue.workers -= 1;
                return;
            };
            drop(queue);
            job.run();
            drop(timer);
            queue = self.queue.lock();
            queue.idle += 1;
        }
    }

    fn expire(&self, job: &Arc<Job>) {
        let mut queue = self.queue.lock();
        if queue.closed {
            return;
        }
        if let Some(index) = queue
            .pending
            .iter()
            .position(|(queued, _)| Arc::ptr_eq(queued, job))
        {
            queue.pending.remove(index);
        }
        drop(queue);
        job.timeout();
    }
}

impl Job {
    fn claim(&self) -> bool {
        self.stack.is_running() && !self.answered.swap(true, Ordering::AcqRel)
    }

    fn timeout(&self) {
        if self.claim() {
            self.stack.stats().record_dns_upstream_deadline();
            let _ = self.query.fail(&self.stack);
        }
    }

    fn run(&self) {
        if Instant::now() >= self.deadline {
            self.timeout();
            return;
        }
        if !self.stack.is_running() {
            return;
        }
        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.query.resolve(&self.stack, self.deadline)
        }))
        .unwrap_or_else(|payload| {
            crate::common::drop_panic_payload(payload);
            tracing::error!("TUN DNS resolver panicked");
            Err(crate::netstack::solidtcp::SolidTcpError::DnsError(
                "resolver panicked".into(),
            ))
        });
        if Instant::now() >= self.deadline {
            self.timeout();
        } else if self.claim() {
            let result = match verdict {
                Ok(verdict) => self.query.reply(&self.stack, verdict),
                Err(error) => {
                    tracing::debug!(%error, "TUN DNS resolution failed");
                    self.query.fail(&self.stack)
                }
            };
            if let Err(error) = result {
                tracing::debug!(%error, "TUN DNS response could not be queued");
            }
        }
    }
}

impl Drop for DnsDispatch {
    fn drop(&mut self) {
        self.stop();
    }
}
