//! A single-threaded timer scheduler for the synchronous engine.
//!
//! Corduit needs timers for health checks, provider refresh and idle
//! reaping, but has no async runtime to schedule onto. [`Timer`] is a
//! dedicated scheduler thread with an ordered queue of deadlines. Callbacks run
//! on the timer thread and must be short — long-running work should be
//! delegated to the work-stealing pool *by the callback itself*
//! ([`crate::common::exec::spawn`]).
//!
//! Two schedules:
//!
//! * [`Timer::after`] — fire once after a delay.
//! * [`Timer::every`] — fire repeatedly; the next tick is scheduled *after*
//!   the previous callback returns, so executions never overlap and there is
//!   no interval drift accumulation.
//!
//! Every schedule returns a [`TimerHandle`]; dropping it cancels the timer.
//! Cancelling a timer removes its pending deadline and callback immediately.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

type Job = Box<dyn FnMut() + Send + 'static>;

struct Entry {
    /// Cancellation flag shared with the handle.
    cancelled: Arc<AtomicBool>,
    /// The job to run. For `every`, rescheduled after each completion.
    job: Job,
    /// Present for repeating timers: the period.
    period: Option<Duration>,
}

/// Scheduler state, guarded by the mutex in [`Core`]. Holding it makes the
/// whole [`Core`] `Sync` (parking_lot's `Mutex<T>` is `Sync` when `T: Send`),
/// which is what lets the timer live in a `static`.
struct Inner {
    jobs: BTreeMap<(Instant, u64), Entry>,
    /// The current deadline for each scheduled handle, including after rearming.
    deadlines: BTreeMap<u64, Instant>,
    /// Monotonic id source.
    next_id: u64,
    shutdown: bool,
}

struct Core {
    inner: parking_lot::Mutex<Inner>,
    wake: parking_lot::Condvar,
}

impl Inner {
    fn schedule(&mut self, id: u64, deadline: Instant, entry: Entry) {
        self.jobs.insert((deadline, id), entry);
        self.deadlines.insert(id, deadline);
    }
}

/// A timer scheduler. Drop stops and joins its thread.
pub struct Timer {
    core: Arc<Core>,
    /// The scheduler thread; joined by [`Drop`].
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Timer {
    /// Stop the scheduler and wait for it to exit. The thread parks on the
    /// condvar until `shutdown` is set, so the join returns promptly rather
    /// than waiting for the next deadline.
    fn drop(&mut self) {
        let pending = {
            let mut inner = self.core.inner.lock();
            inner.shutdown = true;
            inner.deadlines.clear();
            std::mem::take(&mut inner.jobs)
        };
        self.core.wake.notify_one();
        drop(pending);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Default for Timer {
    fn default() -> Self {
        Self::new()
    }
}

impl Timer {
    /// Start a scheduler thread.
    pub fn new() -> Self {
        let core = Arc::new(Core {
            inner: parking_lot::Mutex::new(Inner {
                jobs: BTreeMap::new(),
                deadlines: BTreeMap::new(),
                next_id: 0,
                shutdown: false,
            }),
            wake: parking_lot::Condvar::new(),
        });
        let c = core.clone();
        let thread = std::thread::Builder::new()
            .name("corduit-timer".into())
            .spawn(move || Self::run(&c))
            .expect("timer thread");
        Self {
            core,
            thread: Some(thread),
        }
    }

    fn run(core: &Core) {
        loop {
            let mut guard = core.inner.lock();
            while !guard.shutdown {
                let next = guard
                    .jobs
                    .first_key_value()
                    .map(|(&(deadline, _), _)| deadline);
                match next {
                    None => core.wake.wait(&mut guard),
                    Some(deadline) => {
                        let now = Instant::now();
                        if deadline <= now {
                            break;
                        }
                        let _ = core.wake.wait_for(&mut guard, deadline - now);
                    }
                }
            }
            if guard.shutdown {
                return;
            }

            let Some(((deadline, id), mut entry)) = guard.jobs.pop_first() else {
                continue;
            };
            guard.deadlines.remove(&id);
            drop(guard);
            if entry.cancelled.load(Ordering::Acquire) {
                continue;
            }

            (entry.job)();
            if let Some(period) = entry.period {
                let deadline = next_deadline(deadline, period, Instant::now());
                let mut guard = core.inner.lock();
                if !guard.shutdown && !entry.cancelled.load(Ordering::Acquire) {
                    guard.schedule(id, deadline, entry);
                }
            }
        }
    }

    /// Fire `f` once after `delay`.
    pub fn after<F>(&self, delay: Duration, f: F) -> TimerHandle
    where
        F: FnMut() + Send + 'static,
    {
        self.insert(Instant::now() + delay, None, f)
    }

    /// Fire `f` every `period`, serialized (next tick starts after the
    /// previous callback completes).
    ///
    /// Panics if `period` is zero.
    pub fn every<F>(&self, period: Duration, f: F) -> TimerHandle
    where
        F: FnMut() + Send + 'static,
    {
        assert!(!period.is_zero(), "timer period must be positive");
        self.insert(Instant::now() + period, Some(period), f)
    }

    fn insert<F>(&self, deadline: Instant, period: Option<Duration>, f: F) -> TimerHandle
    where
        F: FnMut() + Send + 'static,
    {
        let mut guard = self.core.inner.lock();
        guard.next_id += 1;
        let id = guard.next_id;
        let cancelled = Arc::new(AtomicBool::new(false));
        let wake = guard
            .jobs
            .first_key_value()
            .is_none_or(|(&(first, _), _)| deadline < first);
        guard.schedule(
            id,
            deadline,
            Entry {
                cancelled: cancelled.clone(),
                job: Box::new(f),
                period,
            },
        );
        drop(guard);
        if wake {
            self.core.wake.notify_one();
        }
        TimerHandle {
            core: self.core.clone(),
            id,
            cancelled,
        }
    }
}

fn next_deadline(previous: Instant, period: Duration, now: Instant) -> Instant {
    let elapsed = now.duration_since(previous);
    if elapsed < period {
        return previous + period;
    }
    // Preserve the phase even after missing many ticks during a slow callback.
    let remainder = elapsed.as_nanos() % period.as_nanos();
    let into_period = Duration::new(
        (remainder / 1_000_000_000) as u64,
        (remainder % 1_000_000_000) as u32,
    );
    now + (period - into_period)
}

/// A live timer. Dropping or calling [`TimerHandle::cancel`] cancels it.
#[derive(Clone)]
pub struct TimerHandle {
    core: Arc<Core>,
    id: u64,
    cancelled: Arc<AtomicBool>,
}

impl TimerHandle {
    /// Cancel the timer. Idempotent.
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            let mut guard = self.core.inner.lock();
            if let Some(deadline) = guard.deadlines.remove(&self.id) {
                let key = (deadline, self.id);
                let wake = guard
                    .jobs
                    .first_key_value()
                    .is_some_and(|(first, _)| *first == key);
                let entry = guard.jobs.remove(&key);
                drop(guard);
                if wake {
                    self.core.wake.notify_one();
                }
                // A callback can own another handle on this same scheduler.
                drop(entry);
            }
        }
    }

    /// Whether this timer has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

impl Drop for TimerHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// The process-wide timer scheduler.
pub fn timer() -> &'static Timer {
    static TIMER: std::sync::LazyLock<Timer> = std::sync::LazyLock::new(Timer::new);
    &TIMER
}

/// Fire `f` once after `delay` on the global timer.
pub fn after<F>(delay: Duration, f: F) -> TimerHandle
where
    F: FnMut() + Send + 'static,
{
    timer().after(delay, f)
}

pub(crate) fn at(deadline: Instant, f: impl FnMut() + Send + 'static) -> TimerHandle {
    timer().insert(deadline, None, f)
}

/// Fire `f` every `period` on the global timer.
pub fn every<F>(period: Duration, f: F) -> TimerHandle
where
    F: FnMut() + Send + 'static,
{
    timer().every(period, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn after_fires_once() {
        let t = Timer::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let _handle = t.after(Duration::from_millis(30), move || {
            h.fetch_add(1, Ordering::SeqCst);
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while hits.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cancel_prevents_fire() {
        let t = Timer::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let handle = t.after(Duration::from_millis(30), move || {
            h.fetch_add(1, Ordering::SeqCst);
        });
        handle.cancel();
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn cancelling_a_burst_only_retains_live_deadlines() {
        let timer = Timer::new();
        let delay = Duration::from_secs(600);
        let oldest = timer.after(delay, || {});
        for _ in 0..10_000 {
            drop(timer.after(delay, || {}));
        }
        let inner = timer.core.inner.lock();
        assert_eq!(inner.jobs.len(), 1);
        assert_eq!(inner.deadlines.len(), 1);
        drop(inner);
        drop(oldest);
    }

    #[test]
    fn cancelling_after_a_repeating_timer_reschedules_releases_its_job() {
        let timer = Timer::new();
        let token = Arc::new(());
        let captured = Arc::clone(&token);
        let (ready, fired) = std::sync::mpsc::sync_channel(1);
        let handle = timer.insert(Instant::now(), Some(Duration::from_secs(600)), move || {
            std::hint::black_box(&captured);
            let _ = ready.try_send(());
        });
        fired.recv_timeout(Duration::from_secs(5)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if timer.core.inner.lock().deadlines.contains_key(&handle.id) {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        handle.cancel();
        assert_eq!(Arc::strong_count(&token), 1);
    }

    #[test]
    fn next_tick_preserves_phase_after_missed_periods() {
        let start = Instant::now();
        let period = Duration::from_nanos(10);
        let now = start + Duration::from_secs(60) + Duration::from_nanos(3);
        assert_eq!(
            next_deadline(start, period, now),
            now + Duration::from_nanos(7)
        );
    }

    #[test]
    fn every_fires_repeatedly_and_serialized() {
        let t = Timer::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        let (h, a, m) = (hits.clone(), active.clone(), max_active.clone());
        let _handle = t.every(Duration::from_millis(10), move || {
            let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
            m.fetch_max(cur, Ordering::SeqCst);
            h.fetch_add(1, Ordering::SeqCst);
            a.fetch_sub(1, Ordering::SeqCst);
        });

        let deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let n = hits.load(Ordering::SeqCst);
        assert!(n >= 3, "expected at least 3 firings, got {n}");
        assert_eq!(
            max_active.load(Ordering::SeqCst),
            1,
            "callbacks must not overlap"
        );
    }

    #[test]
    fn drop_handle_cancels() {
        let t = Timer::new();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        {
            let _handle = t.after(Duration::from_millis(20), move || {
                h.fetch_add(1, Ordering::SeqCst);
            });
        }
        std::thread::sleep(Duration::from_millis(70));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }
}
