//! Cancellation for synchronous operations.
//!
//! A [`CancellationToken`] is a cheap, cloneable handle that flips exactly
//! once. Loops check [`CancellationToken::is_cancelled`] between bounded
//! operations, or park on [`CancellationToken::wait`] to sleep *until*
//! cancelled or a timeout.
//!
//! # Waiting without polling
//!
//! Park-with-a-timeout is only correct for a resource that has a timeout of
//! its own. It is the wrong tool for anything that blocks on the kernel — a
//! socket read, an `accept`, a TUN descriptor — because there the timeout
//! stops being a safety net and becomes *the* mechanism: the wait has to end
//! before the loop can look at the flag, so the flag is only ever seen once
//! per timeout, and the timeout has to be small for cancellation to feel
//! immediate. Small timeouts mean a worker that wakes tens or hundreds of
//! times a second to discover that nothing happened, which on a phone is
//! battery and heat spent on nothing.
//!
//! [`CancellationToken::on_cancel`] removes the coupling. A worker that would
//! otherwise block forever registers a hook that *releases* it — a
//! `shutdown()`, a wake-up connection, a `notify` — and then waits with no
//! timeout at all. Cancellation is still immediate, but it is delivered by an
//! event instead of by a timer, so idle cost drops to zero and the interval
//! no longer has to trade off against latency.
//!
//! This is the synchronous replacement for tokio's `CancellationToken` /
//! `Notify`: no futures, no reactor — a shared atomic plus a condition
//! variable.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::Duration;

/// A closure run once when the token is cancelled.
type Hook = Box<dyn FnOnce() + Send + 'static>;

// Once the token is cancelled no other thread will retry the remaining hooks.
fn run_hook(hook: impl FnOnce()) {
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook)) {
        super::drop_panic_payload(payload);
        tracing::error!("cancellation hook panicked");
    }
}

struct Inner {
    cancelled: AtomicBool,
    wake: Mutex<()>,
    cond: Condvar,
    hooks: Mutex<Vec<(u64, Hook)>>,
}

/// Removes a pending hook when its operation ends. A callback already taken
/// by `cancel` may still run, so it must refer to the operation weakly.
#[must_use = "dropping the registration removes the cancellation hook"]
pub(crate) struct CancelRegistration {
    inner: Weak<Inner>,
    id: u64,
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let removed = {
            let mut hooks = inner.hooks.lock().unwrap_or_else(|e| e.into_inner());
            hooks
                .binary_search_by_key(&self.id, |(id, _)| *id)
                .ok()
                .map(|index| hooks.remove(index))
        };
        drop(removed);
    }
}

/// A single-use cancellation signal shared by clones.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<Inner>,
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancellationToken {
    /// Create an uncancelled token.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                cancelled: AtomicBool::new(false),
                wake: Mutex::new(()),
                cond: Condvar::new(),
                hooks: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Signal cancellation. Idempotent and safe to call from any thread.
    ///
    /// Waiters are woken first, then every [`on_cancel`] hook runs, in
    /// registration order, on this thread. Hooks are expected to be quick and
    /// non-blocking — they exist to *release* a blocked worker, not to wait
    /// for it — so they run outside the internal locks and a hook that calls
    /// back into the token cannot deadlock.
    /// An unwinding hook is isolated so all remaining hooks can run.
    ///
    /// [`on_cancel`]: Self::on_cancel
    pub fn cancel(&self) {
        if self.inner.cancelled.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let _guard = self.inner.wake.lock().unwrap_or_else(|e| e.into_inner());
            self.inner.cond.notify_all();
        }
        let hooks = {
            let mut guard = self.inner.hooks.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for (_, hook) in hooks {
            run_hook(hook);
        }
    }

    /// Register a closure to run when the token is cancelled.
    ///
    /// Runs immediately when the token is already cancelled. The hook is what
    /// releases a worker that waits with no timeout of its own; see the
    /// module documentation for why that is preferable to a short poll
    /// interval.
    ///
    /// The hook runs on whichever thread calls [`cancel`](Self::cancel), so it
    /// must not block: `shutdown()`, a self-connect, a `notify_waiters()` —
    /// anything that turns a blocked wait into a returned one. It may be
    /// dropped unrun if the token is never cancelled.
    pub fn on_cancel<F>(&self, hook: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let _ = self.register(hook);
    }

    /// A long-lived token can span many successive connection attempts.
    /// Keep each callback only for the lifetime of its own operation.
    pub(crate) fn on_cancel_scoped(
        &self,
        hook: impl FnOnce() + Send + 'static,
    ) -> Option<CancelRegistration> {
        self.register(hook).map(|id| CancelRegistration {
            inner: Arc::downgrade(&self.inner),
            id,
        })
    }

    fn register(&self, hook: impl FnOnce() + Send + 'static) -> Option<u64> {
        if self.is_cancelled() {
            run_hook(hook);
            return None;
        }
        {
            let mut guard = self.inner.hooks.lock().unwrap_or_else(|e| e.into_inner());
            if !self.is_cancelled() {
                let id = guard.last().map_or(0, |(id, _)| id + 1);
                guard.push((id, Box::new(hook)));
                return Some(id);
            }
        }
        run_hook(hook);
        None
    }

    /// Whether cancellation has been signalled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Block until cancelled or `timeout` elapses. Returns `true` if the
    /// token was cancelled within the window.
    pub fn wait(&self, timeout: Duration) -> bool {
        if self.is_cancelled() {
            return true;
        }
        let (lock, cond) = (&self.inner.wake, &self.inner.cond);
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (guard, _) = cond
            .wait_timeout_while(guard, timeout, |_| !self.is_cancelled())
            .unwrap_or_else(|e| e.into_inner());
        drop(guard);
        self.is_cancelled()
    }
    /// Block until cancelled, with no timeout at all.
    ///
    /// Returns immediately when the token is already cancelled. This parks the
    /// thread indefinitely otherwise, so it is only correct when something is
    /// guaranteed to cancel the token — which is the contract
    /// [`on_cancel`](Self::on_cancel) exists to let a caller keep. Use
    /// [`wait`](Self::wait) when that guarantee is not available.
    pub fn wait_cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let (lock, cond) = (&self.inner.wake, &self.inner.cond);
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = cond
            .wait_while(guard, |_| !self.is_cancelled())
            .unwrap_or_else(|e| e.into_inner());
    }

    /// The number of hooks still registered, for tests.
    #[cfg(test)]
    pub(crate) fn pending_hooks(&self) -> usize {
        self.inner
            .hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

impl std::fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn starts_uncancelled() {
        let t = CancellationToken::new();
        assert!(!t.is_cancelled());
    }

    #[test]
    fn cancel_is_idempotent_and_visible() {
        let t = CancellationToken::new();
        t.cancel();
        t.cancel();
        assert!(t.is_cancelled());
        assert!(t.wait(Duration::from_millis(1)));
    }

    #[test]
    fn wait_returns_false_on_timeout() {
        let t = CancellationToken::new();
        assert!(!t.wait(Duration::from_millis(50)));
    }

    #[test]
    fn wait_wakes_on_cancel() {
        let t = Arc::new(CancellationToken::new());
        let t2 = t.clone();
        let h = std::thread::spawn(move || t2.wait(Duration::from_secs(30)));
        std::thread::sleep(Duration::from_millis(50));
        t.cancel();
        assert!(h.join().unwrap());
    }

    #[test]
    fn unrelated_notifications_do_not_complete_either_wait() {
        use std::sync::mpsc;
        for timed in [true, false] {
            let token = CancellationToken::new();
            let worker = token.clone();
            let (ready_tx, ready_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let handle = std::thread::spawn(move || {
                ready_tx.send(()).unwrap();
                let cancelled = if timed {
                    worker.wait(Duration::from_secs(30))
                } else {
                    worker.wait_cancelled();
                    worker.is_cancelled()
                };
                done_tx.send(cancelled).unwrap();
            });
            ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            for _ in 0..20 {
                token.inner.cond.notify_all();
                assert!(matches!(
                    done_rx.recv_timeout(Duration::from_millis(2)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ));
            }
            token.cancel();
            assert!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap());
            handle.join().unwrap();
        }
    }

    #[test]
    fn clone_shares_signal() {
        let a = CancellationToken::new();
        let b = a.clone();
        a.cancel();
        assert!(b.is_cancelled());
    }

    #[test]
    fn scoped_callbacks_retire_in_any_order_without_accumulating() {
        let token = CancellationToken::new();
        let log = Arc::new(Mutex::new(Vec::new()));
        let record = |n| {
            let log = log.clone();
            move || log.lock().unwrap().push(n)
        };
        let first = token.on_cancel_scoped(record(1));
        token.on_cancel(record(2));
        let third = token.on_cancel_scoped(record(3));
        let fourth = token.on_cancel_scoped(record(4));
        drop(third);
        drop(first);
        for _ in 0..10000 {
            drop(token.on_cancel_scoped(|| panic!("expired callback")));
        }
        assert_eq!(token.pending_hooks(), 2);
        let nested = token.on_cancel_scoped(record(5));
        drop(token.on_cancel_scoped(move || drop(nested)));
        assert_eq!(token.pending_hooks(), 2);
        token.cancel();
        drop(fourth);
        assert!(token.on_cancel_scoped(record(6)).is_none());
        assert_eq!(*log.lock().unwrap(), [2, 4, 6]);
        assert_eq!(token.pending_hooks(), 0);
    }

    #[test]
    fn on_cancel_runs_the_hook() {
        let t = CancellationToken::new();
        let hit = Arc::new(AtomicBool::new(false));
        let flag = hit.clone();
        t.on_cancel(move || flag.store(true, Ordering::Release));
        assert_eq!(t.pending_hooks(), 1);
        assert!(!hit.load(Ordering::Acquire));

        t.cancel();
        assert!(hit.load(Ordering::Acquire));
        assert_eq!(t.pending_hooks(), 0, "hooks are taken, not kept");
    }

    #[test]
    fn on_cancel_runs_immediately_when_already_cancelled() {
        let t = CancellationToken::new();
        t.cancel();
        let hit = Arc::new(AtomicBool::new(false));
        let flag = hit.clone();
        t.on_cancel(move || flag.store(true, Ordering::Release));
        assert!(hit.load(Ordering::Acquire));
        assert_eq!(t.pending_hooks(), 0);
    }

    /// The hook must land exactly once however its registration races with the
    /// cancellation: running it twice would shut a socket down twice, and
    /// dropping it would leave a worker parked forever.
    #[test]
    fn on_cancel_hook_runs_exactly_once_under_race() {
        for _ in 0..64 {
            let t = Arc::new(CancellationToken::new());
            let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

            let registrar_token = t.clone();
            let registrar_runs = runs.clone();
            let registrar = std::thread::spawn(move || {
                registrar_token.on_cancel(move || {
                    registrar_runs.fetch_add(1, Ordering::AcqRel);
                });
            });

            t.cancel();
            registrar.join().unwrap();

            assert_eq!(runs.load(Ordering::Acquire), 1);
            assert_eq!(t.pending_hooks(), 0);
        }
    }

    #[test]
    fn hook_registered_after_cancel_from_another_thread_style_race() {
        for _ in 0..64 {
            let t = CancellationToken::new();
            let watcher = t.clone();
            let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

            let canceller = std::thread::spawn(move || watcher.cancel());
            let local_runs = runs.clone();
            t.on_cancel(move || {
                local_runs.fetch_add(1, Ordering::AcqRel);
            });
            canceller.join().unwrap();

            assert_eq!(runs.load(Ordering::Acquire), 1);
        }
    }

    #[test]
    fn wait_cancelled_returns_on_cancel() {
        let t = Arc::new(CancellationToken::new());
        let t2 = t.clone();
        let h = std::thread::spawn(move || {
            t2.wait_cancelled();
            t2.is_cancelled()
        });
        std::thread::sleep(Duration::from_millis(20));
        t.cancel();
        assert!(h.join().unwrap());
    }

    #[test]
    fn wait_cancelled_returns_immediately_when_already_cancelled() {
        let t = CancellationToken::new();
        t.cancel();
        t.wait_cancelled();
    }
}
