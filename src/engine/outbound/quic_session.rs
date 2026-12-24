//! Connection reuse for QUIC outbounds. DNS, handshakes and shutdown run outside the cache lock.
use crate::engine::error::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::sync::Arc;
use std::time::Instant;

pub(super) trait QuicSession {
    fn live(&self) -> bool;
    fn close(&self);
}

struct State<T> {
    generation: u64,
    dialing: bool,
    session: Option<Arc<T>>,
}

pub(super) struct SessionCache<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
}

impl<T> Default for SessionCache<T> {
    fn default() -> Self {
        Self {
            state: Mutex::new(State {
                generation: 0,
                dialing: false,
                session: None,
            }),
            changed: Condvar::new(),
        }
    }
}

// A failed or unwinding dial must release waiters without clearing a newer attempt.
struct Attempt<'a, T> {
    cache: &'a SessionCache<T>,
    generation: u64,
}

impl<T> Drop for Attempt<'_, T> {
    fn drop(&mut self) {
        let mut state = self.cache.state.lock();
        if state.generation == self.generation {
            state.dialing = false;
            self.cache.changed.notify_all();
        }
    }
}

impl<T: QuicSession> SessionCache<T> {
    #[cfg(any(feature = "hysteria2", test))]
    pub(super) fn current(&self) -> Option<Arc<T>> {
        self.state.lock().session.clone()
    }

    pub(super) fn disconnect(&self) {
        let old = {
            let mut state = self.state.lock();
            state.generation = state.generation.wrapping_add(1);
            state.dialing = false;
            self.changed.notify_all();
            state.session.take()
        };
        if let Some(session) = old {
            session.close();
        }
    }

    pub(super) fn get_or_connect(
        &self,
        end: Instant,
        connect: impl FnOnce() -> Result<T>,
    ) -> Result<Arc<T>> {
        let timeout = || Error::network("QUIC connection lock timed out");
        let mut state = self.state.try_lock_until(end).ok_or_else(timeout)?;
        let generation = state.generation;
        while state.dialing {
            if self.changed.wait_until(&mut state, end).timed_out() {
                return Err(timeout());
            }
            if generation != state.generation {
                return Err(Error::network("QUIC connection attempt cancelled"));
            }
        }
        if Instant::now() >= end {
            return Err(timeout());
        }
        if let Some(session) = state.session.as_ref().filter(|s| s.live()) {
            return Ok(Arc::clone(session));
        }
        let stale = state.session.take();
        state.dialing = true;
        drop(state);
        let _attempt = Attempt {
            cache: self,
            generation,
        };
        if let Some(session) = stale {
            session.close();
        }
        let session = Arc::new(connect()?);
        let mut state = self.state.lock();
        let failure = if generation != state.generation {
            Some("QUIC connection attempt cancelled")
        } else if Instant::now() >= end {
            Some("QUIC connection setup timed out")
        } else if !session.live() {
            Some("QUIC connection closed during setup")
        } else {
            None
        };
        if let Some(message) = failure {
            drop(state);
            session.close();
            return Err(Error::network(message));
        }
        state.session = Some(Arc::clone(&session));
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    #[derive(Default)]
    struct Session(Arc<AtomicBool>);

    impl QuicSession for Session {
        fn live(&self) -> bool {
            !self.0.load(Ordering::Acquire)
        }

        fn close(&self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[test]
    fn disconnect_retires_an_inflight_handshake_without_blocking_its_replacement() {
        let cache = SessionCache::default();
        let end = Instant::now() + Duration::from_secs(5);
        let (started, dialing) = mpsc::channel();
        let (release, released) = mpsc::channel();
        std::thread::scope(|scope| {
            let cache = &cache;
            let first = scope.spawn(move || {
                cache.get_or_connect(end, || {
                    let old = Session::default();
                    started.send(old.0.clone()).unwrap();
                    released.recv_timeout(Duration::from_secs(4)).unwrap();
                    Ok(old)
                })
            });
            let closed = dialing.recv_timeout(Duration::from_secs(4)).unwrap();
            assert!(cache.current().is_none());
            cache.disconnect();
            let replacement = cache
                .get_or_connect(end, || Ok(Session::default()))
                .unwrap();
            release.send(()).unwrap();
            let error = first.join().unwrap().err().unwrap();
            assert!(error.to_string().contains("cancelled"), "{error}");
            assert!(closed.load(Ordering::Acquire));
            let reused = cache
                .get_or_connect(end, || panic!("unexpected second handshake"))
                .unwrap();
            assert!(Arc::ptr_eq(&reused, &replacement));
            assert!(reused.live());
            cache.disconnect();
            assert!(!reused.live());
        });
    }

    #[test]
    fn peer_close_during_setup_is_distinct_from_timeout_and_never_cached() {
        let cache = SessionCache::default();
        let end = Instant::now() + Duration::from_secs(5);
        let error = cache
            .get_or_connect(end, || {
                let session = Session::default();
                session.close();
                Ok(session)
            })
            .err()
            .unwrap();
        assert!(error.to_string().contains("closed"), "{error}");
        assert!(cache.current().is_none());
        assert!(
            cache
                .get_or_connect(end, || Ok(Session::default()))
                .unwrap()
                .live()
        );
    }

    #[test]
    fn concurrent_requests_share_one_session_and_can_retry_after_failure() {
        let cache = SessionCache::default();
        let end = Instant::now() + Duration::from_secs(5);
        assert!(
            cache
                .get_or_connect(end, || Err(Error::network("timeout")))
                .is_err()
        );
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        cache
                            .get_or_connect(end, || Ok(Session::default()))
                            .unwrap()
                    })
                })
                .collect();
            let mut sessions = workers.into_iter().map(|worker| worker.join().unwrap());
            let first = sessions.next().unwrap();
            assert!(sessions.all(|other| Arc::ptr_eq(&first, &other)));
            first.close();
            let next = cache
                .get_or_connect(end, || Ok(Session::default()))
                .unwrap();
            assert!(next.live() && !Arc::ptr_eq(&first, &next));
        });
    }
}
