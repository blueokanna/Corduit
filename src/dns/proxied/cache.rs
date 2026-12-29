//! Volatile answers for one resolver generation. Never populate RecurseX's
//! direct cache: its background refresh cannot open a selected proxy tunnel.
use super::Connector;
use crate::common::CancellationToken;
use crate::common::lru::LruCache;
use parking_lot::{Condvar, Mutex};
use recurse_x::query::QueryKey;
use recurse_x::{Rcode, Resolution, RrClass, RrType};
use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

#[derive(Default)]
pub(in crate::dns::engine_resolver) struct Cache(Mutex<Option<Partition>>);

struct Partition {
    network: u64,
    dial: Connector,
    answers: LruCache<QueryKey, (Instant, Arc<Resolution>)>,
    pending: HashMap<QueryKey, Arc<Pending>>,
}

impl Partition {
    fn hit(&mut self, key: &QueryKey) -> Option<Answer> {
        let (when, answer) = self.answers.get(key)?;
        let elapsed = when.elapsed().as_secs();
        if elapsed >= u64::from(answer.ttl) {
            self.answers.pop(key);
            return None;
        }
        Some(Answer {
            data: answer.clone(),
            ttl: answer.ttl - elapsed as u32,
        })
    }
}

/// Share immutable records between cache hits and simultaneous queries. Apply
/// the remaining TTL only when constructing the caller's address or wire reply.
#[derive(Clone)]
pub(in crate::dns::engine_resolver) struct Answer {
    pub(in crate::dns::engine_resolver) data: Arc<Resolution>,
    pub(in crate::dns::engine_resolver) ttl: u32,
}

type SharedResult = Result<Answer, io::ErrorKind>;

#[derive(Clone, Copy)]
pub(super) struct Limits<'a> {
    pub capacity: usize,
    pub end: Instant,
    pub cancel: Option<&'a CancellationToken>,
}

struct Pending {
    result: Mutex<Option<SharedResult>>,
    ready: Condvar,
    owner_cancel: Option<CancellationToken>,
    owner_end: Instant,
}

impl Pending {
    fn abandoned(&self) -> bool {
        self.owner_cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
    }

    // None lets a still-active caller replace an owner whose race was cancelled
    // or whose shorter request budget ran out.
    fn wait(self: &Arc<Self>, limits: Limits<'_>) -> Option<io::Result<Answer>> {
        // Each race can end independently. Wake sleepers without changing the
        // result for other consumers or keeping an abandoned exchange alive.
        let wake = |token: &CancellationToken| {
            let pending = Arc::downgrade(self);
            token.on_cancel_scoped(move || {
                if let Some(pending) = pending.upgrade() {
                    let _guard = pending.result.lock();
                    pending.ready.notify_all();
                }
            })
        };
        let _owner = self.owner_cancel.as_ref().and_then(wake);
        let _waiter = limits.cancel.and_then(wake);
        let cancelled = || limits.cancel.is_some_and(CancellationToken::is_cancelled);
        let mut result = self.result.lock();
        self.ready.wait_while_until(
            &mut result,
            |r| r.is_none() && !cancelled() && !self.abandoned(),
            limits.end,
        );
        if cancelled() {
            return Some(Err(io::ErrorKind::Interrupted.into()));
        }
        Some(match result.as_ref() {
            Some(Ok(answer)) => Ok(answer.clone()),
            _ if self.abandoned() => return None,
            Some(Err(io::ErrorKind::TimedOut))
                if self.owner_end < limits.end && Instant::now() >= self.owner_end =>
            {
                return None;
            }
            Some(Err(kind)) => Err((*kind).into()),
            None => Err(io::ErrorKind::TimedOut.into()),
        })
    }
}

// The owner must unlink its own entry and wake attached waiters even if
// fetching or decoding unwinds. An old owner may outlive its partition.
struct Owner<'a> {
    cache: &'a Cache,
    key: &'a QueryKey,
    pending: Arc<Pending>,
    result: SharedResult,
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        let mut state = self.cache.0.lock();
        if let Some(current) = state.as_mut()
            && current
                .pending
                .get(self.key)
                .is_some_and(|p| Arc::ptr_eq(p, &self.pending))
        {
            current.pending.remove(self.key);
            if !self.pending.abandoned()
                && let Ok(answer) = &self.result
                && cacheable(&answer.data)
            {
                current
                    .answers
                    .put(self.key.clone(), (Instant::now(), answer.data.clone()));
            }
        }
        drop(state);
        if Arc::strong_count(&self.pending) > 1 {
            *self.pending.result.lock() = Some(self.result.clone());
            self.pending.ready.notify_all();
        }
    }
}

fn cacheable(res: &Resolution) -> bool {
    // Restrict resident data to small address RRsets. Negative proofs,
    // signatures, aliases and arbitrary RDATA are only shared in flight.
    res.rcode == Rcode::NOERROR
        && res.class == RrClass::IN
        && res.ttl != 0
        && matches!(res.rr_type, RrType::A | RrType::AAAA)
        && (1..=8).contains(&res.answers.len())
        && res
            .answers
            .iter()
            .all(|record| record.rr_type == res.rr_type)
        && res.authorities.is_empty()
        && res.rrsigs.is_empty()
}

impl Cache {
    /// Recheck the route without holding the cache lock or creating an entry.
    /// A warm answer can avoid starting an entire parallel exchange.
    pub(super) fn cached(&self, key: &QueryKey, network: u64) -> Option<(Connector, Answer)> {
        let mut state = self.0.lock();
        let partition = state.as_mut().filter(|p| p.network == network)?;
        let answer = partition.hit(key)?;
        Some((partition.dial.clone(), answer))
    }

    #[cfg(test)]
    pub(super) fn wait_for_joiners(&self, key: &QueryKey, expected: usize, end: Instant) {
        loop {
            // The partition and owner each hold one reference.
            if self
                .0
                .lock()
                .as_ref()
                .and_then(|p| p.pending.get(key))
                .is_some_and(|p| Arc::strong_count(p) == expected + 2)
            {
                return;
            }
            assert!(Instant::now() < end, "queries did not join the owner");
            std::thread::yield_now();
        }
    }

    pub(super) fn resolve(
        &self,
        key: &QueryKey,
        dial: &Connector,
        network: u64,
        limits: Limits<'_>,
        fetch: impl FnOnce() -> io::Result<Resolution>,
    ) -> io::Result<Answer> {
        let mut takeover = false;
        let pending = loop {
            if limits.cancel.is_some_and(CancellationToken::is_cancelled) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            super::left(limits.end)?;
            let mut state = self.0.lock();
            if state
                .as_ref()
                .is_none_or(|s| s.network != network || !Arc::ptr_eq(&s.dial, dial))
            {
                // The original route was selected before we waited. Only a
                // fresh selection may replace another connector's partition.
                if takeover {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                *state = Some(Partition {
                    network,
                    dial: dial.clone(),
                    answers: LruCache::new(
                        NonZeroUsize::new(limits.capacity.clamp(1, 1024)).unwrap(),
                    ),
                    pending: HashMap::new(),
                });
            }
            let partition = state.as_mut().unwrap();
            if let Some(answer) = partition.hit(key) {
                return Ok(answer);
            }
            if let Some(other) = partition.pending.get(key)
                && !other.abandoned()
            {
                let other = other.clone();
                drop(state);
                if let Some(result) = other.wait(limits) {
                    return result;
                }
                takeover = true;
                continue;
            }
            let pending = Arc::new(Pending {
                owner_cancel: limits.cancel.cloned(),
                owner_end: limits.end,
                ready: Condvar::new(),
                result: Mutex::new(None),
            });
            partition.pending.insert(key.clone(), pending.clone());
            break pending;
        };

        let mut owner = Owner {
            cache: self,
            key,
            pending,
            result: Err(io::ErrorKind::Interrupted),
        };
        let result = fetch().map(|data| Answer {
            ttl: data.ttl,
            data: Arc::new(data),
        });
        owner.result = result.as_ref().cloned().map_err(io::Error::kind);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recurse_x::{Message, Name, RData, Record};
    use std::{thread, time::Duration};

    #[test]
    fn a_longer_budget_can_retry_after_the_coalesced_owner_times_out() {
        let cache = Cache::default();
        let dial: Connector = Arc::new(|_, _| unreachable!());
        let query = Message::query(1, Name::from_ascii("budget.test").unwrap(), RrType::A, true);
        let key = QueryKey::from_message(&query).unwrap();
        let now = Instant::now();
        let short = Limits {
            capacity: 5,
            end: now + Duration::from_millis(200),
            cancel: None,
        };
        let long = Limits {
            end: now + Duration::from_secs(5),
            ..short
        };
        let (entered, ready) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            let owner = scope.spawn(|| {
                cache.resolve(&key, &dial, 1, short, || {
                    entered.send(()).unwrap();
                    cache.wait_for_joiners(&key, 1, long.end);
                    thread::sleep(short.end.saturating_duration_since(Instant::now()));
                    Err(io::ErrorKind::TimedOut.into())
                })
            });
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            let answer = cache
                .resolve(&key, &dial, 1, long, || {
                    Ok(recurse_x::forward::response_to_resolution(
                        &key,
                        &query.error_response(Rcode::NOERROR),
                    ))
                })
                .unwrap();
            assert_eq!(answer.data.rcode, Rcode::NOERROR);
            assert_eq!(
                owner.join().unwrap().err().unwrap().kind(),
                io::ErrorKind::TimedOut
            );
        });
    }

    #[test]
    fn proxy_dns_coalesces_one_tunnel_and_expires_answers_across_networks() {
        let dial: Connector = Arc::new(|_, _| unreachable!());
        let now = Instant::now();
        let end = now + Duration::from_secs(5);
        let limits = Limits {
            capacity: 5,
            end,
            cancel: None,
        };
        let name = Name::from_ascii("example.test").unwrap();
        let mut msg = Message::query(0, name.clone(), RrType::A, true);
        let key = QueryKey::from_message(&msg).unwrap();
        msg.answers.push(Record {
            name,
            rr_type: RrType::A,
            class: RrClass::IN,
            ttl: 60,
            rdata: RData::A([192, 0, 2, 5].into()),
        });
        let cache = Cache::default();
        let success = || Ok(recurse_x::forward::response_to_resolution(&key, &msg));
        let unexpected = || panic!("duplicate DNS exchange");
        let first = thread::scope(|scope| {
            let owner = cache
                .resolve(&key, &dial, 1, limits, || {
                    for _ in 0..8 {
                        scope.spawn(|| {
                            let reply = cache.resolve(&key, &dial, 1, limits, unexpected).unwrap();
                            assert_eq!(reply.data.answers, msg.answers);
                            assert_eq!(reply.ttl, 60);
                        });
                    }
                    cache.wait_for_joiners(&key, 8, end);
                    success()
                })
                .unwrap();
            owner.data
        });
        let advance = |seconds| {
            let mut state = cache.0.lock();
            let answers = &mut state.as_mut().unwrap().answers;
            let (_, answer) = answers.pop(&key).unwrap();
            answers.put(
                key.clone(),
                (Instant::now() - Duration::from_secs(seconds), answer),
            );
        };
        advance(27);
        let cached = cache.resolve(&key, &dial, 1, limits, unexpected).unwrap();
        assert!(Arc::ptr_eq(&first, &cached.data));
        assert_eq!(cached.ttl, 33);
        assert_eq!(cached.data.answers[0].ttl, 60);
        advance(60);
        let next = cache.resolve(&key, &dial, 1, limits, success).unwrap();
        assert!(!Arc::ptr_eq(&first, &next.data));
        let rotated = cache.resolve(&key, &dial, 2, limits, success).unwrap();
        assert!(!Arc::ptr_eq(&next.data, &rotated.data));
        let other: Connector = Arc::new(|_, _| unreachable!());
        let replaced = cache.resolve(&key, &other, 2, limits, success).unwrap();
        assert!(!Arc::ptr_eq(&rotated.data, &replaced.data));
    }

    #[test]
    fn proxy_dns_cancelled_owner_yields_to_one_live_waiter_and_cannot_overwrite_it() {
        let cache = Cache::default();
        let dial: Connector = Arc::new(|_, _| unreachable!());
        let name = Name::from_ascii("retry.example").unwrap();
        let msg = Message::query(0, name.clone(), RrType::A, true);
        let key = QueryKey::from_message(&msg).unwrap();
        let reply = |last| {
            let mut msg = msg.clone();
            msg.answers.push(Record {
                name: name.clone(),
                rr_type: RrType::A,
                class: RrClass::IN,
                ttl: 60,
                rdata: RData::A([192, 0, 2, last].into()),
            });
            Ok(recurse_x::forward::response_to_resolution(&key, &msg))
        };
        let owner = CancellationToken::new();
        let quitting = CancellationToken::new();
        let live = CancellationToken::new();
        let limits = Limits {
            capacity: 4,
            end: Instant::now() + Duration::from_secs(5),
            cancel: Some(&owner),
        };
        let active = Limits {
            cancel: Some(&live),
            ..limits
        };
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let retry = || {
            cache
                .resolve(&key, &dial, 1, active, || {
                    calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    reply(2)
                })
                .unwrap()
        };
        thread::scope(|scope| {
            cache
                .resolve(&key, &dial, 1, limits, || {
                    let cancelled = scope.spawn(|| {
                        cache.resolve(
                            &key,
                            &dial,
                            1,
                            Limits {
                                cancel: Some(&quitting),
                                ..limits
                            },
                            || unreachable!(),
                        )
                    });
                    let a = scope.spawn(retry);
                    let b = scope.spawn(retry);
                    cache.wait_for_joiners(&key, 3, limits.end);
                    quitting.cancel();
                    assert_eq!(
                        cancelled.join().unwrap().err().unwrap().kind(),
                        io::ErrorKind::Interrupted
                    );
                    owner.cancel();
                    let a = a.join().unwrap();
                    let b = b.join().unwrap();
                    assert!(Arc::ptr_eq(&a.data, &b.data));
                    reply(1)
                })
                .unwrap();
        });
        assert_eq!(retry().data.answers, reply(2).unwrap().answers);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn proxy_dns_abandoned_waiter_cannot_restore_a_retired_partition() {
        let dial: Connector = Arc::new(|_, _| unreachable!());
        let replacement: Connector = Arc::new(|_, _| unreachable!());
        let msg = Message::query(
            0,
            Name::from_ascii("switch.example").unwrap(),
            RrType::A,
            true,
        );
        let key = QueryKey::from_message(&msg).unwrap();
        for (next, generation) in [(&dial, 2), (&replacement, 1)] {
            let cache = Cache::default();
            let owner = CancellationToken::new();
            let limits = Limits {
                capacity: 2,
                end: Instant::now() + Duration::from_secs(5),
                cancel: None,
            };
            thread::scope(|scope| {
                let result = cache.resolve(
                    &key,
                    &dial,
                    1,
                    Limits {
                        cancel: Some(&owner),
                        ..limits
                    },
                    || {
                        let waiter = scope.spawn(|| {
                            cache.resolve(&key, &dial, 1, limits, || panic!("stale dial"))
                        });
                        cache.wait_for_joiners(&key, 1, limits.end);
                        cache.resolve(&key, next, generation, limits, || {
                            owner.cancel();
                            assert_eq!(
                                waiter.join().unwrap().err().unwrap().kind(),
                                io::ErrorKind::Interrupted
                            );
                            Ok(recurse_x::forward::response_to_resolution(&key, &msg))
                        })?;
                        Err(io::ErrorKind::Interrupted.into())
                    },
                );
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::Interrupted);
            });
            let state = cache.0.lock();
            let current = state.as_ref().unwrap();
            assert_eq!(current.network, generation);
            assert!(Arc::ptr_eq(next, &current.dial));
            assert!(current.pending.is_empty());
        }
    }

    #[test]
    fn proxy_dns_unwinding_owner_releases_waiter_and_allows_retry() {
        let cache = Cache::default();
        let dial: Connector = Arc::new(|_, _| unreachable!());
        let msg = Message::query(
            0,
            Name::from_ascii("failed.example").unwrap(),
            RrType::A,
            true,
        );
        let key = QueryKey::from_message(&msg).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        let limits = Limits {
            capacity: 10,
            end,
            cancel: None,
        };
        thread::scope(|scope| {
            let owner = scope.spawn(|| {
                cache.resolve(&key, &dial, 1, limits, || {
                    cache.wait_for_joiners(&key, 1, end);
                    panic!("injected fetch failure");
                })
            });
            cache.wait_for_joiners(&key, 0, end);
            let error = cache
                .resolve(&key, &dial, 1, limits, || unreachable!())
                .err()
                .unwrap();
            assert!(owner.join().is_err());
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        });
        assert!(
            cache
                .resolve(&key, &dial, 1, limits, || Ok(
                    recurse_x::forward::response_to_resolution(&key, &msg)
                ))
                .is_ok()
        );
    }
}
