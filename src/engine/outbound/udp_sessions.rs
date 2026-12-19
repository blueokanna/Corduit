//! Bounded UDP registration by client association and destination.

use super::{TargetAddr, UdpReplySink};
use crate::engine::error::{Error, Result};
use courierust::courierust_net::outbound::generation;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

const MAX_SESSIONS: usize = 1024;

// Sockets opened before a TUN transition carry the previous route binding.
// A late reader must only unregister its own network's association.
type Association = (usize, u64);

pub(super) struct SessionSink {
    owner: std::sync::Weak<UdpReplySink>,
    network: u64,
}

impl SessionSink {
    pub fn new(owner: &Arc<UdpReplySink>) -> Self {
        Self {
            owner: Arc::downgrade(owner),
            network: generation(),
        }
    }

    pub fn active(&self) -> bool {
        self.network == generation() && self.owner.strong_count() != 0
    }

    pub fn upgrade(&self) -> Option<Arc<UdpReplySink>> {
        if self.network != generation() {
            return None;
        }
        self.owner.upgrade()
    }
}

struct Table<T> {
    associations: HashMap<Association, HashMap<TargetAddr, Arc<T>>>,
    live: usize,
}

impl<T> Table<T> {
    fn lookup(&self, id: Association, target: &TargetAddr) -> Result<Option<Arc<T>>> {
        if let Some(session) = self.associations.get(&id).and_then(|m| m.get(target)) {
            return Ok(Some(Arc::clone(session)));
        }
        if self.live >= MAX_SESSIONS {
            return Err(Error::network(format!(
                "UDP session limit reached ({MAX_SESSIONS})"
            )));
        }
        Ok(None)
    }
}

pub(super) struct UdpSessions<T>(Arc<Mutex<Table<T>>>);

impl<T: Send + Sync + 'static> UdpSessions<T> {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Table {
            associations: HashMap::new(),
            live: 0,
        })))
    }

    #[cfg(test)]
    pub(super) fn live(&self) -> usize {
        self.0.lock().live
    }

    pub fn get_or_open<R>(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
        name: &'static str,
        open: impl FnOnce() -> Result<(T, R)>,
    ) -> Result<Arc<T>>
    where
        R: FnOnce(Arc<T>) + Send + 'static,
    {
        self.get_or_schedule(sink, target, open, |reader, read, register| {
            std::thread::Builder::new()
                .name(name.into())
                .spawn(move || {
                    let _registration = register();
                    read(reader);
                })
                .map_err(|e| Error::network(format!("Failed to spawn {name}: {e}")))?;
            Ok(())
        })
    }

    pub(super) fn get_or_schedule<R>(
        &self,
        sink: &Arc<UdpReplySink>,
        target: &TargetAddr,
        open: impl FnOnce() -> Result<(T, R)>,
        schedule: impl FnOnce(Arc<T>, R, Register<T>) -> Result<()>,
    ) -> Result<Arc<T>> {
        let generation = courierust::courierust_net::outbound::generation();
        let id = (Arc::as_ptr(sink) as usize, generation);
        if let Some(session) = self.0.lock().lookup(id, target)? {
            return Ok(session);
        }
        // DNS and socket setup can block. Only publication and admission are
        // serialized, so concurrent first datagrams share a single reader.
        let (session, read) = open()?;
        let mut table = self.0.lock();
        if generation != courierust::courierust_net::outbound::generation() {
            return Err(Error::network("Network changed during UDP setup"));
        }
        if let Some(session) = table.lookup(id, target)? {
            return Ok(session);
        }
        let session = Arc::new(session);
        let reader = Arc::clone(&session);
        let sessions = Arc::clone(&self.0);
        let key = target.clone();
        let owner = Arc::downgrade(sink);
        // Construct the guard only once admission succeeds. On failure its
        // destructor would try to acquire the table lock held here.
        schedule(
            reader,
            read,
            Box::new(move || Registration {
                sessions,
                owner,
                generation,
                target: key,
            }),
        )?;
        table
            .associations
            .entry(id)
            .or_default()
            .insert(target.clone(), Arc::clone(&session));
        table.live += 1;
        Ok(session)
    }
}

pub(super) type Register<T> = Box<dyn FnOnce() -> Registration<T> + Send>;

pub(super) struct Registration<T> {
    sessions: Arc<Mutex<Table<T>>>,
    owner: std::sync::Weak<UdpReplySink>,
    generation: u64,
    target: TargetAddr,
}

impl<T> Drop for Registration<T> {
    fn drop(&mut self) {
        let id = (self.owner.as_ptr() as usize, self.generation);
        let mut table = self.sessions.lock();
        if let Some(entries) = table.associations.get_mut(&id) {
            entries.remove(&self.target);
            if entries.is_empty() {
                table.associations.remove(&id);
            }
            table.live -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::CancellationToken;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    #[test]
    fn retired_network_cannot_deliver_late_replies_to_a_live_client() {
        let sink = UdpReplySink::new(|_, _| {});
        let mut session = SessionSink::new(&sink);
        session.network = generation().wrapping_sub(1);
        assert!(!session.active());
        assert!(session.upgrade().is_none());
    }

    #[test]
    fn old_network_reader_cannot_remove_a_replacement_association() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let id = Arc::as_ptr(&sink) as usize;
        let old = Registration {
            sessions: sessions.0.clone(),
            owner: Arc::downgrade(&sink),
            generation: 1,
            target: target.clone(),
        };
        for generation in [1, 2] {
            let mut table = sessions.0.lock();
            table.associations.insert(
                (id, generation),
                [(target.clone(), Arc::new(generation))].into(),
            );
            table.live += 1;
        }
        drop(old);
        let table = sessions.0.lock();
        assert!(table.lookup((id, 1), &target).unwrap().is_none());
        assert_eq!(*table.lookup((id, 2), &target).unwrap().unwrap(), 2);
        assert_eq!(table.live, 1);
    }

    #[test]
    fn failed_admission_does_not_publish_or_charge_a_session() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("[::1]:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let result = sessions.get_or_schedule(
            &sink,
            &target,
            || Ok(((), ())),
            |_, _, _| Err(Error::network("worker unavailable")),
        );
        assert!(result.is_err());
        assert_eq!(sessions.live(), 0);
        assert!(sessions.0.lock().associations.is_empty());
    }

    #[test]
    fn concurrent_opens_share_one_reader_only_within_the_same_association() {
        let sessions = UdpSessions::new();
        let target = TargetAddr::Ip("127.0.0.1:443".parse().unwrap());
        let sink = UdpReplySink::new(|_, _| {});
        let start = Barrier::new(4);
        let done = CancellationToken::new();
        let open = || {
            let stop = done.clone();
            Ok(((), move |_: Arc<()>| {
                stop.wait(Duration::from_secs(5));
            }))
        };
        let first = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        sessions
                            .get_or_open(&sink, &target, "udp-test", || {
                                start.wait();
                                open()
                            })
                            .unwrap()
                    })
                })
                .collect();
            let opened: Vec<_> = handles.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(opened.iter().all(|item| Arc::ptr_eq(item, &opened[0])));
            Arc::clone(&opened[0])
        });
        let other = UdpReplySink::new(|_, _| {});
        let second = sessions
            .get_or_open(&other, &target, "udp-test", open)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(sessions.0.lock().live, 2);
        done.cancel();
        let started = Instant::now();
        while sessions.0.lock().live > 0 && started.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(sessions.0.lock().associations.is_empty());
    }
}
