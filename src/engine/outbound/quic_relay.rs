//! Common bounded UDP reassembly and response dispatch for Hysteria 2 and TUIC v5.
use super::TargetAddr;
use crate::engine::error::{Error, Result};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

pub(super) fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| Error::network("QUIC relay timed out"))
}

struct Pending {
    count: u8,
    target: Option<TargetAddr>,
    parts: BTreeMap<u8, Vec<u8>>,
    since: Instant,
    size: usize,
}

#[derive(Default)]
pub(super) struct Fragments(HashMap<(u32, u16), Pending>);

impl Fragments {
    // At most 64 incomplete UDP payloads, each capped at 65535 bytes.
    pub(super) fn add(
        &mut self,
        key: (u32, u16),
        index: u8,
        count: u8,
        target: Option<TargetAddr>,
        payload: Vec<u8>,
    ) -> Option<(TargetAddr, Vec<u8>)> {
        if index >= count || (index == 0 && target.is_none()) {
            return None;
        }
        let now = Instant::now();
        self.0
            .retain(|_, p| now.duration_since(p.since) < Duration::from_secs(10));
        if self.0.len() >= 64 && !self.0.contains_key(&key) {
            return None;
        }
        let pending = self.0.entry(key).or_insert_with(|| Pending {
            count,
            target: None,
            parts: BTreeMap::new(),
            since: now,
            size: 0,
        });
        if pending.count != count
            || pending.parts.contains_key(&index)
            || pending.size + payload.len() > 65535
        {
            return None;
        }
        if let Some(addr) = target {
            if pending.target.as_ref().is_some_and(|old| *old != addr) {
                return None;
            }
            pending.target = Some(addr);
        }
        pending.size += payload.len();
        pending.parts.insert(index, payload);
        if pending.parts.len() != count as usize {
            return None;
        }
        let complete = self.0.remove(&key)?;
        let mut data = Vec::with_capacity(complete.size);
        for part in complete.parts.into_values() {
            data.extend(part);
        }
        Some((complete.target?, data))
    }
}

/// The thread that holds the read lock dispatches a response to the exact
/// association that requested it. No receive thread is kept alive on idle.
#[derive(Default)]
pub(super) struct Replies {
    readers: Mutex<HashMap<u32, SyncSender<Vec<u8>>>>,
    read: Mutex<()>,
}

impl Replies {
    pub(super) fn request(
        &self,
        id: u32,
        end: Instant,
        send: impl FnOnce() -> Result<()>,
        receive: impl Fn(Duration) -> Result<(u32, Vec<u8>)>,
    ) -> Result<Vec<u8>> {
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut readers = self.readers.lock();
            if readers.len() >= 256 || readers.contains_key(&id) {
                return Err(Error::network("QUIC UDP association unavailable"));
            }
            readers.insert(id, tx);
        }
        let result = (|| {
            remaining(end)?;
            send()?;
            loop {
                if let Ok(data) = rx.try_recv() {
                    return Ok(data);
                }
                let Some(_guard) = self
                    .read
                    .try_lock_for(remaining(end)?.min(Duration::from_millis(10)))
                else {
                    continue;
                };
                if let Ok(data) = rx.try_recv() {
                    return Ok(data);
                }
                let (session, data) = receive(remaining(end)?)?;
                if session == id {
                    return Ok(data);
                }
                if let Some(dest) = self.readers.lock().get(&session) {
                    let _ = dest.try_send(data);
                }
            }
        })();
        self.readers.lock().remove(&id);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragments_preserve_identity_order_and_limits() {
        let mut a = Fragments::default();
        let addr = TargetAddr::Domain("a.example".into(), 443);
        for packet in 0..64 {
            assert!(a.add((1, packet), 1, 2, None, vec![packet as u8]).is_none());
        }
        assert!(a.add((1, 65), 1, 2, None, vec![0]).is_none());
        assert!(a.add((1, 2), 1, 2, None, vec![99]).is_none());
        assert!(a.add((1, 2), 0, 3, Some(addr.clone()), vec![0]).is_none());
        assert!(
            a.add((1, 2), 0, 2, Some(addr.clone()), vec![0; 65535])
                .is_none()
        );
        assert_eq!(
            a.add((1, 2), 0, 2, Some(addr.clone()), vec![1]).unwrap(),
            (addr, vec![1, 2])
        );
        for p in a.0.values_mut() {
            p.since -= Duration::from_secs(11);
        }
        assert!(a.add((2, 1), 1, 2, None, vec![0]).is_none());
        assert_eq!(a.0.len(), 1);
    }
    #[test]
    fn concurrent_requests_receive_only_their_own_replies() {
        let replies = Replies::default();
        let barrier = std::sync::Barrier::new(2);
        let queue = Mutex::new(vec![(1, vec![1]), (2, vec![2]), (3, vec![3])]);
        std::thread::scope(|scope| {
            for id in [1, 2] {
                let (r, b, q) = (&replies, &barrier, &queue);
                scope.spawn(move || {
                    assert_eq!(
                        r.request(
                            id,
                            Instant::now() + Duration::from_secs(2),
                            || {
                                b.wait();
                                Ok(())
                            },
                            |_| Ok(q.lock().pop().unwrap())
                        )
                        .unwrap(),
                        [id as u8]
                    )
                });
            }
        });
        assert!(replies.readers.lock().is_empty());
    }
}
