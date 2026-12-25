//! Reassemble Hysteria and TUIC datagrams by association and packet ID.
use super::TargetAddr;
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 64;
const MAX_BYTES: usize = u16::MAX as usize;
const LIFETIME: Duration = Duration::from_secs(10);

struct Pending {
    count: u8,
    target: Option<TargetAddr>,
    parts: BTreeMap<u8, Box<[u8]>>,
    since: Instant,
    size: usize,
}

#[derive(Default)]
pub(crate) struct Fragments(HashMap<(u32, u16), Pending>);

impl Fragments {
    pub(super) fn discard(&mut self, id: u32) {
        self.0.retain(|(owner, _), _| *owner != id);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.0.retain(|_, p| now.duration_since(p.since) < LIFETIME);
    }

    pub(crate) fn add(
        &mut self,
        key: (u32, u16),
        index: u8,
        count: u8,
        target: Option<TargetAddr>,
        payload: &[u8],
    ) -> Option<(TargetAddr, Vec<u8>)> {
        if index >= count || (index == 0 && target.is_none()) || payload.len() > MAX_BYTES {
            return None;
        }
        let now = Instant::now();
        self.expire(now);
        if self.0.len() >= MAX_PENDING && !self.0.contains_key(&key) {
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
            || pending.size + payload.len() > MAX_BYTES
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
        if pending.parts.len() + 1 < usize::from(count) {
            pending.parts.insert(index, payload.into());
            return None;
        }
        // All other indices are present and sorted. Copy the completing
        // fragment straight from its frame, even when it filled an early gap.
        let complete = self.0.remove(&key)?;
        let mut data = Vec::with_capacity(complete.size);
        let mut parts = complete.parts.into_values();
        for part in parts.by_ref().take(usize::from(index)) {
            data.extend_from_slice(&part);
        }
        data.extend_from_slice(payload);
        for part in parts {
            data.extend_from_slice(&part);
        }
        Some((complete.target?, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_preserve_identity_order_and_limits() {
        let mut a = Fragments::default();
        let addr = TargetAddr::Domain("a.example".into(), 443);
        assert!(a.add((1, 0), 1, 2, None, &vec![0; 65536]).is_none());
        assert!(a.0.is_empty());
        for packet in 0..64 {
            assert!(a.add((1, packet), 1, 2, None, &[packet as u8]).is_none());
        }
        assert!(a.add((1, 65), 1, 2, None, &[0]).is_none());
        assert!(a.add((1, 2), 1, 2, None, &[99]).is_none());
        assert!(a.add((1, 2), 0, 3, Some(addr.clone()), &[0]).is_none());
        assert!(
            a.add((1, 2), 0, 2, Some(addr.clone()), &vec![0; 65535])
                .is_none()
        );
        assert_eq!(
            a.add((1, 2), 0, 2, Some(addr.clone()), &[1]).unwrap(),
            (addr, vec![1, 2])
        );
        for p in a.0.values_mut() {
            p.since -= Duration::from_secs(11);
        }
        assert!(a.add((2, 1), 1, 2, None, &[0]).is_none());
        assert_eq!(a.0.len(), 1);
    }

    #[test]
    fn every_fragment_can_complete_a_full_datagram() {
        let mut fragments = Fragments::default();
        let addr = TargetAddr::Ip("[::1]:53".parse().unwrap());
        let expected: Vec<_> = (0..255u8).flat_map(|i| [i; 257]).collect();
        for last in 0..255u8 {
            for i in (0..255u8).rev().filter(|&i| i != last) {
                let target = (i == 0).then(|| addr.clone());
                assert!(fragments.add((0, 0), i, 255, target, &[i; 257]).is_none());
            }
            let target = (last == 0).then(|| addr.clone());
            let (source, data) = fragments
                .add((0, 0), last, 255, target, &[last; 257])
                .unwrap();
            assert_eq!(source, addr);
            assert_eq!(data, expected);
            assert!(fragments.0.is_empty());
        }
    }
}
