//! Bounded FIFO for authenticated and locally generated salts. Replays never
//! refresh a slot. Keep one exact copy of each key, independent of transport.
use crate::common::error::{Error, Result};
use parking_lot::Mutex;
use std::hash::{BuildHasher, RandomState};

const LIMIT: usize = 32_768;
const EMPTY: u16 = u16::MAX;
const _: () = assert!(LIMIT.is_power_of_two() && LIMIT < EMPTY as usize);

// Listeners sharing a password can use different salt lengths. Keep a short
// salt distinct from a long one ending in sixteen zero bytes.
#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key {
    bytes: [u8; 32],
    len: u8,
}

struct Entry {
    key: Key,
    next: u16,
}

#[derive(Default)]
struct Window {
    hasher: RandomState,
    buckets: Vec<u16>,
    entries: Vec<Entry>,
    oldest: usize,
}

impl Window {
    fn bucket(&self, key: &Key) -> usize {
        self.hasher.hash_one(key) as usize & (self.buckets.len() - 1)
    }

    fn insert(&mut self, key: Key) -> bool {
        // Grow on demand. A subscription can contain thousands of idle nodes.
        if self.entries.len() == self.buckets.len() && self.entries.len() < LIMIT {
            self.buckets.resize((self.entries.len() * 2).max(8), EMPTY);
            self.buckets.fill(EMPTY);
            for index in 0..self.entries.len() {
                let bucket = self.bucket(&self.entries[index].key);
                self.entries[index].next = self.buckets[bucket];
                self.buckets[bucket] = index as u16;
            }
        }
        let bucket = self.bucket(&key);
        let mut cursor = self.buckets[bucket];
        while cursor != EMPTY {
            let entry = &self.entries[usize::from(cursor)];
            if entry.key == key {
                return false;
            }
            cursor = entry.next;
        }
        let index = if self.entries.len() < LIMIT {
            self.entries.push(Entry {
                key,
                next: self.buckets[bucket],
            });
            self.entries.len() - 1
        } else {
            let index = self.oldest;
            self.oldest = (index + 1) % LIMIT;
            // New entries go at the head, so the oldest entry must be the
            // tail of its bucket. Unlink it before reading the new head.
            let old = self.bucket(&self.entries[index].key);
            let mut head = self.buckets[old];
            if usize::from(head) == index {
                self.buckets[old] = EMPTY;
            } else {
                while usize::from(self.entries[usize::from(head)].next) != index {
                    head = self.entries[usize::from(head)].next;
                }
                self.entries[usize::from(head)].next = EMPTY;
            }
            self.entries[index] = Entry {
                key,
                next: self.buckets[bucket],
            };
            index
        };
        self.buckets[bucket] = index as u16;
        true
    }
}

#[derive(Default)]
pub(crate) struct SaltHistory(Mutex<Window>);

impl SaltHistory {
    pub(crate) fn remember(&self, salt: &[u8]) -> Result<()> {
        if !matches!(salt.len(), 16 | 32) {
            return Err(Error::protocol("Unexpected AEAD salt length"));
        }
        let mut key = Key {
            bytes: [0; 32],
            len: salt.len() as u8,
        };
        key.bytes[..salt.len()].copy_from_slice(salt);
        if !self.0.lock().insert(key) {
            return Err(Error::protocol("Duplicate AEAD salt"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_fifo_survives_growth_collisions_and_multiple_wraps() {
        let mut window = Window::default();
        assert_eq!(window.entries.capacity() + window.buckets.capacity(), 0);
        let key = |i: usize| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            Key { bytes, len: 32 }
        };
        for i in 0..LIMIT * 3 {
            if i >= LIMIT {
                assert!(!window.insert(key(i - LIMIT)));
            }
            assert!(window.insert(key(i)));
            assert!(!window.insert(key(i)));
        }
        assert_eq!(window.entries.len(), LIMIT);
        assert_eq!(window.buckets.len(), LIMIT);
        assert!(
            window.entries.capacity() * size_of::<Entry>()
                + window.buckets.capacity() * size_of::<u16>()
                <= 1216 * 1024
        );
        for i in LIMIT * 2..LIMIT * 3 {
            assert!(!window.insert(key(i)));
        }
        assert!(window.insert(key(0)));
        assert!(window.insert(key(LIMIT * 2)));
    }

    #[test]
    fn concurrent_transports_admit_a_shared_salt_once() {
        let salts = SaltHistory::default();
        assert!(salts.remember(&[0; 31]).is_err());
        for len in [16, 32] {
            let salt = &[0; 32][..len];
            salts.remember(salt).unwrap();
            assert!(salts.remember(salt).is_err());
        }
        std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| salts.remember(&[1; 16]).is_ok()))
                .collect();
            assert_eq!(
                threads
                    .into_iter()
                    .filter_map(|t| t.join().unwrap().then_some(()))
                    .count(),
                1
            );
        });
    }
}
