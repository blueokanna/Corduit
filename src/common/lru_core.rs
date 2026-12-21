//! Small `no_std + alloc` LRU cache.
//!
//! The desktop implementation uses a randomized hash table. Firmware builds
//! use this bounded vector implementation so they need no hash table or random
//! hasher. Entries are kept most-recently-used first and every mutation is
//! performed through safe ownership operations.

use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::num::NonZeroUsize;

struct Entry<K, V> {
    key: K,
    value: V,
}

pub struct LruCache<K, V, S = ()> {
    entries: Vec<Entry<K, V>>,
    capacity: usize,
    marker: core::marker::PhantomData<S>,
}

impl<K, V> LruCache<K, V, ()> {
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self::with_hasher(capacity, ())
    }
}

#[allow(dead_code)]
impl<K, V, S> LruCache<K, V, S> {
    pub fn with_hasher(capacity: NonZeroUsize, _hasher: S) -> Self {
        Self {
            entries: Vec::with_capacity(capacity.get()),
            capacity: capacity.get(),
            marker: core::marker::PhantomData,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        self.entries.iter().any(|entry| entry.key.borrow() == key)
    }

    fn position<Q>(&self, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        self.entries
            .iter()
            .position(|entry| entry.key.borrow() == key)
    }

    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        let index = self.position(key)?;
        if index != 0 {
            let entry = self.entries.remove(index);
            self.entries.insert(0, entry);
        }
        Some(&self.entries[0].value)
    }

    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        self.position(key).map(|index| &self.entries[index].value)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        let index = self.position(key)?;
        if index != 0 {
            let entry = self.entries.remove(index);
            self.entries.insert(0, entry);
        }
        Some(&mut self.entries[0].value)
    }

    pub fn put(&mut self, key: K, value: V) -> Option<V>
    where
        K: PartialEq,
    {
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            let old = core::mem::replace(&mut self.entries[index].value, value);
            if index != 0 {
                let entry = self.entries.remove(index);
                self.entries.insert(0, entry);
            }
            return Some(old);
        }

        let evicted = if self.entries.len() == self.capacity {
            self.entries.pop().map(|entry| entry.value)
        } else {
            None
        };
        self.entries.insert(0, Entry { key, value });
        evicted
    }

    pub fn pop<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: PartialEq + ?Sized,
    {
        let index = self.position(key)?;
        let Entry { key, value } = self.entries.remove(index);
        drop(key);
        Some(value)
    }

    pub(crate) fn peek_lru(&self) -> Option<(&K, &V)> {
        self.entries.last().map(|entry| (&entry.key, &entry.value))
    }

    pub fn pop_lru(&mut self) -> Option<(K, V)> {
        self.entries.pop().map(|entry| (entry.key, entry.value))
    }

    pub(crate) fn pop_lru_where(&mut self, eligible: impl Fn(&V) -> bool) -> Option<(K, V)> {
        let index = self
            .entries
            .iter()
            .rposition(|entry| eligible(&entry.value))?;
        let entry = self.entries.remove(index);
        Some((entry.key, entry.value))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            inner: self.entries.iter(),
        }
    }

    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys { inner: self.iter() }
    }
}

pub struct Iter<'a, K, V> {
    inner: core::slice::Iter<'a, Entry<K, V>>,
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|entry| (&entry.key, &entry.value))
    }
}

pub struct Keys<'a, K, V> {
    inner: Iter<'a, K, V>,
}

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(key, _)| key)
    }
}

pub struct IntoIter<K, V> {
    inner: alloc::vec::IntoIter<Entry<K, V>>,
}

impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|entry| (entry.key, entry.value))
    }
}

impl<K, V, S> IntoIterator for LruCache<K, V, S> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;

    fn into_iter(self) -> Self::IntoIter {
        IntoIter {
            inner: self.entries.into_iter(),
        }
    }
}

impl<K: fmt::Debug, V: fmt::Debug, S> fmt::Debug for LruCache<K, V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_mru_order_and_evicts_lru() {
        let mut cache = LruCache::new(NonZeroUsize::new(2).unwrap());
        assert_eq!(cache.put(1, "one"), None);
        assert_eq!(cache.put(2, "two"), None);
        assert_eq!(cache.get(&1), Some(&"one"));
        assert_eq!(cache.put(3, "three"), Some("two"));
        assert_eq!(cache.keys().copied().collect::<Vec<_>>(), [3, 1]);
    }
}
