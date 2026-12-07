//! A map with a hard capacity and first-in-first-out eviction.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

/// A hash map that never holds more than `capacity` entries.
///
/// Inserting a new key into a full map removes the key that was inserted
/// first. Replacing the value of an existing key does not change its position
/// in the eviction order, and reading never does (this is FIFO, not LRU).
#[derive(Debug)]
pub(crate) struct FifoMap<K, V> {
    capacity: usize,
    map: HashMap<K, V>,
    order: VecDeque<K>,
    evictions: u64,
}

impl<K: Copy + Eq + Hash, V> FifoMap<K, V> {
    /// A map holding at most `capacity` entries (a capacity of 0 is treated as 1).
    pub(crate) fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), map: HashMap::new(), order: VecDeque::new(), evictions: 0 }
    }

    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    /// Inserts or replaces. Returns the number of entries evicted to make room (0 or 1).
    pub(crate) fn insert(&mut self, key: K, value: V) -> usize {
        if self.map.insert(key, value).is_some() {
            return 0;
        }
        self.order.push_back(key);
        let mut evicted = 0;
        while self.map.len() > self.capacity {
            let Some(oldest) = self.order.pop_front() else { break };
            if self.map.remove(&oldest).is_some() {
                evicted += 1;
            }
        }
        self.evictions += evicted as u64;
        evicted
    }

    /// Removes a key. Returns its value, or `None` when the key was absent.
    ///
    /// The key also leaves the eviction order (a linear pass over the order
    /// queue), so inserting it again later makes it the newest entry.
    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let value = self.map.remove(key)?;
        self.order.retain(|k| k != key);
        Some(value)
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// Total number of entries evicted since creation.
    pub(crate) fn evictions(&self) -> u64 {
        self.evictions
    }

    #[cfg(test)]
    pub(crate) fn order_len(&self) -> usize {
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_in_insertion_order() {
        let mut map = FifoMap::new(3);
        for n in 1..=3u32 {
            assert_eq!(map.insert(n, n * 10), 0);
        }
        // Reading the oldest entry does not protect it.
        assert_eq!(map.get(&1), Some(&10));
        assert_eq!(map.insert(4, 40), 1);
        assert_eq!(map.get(&1), None);
        assert_eq!(map.get(&2), Some(&20));
        assert_eq!(map.insert(5, 50), 1);
        assert_eq!(map.get(&2), None);
        assert_eq!((map.len(), map.evictions()), (3, 2));
    }

    #[test]
    fn replacing_keeps_position_and_size() {
        let mut map = FifoMap::new(2);
        map.insert(1u8, "a");
        map.insert(2, "b");
        for _ in 0..10 {
            assert_eq!(map.insert(1, "c"), 0);
        }
        assert_eq!(map.order_len(), 2);
        assert_eq!(map.get(&1), Some(&"c"));
        // Key 1 is still the oldest.
        map.insert(3, "d");
        assert_eq!(map.get(&1), None);
        assert_eq!(map.get(&2), Some(&"b"));
    }

    #[test]
    fn removing_frees_the_slot_and_the_place_in_the_order() {
        let mut map = FifoMap::new(2);
        map.insert(1u8, "a");
        map.insert(2, "b");
        assert_eq!(map.remove(&1), Some("a"));
        assert_eq!(map.remove(&1), None);
        assert_eq!((map.len(), map.order_len()), (1, 1));
        // Key 1 comes back as the newest entry: the next eviction takes key 2.
        map.insert(1, "c");
        assert_eq!(map.insert(3, "d"), 1);
        assert_eq!(map.get(&2), None);
        assert_eq!(map.get(&1), Some(&"c"));
        // Remove and insert in a loop never grows the order queue.
        for _ in 0..100 {
            map.remove(&1);
            map.insert(1, "e");
        }
        assert_eq!((map.len(), map.order_len(), map.evictions()), (2, 2, 1));
    }

    #[test]
    fn capacity_zero_behaves_as_one_and_is_never_exceeded() {
        let mut map = FifoMap::new(0);
        for n in 0..100u32 {
            map.insert(n, ());
            assert_eq!(map.len(), 1);
            assert_eq!(map.order_len(), 1);
        }
        assert_eq!(map.evictions(), 99);
        assert!(map.get(&99).is_some());
    }
}
