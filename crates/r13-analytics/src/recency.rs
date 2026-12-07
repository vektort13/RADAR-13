//! Arrival-order index used for least-recently-seen eviction.
//!
//! Every tracked key owns one *tick*: a number taken from a counter that only
//! grows. Touching a key replaces its tick with a fresh one, so iterating the
//! index in tick order visits keys from the least recently touched to the most
//! recently touched. Order is by arrival, never by wall-clock time, so a clock
//! that jumps cannot reorder evictions.

use std::collections::BTreeMap;

/// Keys ordered by the moment they were last touched.
#[derive(Clone, Debug)]
pub(crate) struct Recency<K> {
    order: BTreeMap<u64, K>,
    next: u64,
}

impl<K> Default for Recency<K> {
    fn default() -> Self {
        Self { order: BTreeMap::new(), next: 0 }
    }
}

impl<K: Clone> Recency<K> {
    /// Marks `key` as the most recently seen and returns its new tick.
    /// `previous` is the tick the key held before, if it was tracked.
    pub(crate) fn touch(&mut self, previous: Option<u64>, key: &K) -> u64 {
        if let Some(old) = previous {
            self.order.remove(&old);
        }
        let tick = self.next;
        // A u64 counter cannot wrap in practice (one tick per observation);
        // wrapping keeps the operation free of panics regardless.
        self.next = self.next.wrapping_add(1);
        self.order.insert(tick, key.clone());
        tick
    }

    /// Stops tracking the key that holds `tick`.
    pub(crate) fn remove(&mut self, tick: u64) {
        self.order.remove(&tick);
    }

    /// Keys from the least recently touched to the most recently touched.
    pub(crate) fn oldest_first(&self) -> impl Iterator<Item = &K> {
        self.order.values()
    }

    /// Number of tracked keys.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_moves_a_key_to_the_newest_end() {
        let mut r: Recency<&str> = Recency::default();
        let a = r.touch(None, &"a");
        let b = r.touch(None, &"b");
        let _c = r.touch(None, &"c");
        assert_eq!(r.oldest_first().copied().collect::<Vec<_>>(), ["a", "b", "c"]);

        let a2 = r.touch(Some(a), &"a");
        assert_ne!(a, a2);
        assert_eq!(r.oldest_first().copied().collect::<Vec<_>>(), ["b", "c", "a"]);
        assert_eq!(r.len(), 3);

        r.remove(b);
        assert_eq!(r.oldest_first().copied().collect::<Vec<_>>(), ["c", "a"]);
    }

    #[test]
    fn removing_an_unknown_tick_is_harmless() {
        let mut r: Recency<u8> = Recency::default();
        r.remove(42);
        r.touch(Some(7), &1);
        assert_eq!(r.len(), 1);
    }
}
