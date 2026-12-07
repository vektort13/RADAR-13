//! A bounded multi-producer queue that never blocks the producer.
//!
//! The producer of net events is a Windows callback thread that must return
//! quickly, so [`BoundedQueue::push`] never waits: when the queue is full the
//! *new* item is refused and counted. Refusing the newest item (rather than
//! evicting the oldest) keeps what is already queued contiguous, so the
//! consumer sees an unbroken sequence followed by one gap of known size.
//!
//! The consumer learns about loss in two ways: [`BoundedQueue::stats`] gives
//! running totals, and [`BoundedQueue::take_refused`] returns the number of
//! items refused since the previous call and resets it.
//!
//! # Lost events
//!
//! A refused item is a lost event. The number N is what
//! [`BoundedQueue::take_refused`] returns (or the growth of
//! [`QueueStats::refused`] between two looks). What follows from N > 0 is the
//! one rule the product applies to every source (since model v3):
//!
//! 1. the source is `partial` with reason `events_lost`
//!    (`r13_model::reason::EVENTS_LOST`) for the freshness window;
//! 2. the service appends `CoverageGap { source, from_utc_ms, to_utc_ms,
//!    lost_events: Some(N), reason }`, where the interval runs from the
//!    previous loss check (or the last delivered event) to the moment the
//!    loss was detected;
//! 3. the coverage log shows that interval as `partial`, not `unavailable`:
//!    events were delivered, some were lost.
//!
//! This queue only counts; the source state and the gap record are the
//! service's. The queue cannot say *when* inside the interval the refused
//! items arrived, nor what they were: a refused item is dropped unread.
//! Loss before the queue (the filtering engine coalescing or dropping net
//! events under load, see the crate *Limits*) is not counted here and is not
//! observable by the subscriber.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Largest capacity [`BoundedQueue::new`] accepts; larger requests are
/// clamped to it.
pub const MAX_QUEUE_CAPACITY: usize = 1 << 20;

/// Running totals of a [`BoundedQueue`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueStats {
    /// Items accepted by `push` since the queue was created.
    pub accepted: u64,
    /// Items refused by `push` because the queue was full, since creation.
    pub refused: u64,
    /// Items currently waiting.
    pub queued: usize,
    /// The fixed capacity.
    pub capacity: usize,
}

struct State<T> {
    items: VecDeque<T>,
    accepted: u64,
    refused: u64,
    refused_unreported: u64,
}

struct Shared<T> {
    state: Mutex<State<T>>,
    ready: Condvar,
    capacity: usize,
}

/// A first-in first-out queue with a fixed capacity, shared by cloning.
///
/// Guarantees:
/// * it never holds more than `capacity` items;
/// * `push` never blocks and never panics, even if another holder of the
///   queue panicked while using it (a poisoned lock is recovered);
/// * every refused item is counted, saturating at `u64::MAX`.
///
/// Not guaranteed: fairness between several consumers.
pub struct BoundedQueue<T> {
    shared: Arc<Shared<T>>,
}

impl<T> Clone for BoundedQueue<T> {
    fn clone(&self) -> Self {
        Self { shared: Arc::clone(&self.shared) }
    }
}

impl<T> fmt::Debug for BoundedQueue<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedQueue").field("stats", &self.stats()).finish()
    }
}

impl<T> BoundedQueue<T> {
    /// Creates a queue that holds at most `capacity` items. The capacity is
    /// clamped to `1..=`[`MAX_QUEUE_CAPACITY`]; memory is allocated as items
    /// arrive, not up front.
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, MAX_QUEUE_CAPACITY);
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State { items: VecDeque::new(), accepted: 0, refused: 0, refused_unreported: 0 }),
                ready: Condvar::new(),
                capacity,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<T>> {
        // A panic in another thread while it held the lock leaves the state
        // consistent (every critical section below is a few field updates),
        // so the poison flag is ignored instead of propagated as a panic.
        self.shared.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends `item` if there is room and wakes one waiting consumer.
    /// Returns `false`, drops the item and counts it when the queue is full.
    pub fn push(&self, item: T) -> bool {
        let mut state = self.lock();
        if state.items.len() >= self.shared.capacity {
            state.refused = state.refused.saturating_add(1);
            state.refused_unreported = state.refused_unreported.saturating_add(1);
            return false;
        }
        state.items.push_back(item);
        state.accepted = state.accepted.saturating_add(1);
        drop(state);
        self.shared.ready.notify_one();
        true
    }

    /// Removes and returns the oldest item without waiting.
    pub fn try_pop(&self) -> Option<T> {
        self.lock().items.pop_front()
    }

    /// Removes and returns the oldest item, waiting up to `timeout` for one
    /// to arrive. The wait ends as soon as a producer pushes; it is not a
    /// polling loop. Returns `None` when the timeout passes with the queue
    /// still empty. A zero timeout behaves like [`BoundedQueue::try_pop`].
    pub fn pop_timeout(&self, timeout: Duration) -> Option<T> {
        let guard = self.lock();
        let (mut guard, _) = self
            .shared
            .ready
            .wait_timeout_while(guard, timeout, |state| state.items.is_empty())
            .unwrap_or_else(PoisonError::into_inner);
        guard.items.pop_front()
    }

    /// Removes and returns everything currently queued, oldest first.
    pub fn drain(&self) -> Vec<T> {
        self.lock().items.drain(..).collect()
    }

    /// Number of items currently waiting.
    pub fn len(&self) -> usize {
        self.lock().items.len()
    }

    /// Whether nothing is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The fixed capacity (after clamping).
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// Running totals since creation.
    pub fn stats(&self) -> QueueStats {
        let state = self.lock();
        QueueStats {
            accepted: state.accepted,
            refused: state.refused,
            queued: state.items.len(),
            capacity: self.shared.capacity,
        }
    }

    /// Number of items refused since the previous call of this method (or
    /// since creation), and resets that number to zero. The total in
    /// [`BoundedQueue::stats`] is not affected.
    pub fn take_refused(&self) -> u64 {
        std::mem::take(&mut self.lock().refused_unreported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_order() {
        let q = BoundedQueue::new(4);
        assert!(q.is_empty());
        for i in 0..4 {
            assert!(q.push(i));
        }
        assert_eq!(q.len(), 4);
        assert_eq!(q.try_pop(), Some(0));
        assert_eq!(q.try_pop(), Some(1));
        assert_eq!(q.drain(), vec![2, 3]);
        assert_eq!(q.try_pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn overflow_refuses_the_newest_and_counts_it() {
        let q = BoundedQueue::new(2);
        assert!(q.push('a'));
        assert!(q.push('b'));
        assert!(!q.push('c'));
        assert!(!q.push('d'));
        assert_eq!(q.stats(), QueueStats { accepted: 2, refused: 2, queued: 2, capacity: 2 });
        // What was queued before the overflow is intact and in order.
        assert_eq!(q.try_pop(), Some('a'));
        // Room again: the next push is accepted.
        assert!(q.push('e'));
        assert_eq!(q.drain(), vec!['b', 'e']);
        assert_eq!(q.stats(), QueueStats { accepted: 3, refused: 2, queued: 0, capacity: 2 });
    }

    #[test]
    fn take_refused_reports_each_loss_once() {
        let q = BoundedQueue::new(1);
        assert_eq!(q.take_refused(), 0);
        q.push(1);
        q.push(2);
        q.push(3);
        assert_eq!(q.take_refused(), 2);
        assert_eq!(q.take_refused(), 0);
        q.push(4);
        assert_eq!(q.take_refused(), 1);
        // The running total is unaffected by take_refused.
        assert_eq!(q.stats().refused, 3);
    }

    #[test]
    fn capacity_is_clamped() {
        let zero = BoundedQueue::new(0);
        assert_eq!(zero.capacity(), 1);
        assert!(zero.push(1));
        assert!(!zero.push(2));
        assert_eq!(BoundedQueue::<u8>::new(usize::MAX).capacity(), MAX_QUEUE_CAPACITY);
        assert_eq!(BoundedQueue::<u8>::new(17).capacity(), 17);
    }

    #[test]
    fn refused_counter_saturates() {
        let q = BoundedQueue::new(1);
        q.push(0u8);
        {
            let mut state = q.lock();
            state.refused = u64::MAX;
            state.refused_unreported = u64::MAX;
        }
        assert!(!q.push(1));
        assert_eq!(q.stats().refused, u64::MAX);
        assert_eq!(q.take_refused(), u64::MAX);
    }

    #[test]
    fn pop_timeout_returns_immediately_when_an_item_waits() {
        let q = BoundedQueue::new(2);
        q.push(7);
        assert_eq!(q.pop_timeout(Duration::from_secs(3600)), Some(7));
    }

    #[test]
    fn pop_timeout_zero_on_empty_is_none() {
        let q = BoundedQueue::<u8>::new(2);
        assert_eq!(q.pop_timeout(Duration::ZERO), None);
    }

    #[test]
    fn pop_timeout_is_woken_by_a_push_from_another_thread() {
        let q = BoundedQueue::new(2);
        let producer = q.clone();
        let handle = std::thread::spawn(move || {
            producer.push(42);
        });
        // The timeout is only an upper bound for a broken implementation;
        // the push ends the wait.
        assert_eq!(q.pop_timeout(Duration::from_secs(3600)), Some(42));
        handle.join().unwrap();
    }

    #[test]
    fn clones_share_one_queue() {
        let a = BoundedQueue::new(3);
        let b = a.clone();
        a.push(1);
        assert_eq!(b.len(), 1);
        assert_eq!(b.try_pop(), Some(1));
        assert!(a.is_empty());
    }

    #[test]
    fn survives_a_poisoned_lock() {
        let q = BoundedQueue::new(2);
        q.push(1);
        let poisoner = q.clone();
        let result = std::thread::spawn(move || {
            let _guard = poisoner.shared.state.lock().unwrap();
            panic!("poison the queue lock on purpose");
        })
        .join();
        assert!(result.is_err());
        assert!(q.shared.state.is_poisoned());
        assert!(q.push(2));
        assert!(!q.push(3));
        assert_eq!(q.pop_timeout(Duration::ZERO), Some(1));
        assert_eq!(q.stats().refused, 1);
        assert_eq!(q.drain(), vec![2]);
    }

    #[test]
    fn debug_shows_stats() {
        let q = BoundedQueue::new(2);
        q.push(1);
        assert!(format!("{q:?}").contains("accepted: 1"));
    }
}
