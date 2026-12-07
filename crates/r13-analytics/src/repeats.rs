//! Folding of repeated calls: one record for a run of identical calls.
//!
//! Some calls are repeated by ordinary programs hundreds of times a minute:
//! a user-interface automation client (a screen reader, for example) installs
//! a `WH_CALLWNDPROC` hook into every thread it watches. A record for each
//! call would bury everything else in the history. A [`RepeatFolder`] keeps,
//! per key, one open *group*: the caller journals the first call of a group
//! (its *lead*) at once, only counts the calls that repeat it, and journals
//! one summary of the repeats when the group closes.
//!
//! The folder is generic: the key says what "the same call" is, the lead is
//! whatever the caller needs to write the summary. It is pure: no clock, no
//! I/O; every time is a parameter. The service uses it for Windows hooks of
//! the types that cannot see keystrokes (the `core::hooks` module of
//! `r13-service`).
//!
//! # Algorithm
//!
//! Times are [`Timestamp`]s; the windows compare their wall clock `utc_ms`.
//! The windows are those of the incident grouper
//! ([`crate::grouping::JOIN_WINDOW_MS`] = 10 min,
//! [`crate::grouping::MAX_INCIDENT_SPAN_MS`] = 60 min), so "a run of repeats"
//! means the same here as there.
//!
//! 1. **Fold** a call of key `k` at `t` ([`RepeatFolder::fold`]). When `k`
//!    has an open group and `t` *joins* it — `|t - last| <=` 10 min, where
//!    `last` is the latest call of the group so far, and `|t - lead| <=`
//!    60 min — the call is counted (`repeats + 1`, saturating at
//!    `u32::MAX`), the group's first and last repeat are updated, and `fold`
//!    returns `true`: the caller journals nothing. When `k` has a group that
//!    `t` does not join, that group is closed (step 4) and `fold` returns
//!    `false`, as it does when `k` has no group: the call is a new lead.
//! 2. **Open** a group for a lead the caller journaled
//!    ([`RepeatFolder::open`]). A group that `k` still had is closed first
//!    (step 4). At [`MAX_REPEAT_GROUPS`] open groups, the group whose latest
//!    call is the oldest (the smallest key on a tie) is closed first, early:
//!    its summary is written now, and a later repeat of it starts a new group
//!    with a new lead.
//! 3. **Due** at `now` ([`RepeatFolder::close_due`]): a group closes when no
//!    later call can join it any more: `now - last >` 10 min or
//!    `now - lead >` 60 min. A wall clock that went back keeps groups open.
//! 4. **Close**: a group with at least one repeat becomes a [`Closed`] for
//!    the caller's summary; a group without repeats ends silently (its lead,
//!    already journaled, was the only call).
//! 5. **Drain** ([`RepeatFolder::drain`]): every group closes (the service
//!    stops).
//!
//! Every [`Closed`] list is in key order, so equal inputs give equal outputs.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | open groups | [`MAX_REPEAT_GROUPS`] = 1 024 | the group with the oldest latest call closes early (step 2) |
//!
//! 1 024 groups are, for the service's key (process instance, hook type,
//! module, result), a thousand programs installing such hooks within ten
//! minutes: far above what a desktop does, and a few hundred kilobytes of
//! memory. A program that makes up new keys to evict the groups of others
//! gains nothing: an evicted group is summarised at once, nothing is lost.
//!
//! # What a summary does not say
//!
//! * The count is of the calls the caller folded: calls the sensor did not
//!   report (lost events, a sensor that was down) are not in it.
//! * A group says nothing about the time between its first and last repeat:
//!   one call a minute and a hundred a second give the same summary shape.

use std::collections::BTreeMap;

use r13_model::Timestamp;

use crate::grouping::{JOIN_WINDOW_MS, MAX_INCIDENT_SPAN_MS};

/// Largest number of open groups (module documentation, *Bounds*).
pub const MAX_REPEAT_GROUPS: usize = 1024;

/// A group that closed with at least one repeat: what the caller's summary
/// is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closed<K, T> {
    /// The key of the group.
    pub key: K,
    /// What the caller gave with the lead call.
    pub lead: T,
    /// Calls counted after the lead (at least 1).
    pub repeats: u32,
    /// Wall clock of the earliest repeat.
    pub first_repeat_utc_ms: i64,
    /// Time of the latest repeat (the summary's time).
    pub last_repeat: Timestamp,
}

/// One open group.
#[derive(Clone, Debug)]
struct Group<T> {
    lead: T,
    lead_utc_ms: i64,
    /// The latest call of the group so far (the lead's time before any repeat).
    last_utc_ms: i64,
    repeats: u32,
    first_repeat_utc_ms: i64,
    last_repeat: Option<Timestamp>,
}

impl<T> Group<T> {
    /// Whether a call at `at_utc_ms` joins the group (step 1).
    fn joins(&self, at_utc_ms: i64) -> bool {
        at_utc_ms.abs_diff(self.last_utc_ms) <= JOIN_WINDOW_MS
            && at_utc_ms.abs_diff(self.lead_utc_ms) <= MAX_INCIDENT_SPAN_MS
    }

    /// Whether no call at or after `now_utc_ms` can join the group (step 3).
    fn is_due(&self, now_utc_ms: i64) -> bool {
        let past = |then: i64| if now_utc_ms > then { now_utc_ms.abs_diff(then) } else { 0 };
        past(self.last_utc_ms) > JOIN_WINDOW_MS || past(self.lead_utc_ms) > MAX_INCIDENT_SPAN_MS
    }

    fn close<K>(self, key: K) -> Option<Closed<K, T>> {
        let last_repeat = self.last_repeat?;
        Some(Closed {
            key,
            lead: self.lead,
            repeats: self.repeats,
            first_repeat_utc_ms: self.first_repeat_utc_ms,
            last_repeat,
        })
    }
}

/// See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct RepeatFolder<K, T> {
    groups: BTreeMap<K, Group<T>>,
    evicted: u64,
}

impl<K: Ord + Clone, T> Default for RepeatFolder<K, T> {
    fn default() -> Self {
        Self { groups: BTreeMap::new(), evicted: 0 }
    }
}

impl<K: Ord + Clone, T> RepeatFolder<K, T> {
    /// A folder without groups.
    pub fn new() -> Self {
        Self::default()
    }

    /// Step 1: counts a call of `key` at `at` into its open group when it
    /// joins it and returns `true`. Returns `false` when the call is a new
    /// lead; a group of `key` that the call does not join is closed into
    /// `closed`.
    pub fn fold(&mut self, key: &K, at: Timestamp, closed: &mut Vec<Closed<K, T>>) -> bool {
        let Some(group) = self.groups.get_mut(key) else { return false };
        if group.joins(at.utc_ms) {
            group.repeats = group.repeats.saturating_add(1);
            group.first_repeat_utc_ms =
                if group.last_repeat.is_none() { at.utc_ms } else { group.first_repeat_utc_ms.min(at.utc_ms) };
            if group.last_repeat.is_none_or(|last| at.utc_ms >= last.utc_ms) {
                group.last_repeat = Some(at);
            }
            group.last_utc_ms = group.last_utc_ms.max(at.utc_ms);
            return true;
        }
        if let Some(group) = self.groups.remove(key) {
            closed.extend(group.close(key.clone()));
        }
        false
    }

    /// Step 2: opens the group of `key` with its lead call at `at_utc_ms`.
    /// What it closes on the way (an older group of the key, or the group
    /// evicted at [`MAX_REPEAT_GROUPS`]) goes into `closed`.
    pub fn open(&mut self, key: K, at_utc_ms: i64, lead: T, closed: &mut Vec<Closed<K, T>>) {
        if let Some(old) = self.groups.remove(&key) {
            closed.extend(old.close(key.clone()));
        }
        if self.groups.len() >= MAX_REPEAT_GROUPS {
            let oldest = self.groups.iter().min_by(|a, b| a.1.last_utc_ms.cmp(&b.1.last_utc_ms).then(a.0.cmp(b.0)));
            if let Some(oldest) = oldest.map(|(key, _)| key.clone())
                && let Some(group) = self.groups.remove(&oldest)
            {
                self.evicted = self.evicted.saturating_add(1);
                closed.extend(group.close(oldest));
            }
        }
        let group = Group {
            lead,
            lead_utc_ms: at_utc_ms,
            last_utc_ms: at_utc_ms,
            repeats: 0,
            first_repeat_utc_ms: at_utc_ms,
            last_repeat: None,
        };
        self.groups.insert(key, group);
    }

    /// Step 3: closes every group that no call at or after `now_utc_ms` can
    /// join; those with repeats go into `closed`, in key order.
    pub fn close_due(&mut self, now_utc_ms: i64, closed: &mut Vec<Closed<K, T>>) {
        let due: Vec<K> =
            self.groups.iter().filter(|(_, group)| group.is_due(now_utc_ms)).map(|(key, _)| key.clone()).collect();
        for key in due {
            if let Some(group) = self.groups.remove(&key) {
                closed.extend(group.close(key));
            }
        }
    }

    /// Step 5: closes every group; those with repeats go into `closed`, in
    /// key order.
    pub fn drain(&mut self, closed: &mut Vec<Closed<K, T>>) {
        for (key, group) in std::mem::take(&mut self.groups) {
            closed.extend(group.close(key));
        }
    }

    /// Open groups.
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    /// Whether no group is open.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Groups closed early at [`MAX_REPEAT_GROUPS`] since the folder was made.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_796_515_200_000;
    const MINUTE: i64 = 60_000;

    fn at(utc_ms: i64) -> Timestamp {
        Timestamp::new(utc_ms, u64::try_from(utc_ms - T0).unwrap_or(0).saturating_mul(1_000_000))
    }

    /// The leads that opened groups and the groups closed meanwhile.
    type Fed = (Vec<(u32, i64)>, Vec<Closed<u32, i64>>);

    /// A folder fed like the service feeds it: each call either folds or
    /// opens a group with itself as the lead. Returns the leads and the
    /// closed groups.
    fn feed(folder: &mut RepeatFolder<u32, i64>, calls: &[(u32, i64)]) -> Fed {
        let mut leads = Vec::new();
        let mut closed = Vec::new();
        for &(key, time) in calls {
            if !folder.fold(&key, at(time), &mut closed) {
                folder.open(key, time, time, &mut closed);
                leads.push((key, time));
            }
        }
        (leads, closed)
    }

    #[test]
    fn a_burst_is_one_lead_and_one_summary() {
        let mut folder = RepeatFolder::new();
        // 287 calls of one key in one minute, as the live desktop run saw them.
        let calls: Vec<(u32, i64)> = (0..287).map(|i| (7, T0 + i * 200)).collect();
        let (leads, closed) = feed(&mut folder, &calls);
        assert_eq!(leads, [(7, T0)]);
        assert!(closed.is_empty(), "nothing closes while the burst goes on");
        let mut closed = Vec::new();
        folder.close_due(T0 + 286 * 200 + 10 * MINUTE, &mut closed);
        assert!(closed.is_empty(), "exactly the join window after the last call: still joinable");
        folder.close_due(T0 + 286 * 200 + 10 * MINUTE + 1, &mut closed);
        assert_eq!(
            closed,
            [Closed { key: 7, lead: T0, repeats: 286, first_repeat_utc_ms: T0 + 200, last_repeat: at(T0 + 286 * 200) }]
        );
        assert!(folder.is_empty());
    }

    #[test]
    fn a_lead_without_repeats_closes_silently() {
        let mut folder = RepeatFolder::new();
        let (leads, _) = feed(&mut folder, &[(1, T0)]);
        assert_eq!(leads.len(), 1);
        let mut closed = Vec::new();
        folder.close_due(T0 + 11 * MINUTE, &mut closed);
        assert!(closed.is_empty());
        assert!(folder.is_empty());
    }

    #[test]
    fn keys_are_folded_separately() {
        let mut folder = RepeatFolder::new();
        let (leads, _) = feed(&mut folder, &[(1, T0), (2, T0 + 1), (1, T0 + 2), (2, T0 + 3), (1, T0 + 4)]);
        assert_eq!(leads, [(1, T0), (2, T0 + 1)]);
        let mut closed = Vec::new();
        folder.drain(&mut closed);
        let counts: Vec<(u32, u32)> = closed.iter().map(|c| (c.key, c.repeats)).collect();
        assert_eq!(counts, [(1, 2), (2, 1)], "key order");
    }

    #[test]
    fn a_pause_longer_than_the_join_window_starts_a_new_lead() {
        let mut folder = RepeatFolder::new();
        let pause = T0 + 1 + 10 * MINUTE + 1;
        let (leads, closed) = feed(&mut folder, &[(1, T0), (1, T0 + 1), (1, pause)]);
        assert_eq!(leads, [(1, T0), (1, pause)]);
        assert_eq!(closed.len(), 1, "the first group is summarised when the late call arrives");
        assert_eq!(closed.first().map(|c| (c.repeats, c.last_repeat)), Some((1, at(T0 + 1))));
    }

    #[test]
    fn activity_that_never_pauses_gets_a_new_lead_once_an_hour() {
        let mut folder = RepeatFolder::new();
        // One call a minute for three hours.
        let calls: Vec<(u32, i64)> = (0..=180).map(|i| (1, T0 + i * MINUTE)).collect();
        let (leads, closed) = feed(&mut folder, &calls);
        assert_eq!(leads, [(1, T0), (1, T0 + 61 * MINUTE), (1, T0 + 122 * MINUTE)]);
        let repeats: Vec<u32> = closed.iter().map(|c| c.repeats).collect();
        assert_eq!(repeats, [60, 60]);
        let mut closed = Vec::new();
        folder.close_due(T0 + 182 * MINUTE, &mut closed);
        assert!(closed.is_empty(), "exactly 60 min after the lead a call may still join");
        folder.close_due(T0 + 182 * MINUTE + 1, &mut closed);
        assert_eq!(closed.first().map(|c| c.repeats), Some(58), "the span limit closes it before the join window");
    }

    #[test]
    fn a_clock_that_went_back_keeps_the_group_open_and_counts_the_call() {
        let mut folder = RepeatFolder::new();
        let (_, _) = feed(&mut folder, &[(1, T0 + MINUTE), (1, T0)]);
        let mut closed = Vec::new();
        folder.close_due(T0 - 30 * MINUTE, &mut closed);
        assert!(closed.is_empty());
        folder.drain(&mut closed);
        assert_eq!(closed.first().map(|c| (c.repeats, c.first_repeat_utc_ms)), Some((1, T0)));
        // The summary's time is the latest repeat, not the latest call.
        assert_eq!(closed.first().map(|c| c.last_repeat), Some(at(T0)));
    }

    #[test]
    fn the_cap_closes_the_group_with_the_oldest_latest_call() {
        let mut folder = RepeatFolder::new();
        let mut closed = Vec::new();
        for key in 0..MAX_REPEAT_GROUPS as u32 {
            let time = T0 + i64::from(key);
            folder.open(key, time, time, &mut closed);
        }
        // Keys 0 and 1 get later calls, so key 2 now has the oldest latest call.
        assert!(folder.fold(&0, at(T0 + 5_000), &mut closed));
        assert!(folder.fold(&1, at(T0 + 1_000), &mut closed));
        assert!(folder.fold(&1, at(T0 + 6_000), &mut closed), "key 1 has the newest call now");
        assert!(closed.is_empty());
        assert_eq!(folder.len(), MAX_REPEAT_GROUPS);
        folder.open(99_999, T0 + 7_000, 0, &mut closed);
        assert_eq!(folder.len(), MAX_REPEAT_GROUPS, "never above the cap");
        assert_eq!(folder.evicted(), 1);
        // Key 2 had the oldest latest call and no repeat: it closed silently.
        assert!(closed.is_empty());
        assert!(!folder.fold(&2, at(T0 + 8_000), &mut closed), "key 2 has no group any more");
        // An evicted group with repeats is summarised at once.
        let mut folder = RepeatFolder::new();
        let mut closed = Vec::new();
        for key in 0..MAX_REPEAT_GROUPS as u32 {
            folder.open(key, T0 + 10 + i64::from(key), 0, &mut closed);
        }
        assert!(folder.fold(&0, at(T0 + 10), &mut closed));
        folder.open(99_999, T0 + 9_000, 0, &mut closed);
        assert_eq!(closed.iter().map(|c| (c.key, c.repeats)).collect::<Vec<_>>(), [(0, 1)]);
    }

    #[test]
    fn opening_a_key_again_closes_its_old_group() {
        let mut folder = RepeatFolder::new();
        let mut closed = Vec::new();
        folder.open(1, T0, 10, &mut closed);
        assert!(folder.fold(&1, at(T0 + 1), &mut closed));
        folder.open(1, T0 + 2, 20, &mut closed);
        assert_eq!(closed.iter().map(|c| (c.lead, c.repeats)).collect::<Vec<_>>(), [(10, 1)]);
        assert_eq!(folder.len(), 1);
    }

    #[test]
    fn extreme_times_never_panic() {
        let mut folder: RepeatFolder<u32, ()> = RepeatFolder::new();
        let mut closed = Vec::new();
        for time in [i64::MIN, -1, 0, i64::MAX] {
            if !folder.fold(&1, Timestamp::new(time, 0), &mut closed) {
                folder.open(1, time, (), &mut closed);
            }
            folder.close_due(time, &mut closed);
            folder.close_due(i64::MAX, &mut closed);
            folder.close_due(i64::MIN, &mut closed);
        }
        folder.drain(&mut closed);
        assert!(folder.is_empty());
    }

    #[test]
    fn the_windows_are_those_of_the_incident_grouper() {
        assert_eq!(JOIN_WINDOW_MS, 600_000);
        assert_eq!(MAX_INCIDENT_SPAN_MS, 3_600_000);
        assert_eq!(MAX_REPEAT_GROUPS, 1024);
    }
}
