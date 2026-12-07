//! Time arithmetic: the overall deadline, hold durations and the pacing of
//! `kbd-poll`. Pure functions of their arguments; the only clock read is in
//! the two convenience methods that say so.
//!
//! # Deadline
//!
//! A scenario gets one [`Deadline`] = start + time limit. Every wait in the
//! crate is bounded by it: message pumps wait for `min(hold end, deadline)`,
//! child processes are waited for at most the remaining time and then killed,
//! and the polling loop checks it before every call. When it is reached the
//! scenario returns [`SimError::TimeLimit`], its guards remove hooks,
//! registrations and windows, and the process exits with code 3.
//!
//! A separate watchdog thread ends the process if this cooperative path does
//! not finish within a grace period after the deadline (a single API call
//! that blocks cannot be interrupted from inside).
//!
//! # Polling schedule
//!
//! Call number `i` (0-based) is due at `start + i * interval`. Before each
//! call the loop sleeps for [`delay_before_call`]: the time left until the
//! call is due, or nothing when it is already late. The schedule is absolute,
//! so one long sleep does not shift the rest; after a stall the loop catches
//! up with back-to-back calls until it is on schedule again. The requested
//! *average* rate is therefore kept; the gap between two particular calls is
//! not guaranteed (Windows timers may overshoot by a millisecond or more).

use std::time::{Duration, Instant};

use crate::error::SimError;
use crate::limits;

/// The moment after which a scenario must stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    end: Instant,
}

impl Deadline {
    /// `start + limit`.
    ///
    /// If that moment is not representable (a limit near `Duration::MAX`;
    /// the command line cannot produce one), the deadline is `start` itself:
    /// a limit that cannot be enforced is treated as already used up, so
    /// nothing runs, rather than as "no limit".
    pub fn after(start: Instant, limit: Duration) -> Self {
        Self { end: start.checked_add(limit).unwrap_or(start) }
    }

    /// The deadline itself.
    pub fn end(&self) -> Instant {
        self.end
    }

    /// Time left at `now`; zero once the deadline has passed.
    pub fn remaining_at(&self, now: Instant) -> Duration {
        self.end.saturating_duration_since(now)
    }

    /// Time left now (reads the monotonic clock).
    pub fn remaining(&self) -> Duration {
        self.remaining_at(Instant::now())
    }

    /// `Err(SimError::TimeLimit)` once nothing is left (reads the monotonic clock).
    pub fn check(&self) -> Result<(), SimError> {
        if self.remaining().is_zero() { Err(SimError::TimeLimit) } else { Ok(()) }
    }

    /// The earlier of `wanted` and the deadline, and whether the deadline won.
    pub fn cap(&self, wanted: Instant) -> (Instant, bool) {
        if wanted > self.end { (self.end, true) } else { (wanted, false) }
    }
}

/// How long a hook or Raw Input registration stays installed for a requested
/// `--hold-ms`: the request, but never more than [`limits::MAX_HOLD_MS`].
pub fn hold_duration(requested_ms: u32) -> Duration {
    Duration::from_millis(u64::from(requested_ms.min(limits::MAX_HOLD_MS)))
}

/// The number of polling calls actually made for a requested `--calls`:
/// the request, but never more than [`limits::MAX_POLL_CALLS`].
pub fn poll_calls(requested: u32) -> u32 {
    requested.min(limits::MAX_POLL_CALLS)
}

/// How long to sleep before polling call number `index` (0-based), given the
/// time `elapsed` since the first call was due. Zero when the call is due or late.
pub fn delay_before_call(elapsed: Duration, index: u32, interval_us: u32) -> Duration {
    let due = Duration::from_micros(u64::from(index) * u64::from(interval_us));
    due.saturating_sub(elapsed)
}

/// A wait in whole milliseconds for a Win32 wait function: rounded up (so a
/// wait never ends early because of truncation) and kept below `INFINITE`.
pub fn wait_millis(duration: Duration) -> u32 {
    const LARGEST_FINITE: u128 = 0xFFFF_FFFE;
    let micros = duration.as_micros();
    let millis = micros.div_ceil(1_000);
    // The comparison makes the conversion lossless.
    if millis >= LARGEST_FINITE { 0xFFFF_FFFE } else { millis as u32 }
}

/// The time limit handed to a child process: what is left for the parent
/// minus [`limits::CHILD_TIME_MARGIN_MS`], so the child gives up first and
/// its report still arrives. `None` when that would be below
/// [`limits::MIN_TIME_LIMIT_MS`]: there is no time to run a child at all.
pub fn child_time_limit_ms(parent_remaining: Duration) -> Option<u32> {
    let remaining_ms = u32::try_from(parent_remaining.as_millis()).unwrap_or(u32::MAX);
    let limit = remaining_ms.saturating_sub(limits::CHILD_TIME_MARGIN_MS).min(limits::MAX_TIME_LIMIT_MS);
    (limit >= limits::MIN_TIME_LIMIT_MS).then_some(limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_arithmetic() {
        let start = Instant::now();
        let deadline = Deadline::after(start, Duration::from_millis(500));
        assert_eq!(deadline.end(), start + Duration::from_millis(500));
        assert_eq!(deadline.remaining_at(start), Duration::from_millis(500));
        assert_eq!(deadline.remaining_at(start + Duration::from_millis(499)), Duration::from_millis(1));
        assert_eq!(deadline.remaining_at(start + Duration::from_millis(500)), Duration::ZERO);
        assert_eq!(deadline.remaining_at(start + Duration::from_secs(9)), Duration::ZERO);
    }

    #[test]
    fn deadline_caps_waits() {
        let start = Instant::now();
        let deadline = Deadline::after(start, Duration::from_millis(500));
        assert_eq!(deadline.cap(start + Duration::from_millis(200)), (start + Duration::from_millis(200), false));
        assert_eq!(deadline.cap(start + Duration::from_millis(500)), (start + Duration::from_millis(500), false));
        assert_eq!(deadline.cap(start + Duration::from_millis(501)), (start + Duration::from_millis(500), true));
    }

    #[test]
    fn expired_deadline_is_a_time_limit_error() {
        let now = Instant::now();
        assert_eq!(Deadline::after(now, Duration::ZERO).check(), Err(SimError::TimeLimit));
        assert_eq!(Deadline::after(now, Duration::from_secs(3_600)).check(), Ok(()));
        // A limit that cannot be represented does not panic and does not
        // become "no limit": it counts as used up.
        let unrepresentable = Deadline::after(now, Duration::MAX);
        assert_eq!(unrepresentable.end(), now);
        assert_eq!(unrepresentable.remaining_at(now), Duration::ZERO);
        // The largest limit the command line accepts is far inside the range.
        let largest = Deadline::after(now, Duration::from_millis(u64::from(limits::MAX_TIME_LIMIT_MS)));
        assert_eq!(largest.remaining_at(now), Duration::from_secs(60));
    }

    #[test]
    fn hold_never_exceeds_one_second() {
        assert_eq!(hold_duration(0), Duration::ZERO);
        assert_eq!(hold_duration(200), Duration::from_millis(200));
        assert_eq!(hold_duration(1_000), Duration::from_millis(1_000));
        assert_eq!(hold_duration(1_001), Duration::from_millis(1_000));
        assert_eq!(hold_duration(u32::MAX), Duration::from_millis(1_000));
    }

    #[test]
    fn poll_calls_never_exceed_the_cap() {
        assert_eq!(poll_calls(1), 1);
        assert_eq!(poll_calls(500_000), 500_000);
        assert_eq!(poll_calls(500_001), 500_000);
        assert_eq!(poll_calls(u32::MAX), 500_000);
    }

    #[test]
    fn polling_schedule_is_absolute() {
        let us = Duration::from_micros;
        // First call is due immediately.
        assert_eq!(delay_before_call(Duration::ZERO, 0, 1_000), Duration::ZERO);
        // On schedule: wait the rest of the interval.
        assert_eq!(delay_before_call(us(0), 1, 1_000), us(1_000));
        assert_eq!(delay_before_call(us(400), 1, 1_000), us(600));
        // Exactly due, and late: no wait.
        assert_eq!(delay_before_call(us(1_000), 1, 1_000), Duration::ZERO);
        assert_eq!(delay_before_call(us(17_000), 3, 1_000), Duration::ZERO);
        // After a stall the next calls are back to back until the schedule is met again.
        assert_eq!(delay_before_call(us(17_000), 17, 1_000), Duration::ZERO);
        assert_eq!(delay_before_call(us(17_000), 18, 1_000), us(1_000));
        // Tight loop.
        assert_eq!(delay_before_call(us(5), 499_999, 0), Duration::ZERO);
        // Largest accepted values do not overflow.
        assert_eq!(
            delay_before_call(Duration::ZERO, u32::MAX, u32::MAX),
            us(u64::from(u32::MAX) * u64::from(u32::MAX))
        );
    }

    #[test]
    fn wait_millis_rounds_up_and_stays_finite() {
        assert_eq!(wait_millis(Duration::ZERO), 0);
        assert_eq!(wait_millis(Duration::from_micros(1)), 1);
        assert_eq!(wait_millis(Duration::from_micros(1_000)), 1);
        assert_eq!(wait_millis(Duration::from_micros(1_001)), 2);
        assert_eq!(wait_millis(Duration::from_millis(250)), 250);
        assert_eq!(wait_millis(Duration::from_secs(10_000_000)), 0xFFFF_FFFE);
        assert_eq!(wait_millis(Duration::MAX), 0xFFFF_FFFE);
    }

    #[test]
    fn child_limit_leaves_a_margin() {
        let ms = Duration::from_millis;
        assert_eq!(child_time_limit_ms(ms(5_000)), Some(4_700));
        assert_eq!(child_time_limit_ms(ms(400)), Some(100));
        assert_eq!(child_time_limit_ms(ms(399)), None);
        assert_eq!(child_time_limit_ms(Duration::ZERO), None);
        assert_eq!(child_time_limit_ms(Duration::MAX), Some(limits::MAX_TIME_LIMIT_MS));
    }
}
