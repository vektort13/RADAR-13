//! From the time in an ETW event header to an `r13_model::Timestamp`.
//!
//! # The two clocks
//!
//! A `Timestamp` carries the wall clock (`utc_ms`) and a monotonic clock
//! (`mono_ns`: nanoseconds of the performance counter). An ETW event header
//! carries one value: a FILETIME (100 ns ticks since 1601-01-01 UTC), see
//! [`crate::EventHeader::timestamp`]. This module converts the one into the
//! two with plain arithmetic; it reads no clock itself.
//!
//! # Algorithm
//!
//! [`EventClock::new`] takes an *anchor*: one reading of the wall clock (as
//! a FILETIME) and one reading of the monotonic clock (in nanoseconds), taken
//! one right after the other by the caller. For an event with header time `t`
//! [`EventClock::timestamp`] returns
//!
//! 1. `utc_ms` = `t` converted to Unix milliseconds
//!    (`r13_model::filetime_to_unix_ms`: truncating, 0 before 1970);
//! 2. `mono_ns` = `anchor_mono_ns + (t - anchor_filetime) * 100`, computed
//!    with saturating arithmetic in both directions (an event older than the
//!    anchor gets a smaller value, never below 0).
//!
//! # Why this is right for the sessions of this crate, and its limits
//!
//! * [`crate::TraceSession`] asks for performance-counter time stamps. ETW
//!   converts them for the consumer as *session start time + counter
//!   difference*, so the header times of one session advance exactly like the
//!   monotonic clock and do not jump when the wall clock is corrected. That
//!   is the documented ETW behaviour; it was not verified here by changing
//!   the system time.
//! * The result is as good as the anchor: the two readings are not atomic
//!   (microseconds apart), and an anchor taken long after the session start
//!   differs from the session's own notion of wall time by every clock
//!   correction made in between. Take the anchor when the session starts and
//!   make a new clock for every session.
//! * `mono_ns` values are comparable only within one boot, like every
//!   monotonic value of the model.

use r13_model::{Timestamp, filetime_to_unix_ms};

/// Nanoseconds in one FILETIME tick.
const NS_PER_TICK: u64 = 100;

/// Maps ETW header time to [`Timestamp`]s (module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventClock {
    anchor_filetime: u64,
    anchor_mono_ns: u64,
}

impl EventClock {
    /// A clock anchored at one simultaneous reading of the wall clock
    /// (`filetime`, 100 ns ticks since 1601) and of the monotonic clock
    /// (`mono_ns`).
    pub const fn new(filetime: u64, mono_ns: u64) -> Self {
        Self { anchor_filetime: filetime, anchor_mono_ns: mono_ns }
    }

    /// The timestamp of an event whose header time is `event_filetime`.
    pub const fn timestamp(&self, event_filetime: u64) -> Timestamp {
        let mono_ns = if event_filetime >= self.anchor_filetime {
            self.anchor_mono_ns.saturating_add((event_filetime - self.anchor_filetime).saturating_mul(NS_PER_TICK))
        } else {
            self.anchor_mono_ns.saturating_sub((self.anchor_filetime - event_filetime).saturating_mul(NS_PER_TICK))
        };
        Timestamp::new(filetime_to_unix_ms(event_filetime), mono_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::unix_ms_to_filetime;

    /// 2026-12-06T00:00:00Z.
    const DAY_MS: i64 = 1_796_515_200_000;

    #[test]
    fn both_clocks_follow_the_event_time() {
        let anchor = unix_ms_to_filetime(DAY_MS);
        let clock = EventClock::new(anchor, 5_000_000_000);
        assert_eq!(clock.timestamp(anchor), Timestamp::new(DAY_MS, 5_000_000_000));
        // 1.5 ms later: 15 000 ticks, 1 500 000 ns; the wall clock truncates to the millisecond.
        assert_eq!(clock.timestamp(anchor + 15_000), Timestamp::new(DAY_MS + 1, 5_001_500_000));
        // One tick is 100 ns.
        assert_eq!(clock.timestamp(anchor + 1).mono_ns, 5_000_000_100);
        // An event from before the anchor (it sat in a buffer) is earlier on both clocks.
        assert_eq!(clock.timestamp(anchor - 20_000), Timestamp::new(DAY_MS - 2, 4_998_000_000));
    }

    #[test]
    fn arithmetic_saturates_instead_of_wrapping() {
        let anchor = unix_ms_to_filetime(DAY_MS);
        // Older than the monotonic origin: clamps at 0.
        assert_eq!(EventClock::new(anchor, 1_000).timestamp(anchor - 11).mono_ns, 0);
        assert_eq!(EventClock::new(anchor, 1_000).timestamp(0), Timestamp::new(0, 0));
        // Absurdly far in the future: clamps at the maximum.
        assert_eq!(EventClock::new(0, 0).timestamp(u64::MAX).mono_ns, u64::MAX);
        assert_eq!(EventClock::new(anchor, u64::MAX - 5).timestamp(anchor + 1).mono_ns, u64::MAX);
        // A FILETIME before 1970 has no Unix time: the model clamps it to 0.
        assert_eq!(EventClock::new(0, 0).timestamp(10).utc_ms, 0);
    }

    #[test]
    fn order_is_preserved() {
        let clock = EventClock::new(134_000_000_000_000_000, 77);
        let mut previous = clock.timestamp(134_000_000_000_000_000 - 3);
        for step in 0..1000u64 {
            let current = clock.timestamp(134_000_000_000_000_000 - 3 + step * 7);
            assert!(current.mono_ns >= previous.mono_ns && current.utc_ms >= previous.utc_ms);
            previous = current;
        }
    }
}
