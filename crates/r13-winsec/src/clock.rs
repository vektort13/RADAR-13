//! The two clocks every record is stamped with.
//!
//! # Algorithm
//!
//! [`now`] reads
//!
//! * the wall clock with `GetSystemTimePreciseAsFileTime` (UTC, 100 ns
//!   ticks since 1601) and converts it to Unix milliseconds
//!   ([`r13_model::filetime_to_unix_ms`]);
//! * the monotonic clock with `QueryPerformanceCounter`, converted to
//!   nanoseconds as `ticks × 1 000 000 000 / frequency` in 128-bit
//!   arithmetic (the frequency is read once with `QueryPerformanceFrequency`).
//!
//! # Guarantees and limits
//!
//! * `mono_ns` never goes backwards within one boot. Its origin is
//!   arbitrary; values from different boots are not comparable (pair it with
//!   [`crate::boot::boot_id`]). The performance counter keeps counting while
//!   the machine sleeps; that is platform behaviour and was not verified
//!   here by suspending the test machine.
//! * `utc_ms` can jump in either direction when the clock is corrected.
//! * The two readings are taken one after the other, not atomically; they can
//!   be a few microseconds apart.
//! * `QueryPerformanceCounter` cannot fail on supported Windows versions. If
//!   it ever did, `mono_ns` would be 0, which is recognisable.

use std::sync::OnceLock;

use r13_model::{Timestamp, filetime_to_unix_ms};
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use crate::util::filetime_to_u64;

/// The current wall-clock time as FILETIME ticks (100 ns since 1601-01-01 UTC).
pub fn filetime_now() -> u64 {
    // SAFETY: plain query without arguments.
    filetime_to_u64(unsafe { GetSystemTimePreciseAsFileTime() })
}

/// Nanoseconds of the monotonic clock. See the [module documentation](self).
pub fn monotonic_ns() -> u64 {
    static FREQUENCY: OnceLock<i64> = OnceLock::new();
    let frequency = *FREQUENCY.get_or_init(|| {
        let mut value = 0i64;
        // SAFETY: `value` is valid for writes.
        match unsafe { QueryPerformanceFrequency(&mut value) } {
            Ok(()) => value,
            Err(_) => 0,
        }
    });
    let mut ticks = 0i64;
    // SAFETY: `ticks` is valid for writes.
    if unsafe { QueryPerformanceCounter(&mut ticks) }.is_err() {
        return 0;
    }
    ticks_to_ns(ticks, frequency)
}

/// Converts performance-counter ticks to nanoseconds.
///
/// Returns 0 for a non-positive tick count or frequency and saturates at
/// `u64::MAX` (about 584 years).
pub(crate) fn ticks_to_ns(ticks: i64, frequency: i64) -> u64 {
    let (Ok(ticks), Ok(frequency)) = (u64::try_from(ticks), u64::try_from(frequency)) else {
        return 0;
    };
    if frequency == 0 {
        return 0;
    }
    let nanoseconds = u128::from(ticks) * 1_000_000_000u128 / u128::from(frequency);
    u64::try_from(nanoseconds).unwrap_or(u64::MAX)
}

/// The current moment on both clocks.
pub fn now() -> Timestamp {
    Timestamp::new(filetime_to_unix_ms(filetime_now()), monotonic_ns())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tick_conversion() {
        // 10 MHz, the usual frequency: one tick is 100 ns.
        assert_eq!(ticks_to_ns(1, 10_000_000), 100);
        assert_eq!(ticks_to_ns(10_000_000, 10_000_000), 1_000_000_000);
        // A frequency that does not divide a second evenly truncates.
        assert_eq!(ticks_to_ns(1, 3), 333_333_333);
        assert_eq!(ticks_to_ns(0, 10_000_000), 0);
        // Invalid inputs give the recognisable 0 instead of panicking.
        assert_eq!(ticks_to_ns(5, 0), 0);
        assert_eq!(ticks_to_ns(-5, 10_000_000), 0);
        assert_eq!(ticks_to_ns(5, -1), 0);
        // No overflow in the multiplication, saturation in the result.
        // 10^17 ticks at 10 MHz are about 317 years: the product needs more
        // than 64 bits on the way, the result still fits.
        assert_eq!(ticks_to_ns(100_000_000_000_000_000, 10_000_000), 10_000_000_000_000_000_000);
        assert_eq!(ticks_to_ns(i64::MAX, 10_000_000), u64::MAX);
        assert_eq!(ticks_to_ns(i64::MAX, 1), u64::MAX);
    }

    #[test]
    fn monotonic_clock_does_not_go_backwards() {
        let mut previous = monotonic_ns();
        assert!(previous > 0);
        for _ in 0..10_000 {
            let current = monotonic_ns();
            assert!(current >= previous);
            previous = current;
        }
    }

    #[test]
    fn wall_clock_agrees_with_std() {
        let ours = now().utc_ms;
        let std_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        assert!((ours - std_ms).abs() < 5_000, "ours={ours} std={std_ms}");
    }

    #[test]
    fn timestamps_are_ordered_by_mono() {
        let first = now();
        let second = now();
        assert!(second.mono_ns >= first.mono_ns);
    }
}
