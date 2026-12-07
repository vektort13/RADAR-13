use serde::{Deserialize, Serialize};

/// 100 ns ticks between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
pub const FILETIME_UNIX_DIFF: u64 = 116_444_736_000_000_000;

/// A point in time recorded twice: wall clock for people, monotonic clock for
/// ordering. Wall clock can jump (NTP, manual change, sleep); the monotonic
/// value cannot, but is meaningful only inside one boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Timestamp {
    /// Milliseconds since the Unix epoch, UTC.
    pub utc_ms: i64,
    /// Nanoseconds of a monotonic clock since an arbitrary point in this boot.
    /// A decimal string in JSON (see [`crate::wire`]).
    #[serde(with = "crate::wire::u64_decimal")]
    pub mono_ns: u64,
}

impl Timestamp {
    pub const fn new(utc_ms: i64, mono_ns: u64) -> Self {
        Self { utc_ms, mono_ns }
    }
}

/// Converts a Windows FILETIME to Unix milliseconds. Values before 1970 clamp to 0.
pub const fn filetime_to_unix_ms(filetime: u64) -> i64 {
    if filetime < FILETIME_UNIX_DIFF { 0 } else { ((filetime - FILETIME_UNIX_DIFF) / 10_000) as i64 }
}

/// Converts Unix milliseconds to a Windows FILETIME. Negative values clamp to the Unix epoch.
pub const fn unix_ms_to_filetime(unix_ms: i64) -> u64 {
    if unix_ms <= 0 { FILETIME_UNIX_DIFF } else { FILETIME_UNIX_DIFF + (unix_ms as u64) * 10_000 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_round_trip() {
        // 2026-12-06T00:00:00Z
        let ms = 1_796_515_200_000_i64;
        assert_eq!(filetime_to_unix_ms(unix_ms_to_filetime(ms)), ms);
        assert_eq!(filetime_to_unix_ms(0), 0);
    }
}
