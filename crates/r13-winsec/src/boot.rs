//! Identity of the current boot of the operating system.
//!
//! # Algorithm
//!
//! `NtQuerySystemInformation(SystemTimeOfDayInformation)` returns, among
//! other values, `BootTime` and `BootTimeBias` (both in FILETIME ticks).
//!
//! `BootTime` alone is **not** stable inside one boot: whenever the system
//! clock is stepped (time synchronisation, a manual change, the clock being
//! re-read after sleep) the kernel adds the size of the step to `BootTime`
//! so that "now − boot time" keeps meaning the uptime. The kernel adds the
//! same step to `BootTimeBias`. The difference
//!
//! ```text
//! origin = BootTime − BootTimeBias        (wrapping 64-bit arithmetic)
//! ```
//!
//! is therefore the boot time as it was first computed and does not move
//! when the clock is stepped. [`boot_id`] is `origin` formatted as 16
//! lower-case hexadecimal digits. The value is read once per process and
//! cached, so within one process it cannot change at all.
//!
//! # Guarantees and limits
//!
//! * Equal within one boot, different after a restart (the origin has 100 ns
//!   resolution; two boots do not share one).
//! * Opaque: compare for equality only. It is not a secret and not random.
//! * A shutdown with *Fast Startup* followed by power-on resumes the
//!   hibernated kernel; Windows itself treats this as the same boot (uptime
//!   keeps counting) and so does this id. A *Restart* always starts a new boot.
//! * That `origin` stays fixed across a clock step follows from how the
//!   kernel maintains the two fields. It was **not** verified by stepping
//!   the clock (the test machine's configuration must not be changed). What
//!   was observed instead, 9.8 days into one boot: `BootTimeBias` was
//!   86 599 099 ticks (8.66 s of accumulated clock corrections, by which
//!   `BootTime` had moved), and `origin` was exactly the value Windows
//!   itself reports as `Win32_OperatingSystem.LastBootUpTime`. The id was
//!   identical across repeated calls and across separate processes.
//! * Failure of the system call is an error; no substitute id is invented.

use std::ffi::c_void;
use std::sync::OnceLock;

use r13_model::BootId;
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemTimeOfDayInformation};

use crate::error::WinError;

/// Layout of `SYSTEM_TIMEOFDAY_INFORMATION` (48 bytes). The `windows` crate
/// exposes it only as an opaque byte array.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct TimeOfDay {
    boot_time: i64,
    current_time: i64,
    time_zone_bias: i64,
    time_zone_id: u32,
    reserved: u32,
    boot_time_bias: u64,
    sleep_time_bias: u64,
}

/// Raw boot-time values of the running system, in FILETIME ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootTimes {
    /// `BootTime` as the kernel reports it now (moves when the clock is stepped).
    pub boot_time: u64,
    /// `BootTimeBias`: the sum of all clock steps since boot (two's complement).
    pub boot_time_bias: u64,
}

impl BootTimes {
    /// `boot_time − boot_time_bias`: the boot time as first computed.
    pub const fn origin(&self) -> u64 {
        self.boot_time.wrapping_sub(self.boot_time_bias)
    }
}

/// Reads the boot-time values from the kernel (not cached).
pub fn boot_times() -> Result<BootTimes, WinError> {
    const API: &str = "NtQuerySystemInformation(SystemTimeOfDayInformation)";
    let mut info = TimeOfDay::default();
    let mut returned = 0u32;
    // SAFETY: `info` is a plain 48-byte structure writable for its own size,
    // which is the size passed; `returned` is valid for writes.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemTimeOfDayInformation,
            std::ptr::addr_of_mut!(info).cast::<c_void>(),
            std::mem::size_of::<TimeOfDay>() as u32,
            &mut returned,
        )
    };
    if status.is_err() {
        return Err(WinError::Status { api: API, status: status.0 });
    }
    if returned as usize != std::mem::size_of::<TimeOfDay>() {
        // An older layout without the bias fields: the origin cannot be computed.
        return Err(WinError::Unexpected { api: API, what: "unexpected structure size" });
    }
    let boot_time = u64::try_from(info.boot_time)
        .ok()
        .filter(|&ticks| ticks != 0)
        .ok_or(WinError::Unexpected { api: API, what: "boot time is not positive" })?;
    Ok(BootTimes { boot_time, boot_time_bias: info.boot_time_bias })
}

/// Formats a boot origin as a [`BootId`]: 16 lower-case hex digits.
fn format_boot_id(origin: u64) -> BootId {
    BootId(format!("{origin:016x}"))
}

/// The identity of the current boot. See the [module documentation](self).
///
/// The first successful call reads the kernel; later calls return the cached
/// value. An error is not cached: the next call tries again.
pub fn boot_id() -> Result<BootId, WinError> {
    static CACHE: OnceLock<BootId> = OnceLock::new();
    if let Some(id) = CACHE.get() {
        return Ok(id.clone());
    }
    let id = format_boot_id(boot_times()?.origin());
    Ok(CACHE.get_or_init(|| id).clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::unix_ms_to_filetime;

    #[test]
    fn layout_is_48_bytes() {
        assert_eq!(std::mem::size_of::<TimeOfDay>(), 48);
        assert_eq!(std::mem::offset_of!(TimeOfDay, boot_time), 0);
        assert_eq!(std::mem::offset_of!(TimeOfDay, boot_time_bias), 32);
        assert_eq!(std::mem::offset_of!(TimeOfDay, sleep_time_bias), 40);
    }

    #[test]
    fn origin_cancels_clock_steps() {
        let booted = BootTimes { boot_time: 134_000_000_000_000_000, boot_time_bias: 0 };
        // The clock is stepped forward by 3 s: the kernel adds the step to both fields.
        let forward = BootTimes { boot_time: booted.boot_time + 30_000_000, boot_time_bias: 30_000_000 };
        // Then back by 5 s (the bias goes negative, i.e. wraps).
        let backward = BootTimes {
            boot_time: forward.boot_time - 50_000_000,
            boot_time_bias: forward.boot_time_bias.wrapping_sub(50_000_000),
        };
        assert_eq!(forward.origin(), booted.origin());
        assert_eq!(backward.origin(), booted.origin());
        assert_ne!(backward.boot_time, booted.boot_time);
    }

    #[test]
    fn id_format() {
        assert_eq!(format_boot_id(0x1DC_0000_0000_0001), BootId("01dc000000000001".to_string()));
        assert_eq!(format_boot_id(0).0, "0000000000000000");
        assert_eq!(format_boot_id(u64::MAX).0, "ffffffffffffffff");
    }

    #[test]
    fn boot_id_is_stable_and_well_formed() {
        let first = boot_id().unwrap();
        assert_eq!(first.0.len(), 16);
        assert!(first.0.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        for _ in 0..100 {
            assert_eq!(boot_id().unwrap(), first);
        }
        // The uncached kernel values agree with the cached id.
        assert_eq!(format_boot_id(boot_times().unwrap().origin()), first);
    }

    #[test]
    fn boot_time_is_in_the_past() {
        let times = boot_times().unwrap();
        let now = crate::clock::filetime_now();
        assert!(times.boot_time <= now, "boot time {} is after now {}", times.boot_time, now);
        // After 2020-01-01: catches a wrong field offset.
        assert!(times.boot_time > unix_ms_to_filetime(1_577_836_800_000));
    }

    #[test]
    #[ignore = "prints the live boot values for the report; run twice to compare across processes"]
    fn print_boot_values() {
        let times = boot_times().unwrap();
        let now = crate::clock::filetime_now();
        println!(
            "boot_id={} boot_time={} boot_time_bias={} origin={} uptime_s={}",
            boot_id().unwrap().0,
            times.boot_time,
            times.boot_time_bias as i64,
            times.origin(),
            now.saturating_sub(times.boot_time) / 10_000_000
        );
    }
}
