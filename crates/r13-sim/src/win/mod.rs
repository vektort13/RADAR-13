//! Thin, narrow wrappers over the Windows API. All `unsafe` of the crate
//! lives in this module tree; every raw handle is owned by a guard with `Drop`.
//!
//! # Error codes
//!
//! The `windows` crate turns a failed call into a `windows::core::Error`
//! built from `GetLastError()` at the moment of failure. [`win32_from_hresult`]
//! turns that back into the Win32 code for the report: exact for codes
//! 0..=65535 (every code the functions used here produce); a larger Win32
//! code would lose its high bits inside the `windows` crate before this
//! module sees it.

pub(crate) mod clipboard;
pub(crate) mod input;
pub(crate) mod process;
pub(crate) mod station;
pub(crate) mod window;

use windows::Win32::Foundation::{CloseHandle, FILETIME, GetLastError, HANDLE, SetLastError, WIN32_ERROR};
use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId, GetProcessTimes};

use crate::report::Clock;

/// 100 ns ticks between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix epoch).
pub(crate) const FILETIME_UNIX_DIFF: u64 = 116_444_736_000_000_000;

/// Result of a Windows call: the value, or the Win32 last-error code.
pub(crate) type WinResult<T> = Result<T, u32>;

/// Recovers the Win32 error code from an `HRESULT` made by
/// `HRESULT_FROM_WIN32`: `0x8007xxxx` gives `xxxx`, zero gives zero (the
/// function failed without setting a last error) and anything else is
/// returned bit-for-bit.
pub(crate) const fn win32_from_hresult(hresult: i32) -> u32 {
    let bits = hresult as u32;
    if bits & 0xFFFF_0000 == 0x8007_0000 { bits & 0xFFFF } else { bits }
}

/// The Win32 error code carried by a `windows` crate error.
pub(crate) fn code_of(error: &windows::core::Error) -> u32 {
    win32_from_hresult(error.code().0)
}

/// Maps a `windows` crate result to [`WinResult`].
pub(crate) fn win<T>(result: windows::core::Result<T>) -> WinResult<T> {
    result.map_err(|e| code_of(&e))
}

/// The calling thread's last-error code. Meaningful only immediately after
/// a call that failed and is documented to set it.
pub(crate) fn last_error() -> u32 {
    // SAFETY: reads a thread-local value; no preconditions.
    unsafe { GetLastError() }.0
}

/// Sets the calling thread's last-error code to 0, so that a later reading
/// cannot be a stale value from an earlier call.
pub(crate) fn clear_last_error() {
    // SAFETY: writes a thread-local value; no preconditions.
    unsafe { SetLastError(WIN32_ERROR(0)) };
}

/// `text` as a NUL-terminated UTF-16 string. Callers pass constants or
/// validated names, which contain no interior NUL; if one ever did, Windows
/// would simply see the string end there.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A `FILETIME` as one 64-bit tick count.
pub(crate) const fn filetime_to_u64(filetime: FILETIME) -> u64 {
    ((filetime.dwHighDateTime as u64) << 32) | filetime.dwLowDateTime as u64
}

/// FILETIME ticks to Unix milliseconds; values before 1970 clamp to 0.
pub(crate) const fn filetime_to_unix_ms(filetime: u64) -> i64 {
    if filetime < FILETIME_UNIX_DIFF { 0 } else { ((filetime - FILETIME_UNIX_DIFF) / 10_000) as i64 }
}

/// The system wall clock.
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now_utc_ms(&self) -> i64 {
        now_utc_ms()
    }
}

/// Wall clock now, Unix milliseconds.
pub(crate) fn now_utc_ms() -> i64 {
    // SAFETY: the function has no preconditions and only returns a value.
    let now = unsafe { GetSystemTimePreciseAsFileTime() };
    filetime_to_unix_ms(filetime_to_u64(now))
}

/// Identifier of the calling thread.
pub(crate) fn current_thread_id() -> u32 {
    // SAFETY: the function has no preconditions.
    unsafe { GetCurrentThreadId() }
}

/// Creation and exit time of a process, as FILETIME ticks. `exited` is 0
/// while the process is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProcessTimes {
    pub(crate) created: u64,
    pub(crate) exited: u64,
}

/// Reads the times of the process behind `process`.
///
/// The caller must pass a live process handle with
/// `PROCESS_QUERY_LIMITED_INFORMATION`; holding the handle is what guarantees
/// that the times belong to that process instance and not to a later process
/// with the same PID.
pub(crate) fn process_times(process: HANDLE) -> WinResult<ProcessTimes> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the four out-pointers refer to live, writable FILETIME values
    // for the duration of the call; an invalid handle makes the call fail,
    // it does not make it unsound.
    win(unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) })?;
    Ok(ProcessTimes { created: filetime_to_u64(created), exited: filetime_to_u64(exited) })
}

/// Creation time of the current process (FILETIME ticks).
pub(crate) fn current_process_created() -> WinResult<u64> {
    // SAFETY: returns the pseudo-handle of the current process; no preconditions.
    let me = unsafe { GetCurrentProcess() };
    process_times(me).map(|t| t.created)
}

/// A kernel handle closed on drop.
#[derive(Debug)]
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    /// Takes ownership of `handle`, which must be a valid handle that nobody else closes.
    pub(crate) fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value (see `new`) and is closed
        // exactly once, here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

// SAFETY: a kernel handle is a process-wide identifier; the kernel
// synchronises the object behind it, and the wrapper only ever closes it once.
unsafe impl Send for OwnedHandle {}
// SAFETY: as above; `raw` hands out a copy of the identifier, nothing is mutated.
unsafe impl Sync for OwnedHandle {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hresult_to_win32() {
        assert_eq!(win32_from_hresult(0), 0);
        assert_eq!(win32_from_hresult(0x8007_0005_u32 as i32), 5);
        assert_eq!(win32_from_hresult(0x8007_0592_u32 as i32), 1426);
        assert_eq!(win32_from_hresult(0x8007_FFFF_u32 as i32), 0xFFFF);
        // Not a wrapped Win32 code: passed through unchanged.
        assert_eq!(win32_from_hresult(0x8000_4005_u32 as i32), 0x8000_4005);
        assert_eq!(win32_from_hresult(1), 1);
    }

    #[test]
    fn code_of_windows_error() {
        let e = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(1429));
        assert_eq!(code_of(&e), 1429);
        let none = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(0));
        assert_eq!(code_of(&none), 0);
    }

    #[test]
    fn wide_strings_are_terminated() {
        assert_eq!(wide(""), [0]);
        assert_eq!(wide("A\u{44f}"), [0x41, 0x44f, 0]);
    }

    #[test]
    fn filetime_conversions() {
        assert_eq!(
            filetime_to_u64(FILETIME { dwLowDateTime: 0xDDCC_BBAA, dwHighDateTime: 0x0102_0304 }),
            0x0102_0304_DDCC_BBAA
        );
        assert_eq!(filetime_to_unix_ms(0), 0);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_DIFF - 1), 0);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_DIFF), 0);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_DIFF + 9_999), 0);
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_DIFF + 10_000), 1);
        // 2026-12-06T00:00:00Z
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_DIFF + 1_796_515_200_000 * 10_000), 1_796_515_200_000);
    }

    #[test]
    fn own_process_times_are_plausible() {
        let created = current_process_created().expect("own creation time");
        let now = now_utc_ms();
        let created_ms = filetime_to_unix_ms(created);
        assert!(created_ms > 1_700_000_000_000, "{created_ms}");
        assert!(created_ms <= now, "created {created_ms} now {now}");
        // The test process has not been running for a day.
        assert!(now - created_ms < 86_400_000);
        assert_ne!(current_thread_id(), 0);
    }

    #[test]
    fn invalid_handle_is_an_error_not_a_crash() {
        assert_eq!(process_times(HANDLE(std::ptr::null_mut())), Err(6)); // ERROR_INVALID_HANDLE
    }
}
