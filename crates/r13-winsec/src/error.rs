//! The error type shared by every module of this crate.

use std::fmt;
use std::io;

use windows::Win32::Foundation::{GetLastError, WIN32_ERROR};

/// Why an operation of this crate failed.
///
/// The variants separate *who* is at fault so that callers can react without
/// parsing text: the operating system refused ([`WinError::Api`],
/// [`WinError::Status`]), the caller passed something unusable
/// ([`WinError::InvalidArgument`], [`WinError::AliasedPid`]), the system answered with data this crate
/// refuses to trust ([`WinError::Unexpected`]), or the operation was bounded
/// and the bound was hit ([`WinError::TimedOut`], [`WinError::Cancelled`]).
///
/// The type never carries payload data (pipe bytes, file content): only API
/// names and numeric codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WinError {
    /// A Win32 API failed. `code` is the Win32 error code (`GetLastError`).
    Api {
        /// Name of the API that failed.
        api: &'static str,
        /// Win32 error code, e.g. 5 for `ERROR_ACCESS_DENIED`.
        code: u32,
    },
    /// An API that reports an `NTSTATUS` or an `HRESULT` failed. `status` is the raw value.
    Status {
        /// Name of the API that failed.
        api: &'static str,
        /// Raw `NTSTATUS` or `HRESULT`.
        status: i32,
    },
    /// An argument was rejected before any system call was made.
    InvalidArgument {
        /// Stable description of the rejected argument.
        what: &'static str,
    },
    /// A process id with either of its two low bits set was refused before
    /// any system call was made. Windows hands out PIDs that are multiples of
    /// 4 and looks such a number up as `pid & !3`, so an answer would describe
    /// another PID's process (see [`crate::process::PID_ALIAS_BITS`]).
    AliasedPid {
        /// The refused PID, as the caller passed it.
        pid: u32,
    },
    /// The system returned data that does not have the expected shape or that
    /// exceeds a safety cap of this crate. Nothing was derived from it.
    Unexpected {
        /// Name of the API whose output was refused.
        api: &'static str,
        /// Stable description of what was wrong.
        what: &'static str,
    },
    /// The operation did not complete within the time the caller allowed.
    TimedOut {
        /// Name of the operation that timed out.
        api: &'static str,
    },
    /// The operation was cancelled through a cancel or shutdown handle.
    Cancelled,
    /// A pipe server could not be created because a pipe of that name
    /// already exists. Unless the caller runs a second server on purpose,
    /// somebody else is occupying the name.
    PipeNameTaken,
    /// File I/O through the standard library failed.
    Io {
        /// What was being done, e.g. `open` or `read`.
        op: &'static str,
        /// Portable error class.
        kind: io::ErrorKind,
        /// Raw operating system error code, when there is one.
        code: Option<i32>,
    },
}

impl WinError {
    /// Builds an error from the calling thread's last Win32 error.
    ///
    /// Must be called immediately after the failing API, before anything else
    /// can overwrite the thread's last-error value.
    pub(crate) fn last(api: &'static str) -> Self {
        // SAFETY: GetLastError only reads thread-local state.
        let code = unsafe { GetLastError() };
        WinError::Api { api, code: code.0 }
    }

    /// Builds an error from a Win32 error code returned by value.
    pub(crate) fn win32(api: &'static str, code: WIN32_ERROR) -> Self {
        WinError::Api { api, code: code.0 }
    }

    /// Converts an error of the `windows` crate.
    ///
    /// The `windows` crate wraps Win32 codes as `HRESULT_FROM_WIN32`; this
    /// undoes the wrapping so that `code` is comparable with `ERROR_*`
    /// constants. Any other `HRESULT` is kept raw in [`WinError::Status`].
    pub(crate) fn from_win(api: &'static str, error: &windows::core::Error) -> Self {
        match win32_from_hresult(error.code().0) {
            Some(code) => WinError::Api { api, code },
            None => WinError::Status { api, status: error.code().0 },
        }
    }

    /// Converts a standard library I/O error.
    pub(crate) fn io(op: &'static str, error: &io::Error) -> Self {
        WinError::Io { op, kind: error.kind(), code: error.raw_os_error() }
    }

    /// The Win32 error code, when the failure was reported as one.
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            WinError::Api { code, .. } => Some(*code),
            WinError::Io { code: Some(code), .. } => u32::try_from(*code).ok(),
            _ => None,
        }
    }

    /// Whether the failure is the given Win32 error code.
    pub fn is_win32(&self, code: WIN32_ERROR) -> bool {
        self.win32_code() == Some(code.0)
    }
}

/// Extracts the Win32 error code from an `HRESULT` built by `HRESULT_FROM_WIN32`.
///
/// Returns `None` for success codes and for failures of any other facility.
pub(crate) fn win32_from_hresult(hresult: i32) -> Option<u32> {
    let bits = hresult as u32;
    if bits & 0xFFFF_0000 == 0x8007_0000 { Some(bits & 0xFFFF) } else { None }
}

impl fmt::Display for WinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WinError::Api { api, code } => write!(f, "{api} failed with Win32 error {code}"),
            WinError::Status { api, status } => write!(f, "{api} failed with status 0x{:08X}", *status as u32),
            WinError::InvalidArgument { what } => write!(f, "invalid argument: {what}"),
            WinError::AliasedPid { pid } => {
                write!(f, "invalid argument: PID {pid} has a low bit set and would be looked up as PID {}", pid & !3)
            }
            WinError::Unexpected { api, what } => write!(f, "{api} returned unusable data: {what}"),
            WinError::TimedOut { api } => write!(f, "{api} timed out"),
            WinError::Cancelled => f.write_str("operation cancelled"),
            WinError::PipeNameTaken => f.write_str("a pipe with this name already exists"),
            WinError::Io { op, kind, code: Some(code) } => write!(f, "file {op} failed: {kind} (os error {code})"),
            WinError::Io { op, kind, code: None } => write!(f, "file {op} failed: {kind}"),
        }
    }
}

impl std::error::Error for WinError {}

impl From<WinError> for io::Error {
    /// Maps to the closest portable class: timeouts become
    /// [`io::ErrorKind::TimedOut`], cancellation becomes
    /// [`io::ErrorKind::ConnectionAborted`] (deliberately not `Interrupted`,
    /// which `read_exact`/`write_all` would silently retry), Win32 codes keep
    /// their raw value.
    fn from(error: WinError) -> Self {
        match error {
            WinError::Api { code, .. } => match i32::try_from(code) {
                Ok(raw) => io::Error::from_raw_os_error(raw),
                Err(_) => io::Error::other(error),
            },
            WinError::TimedOut { .. } => io::Error::new(io::ErrorKind::TimedOut, error),
            WinError::Cancelled => io::Error::new(io::ErrorKind::ConnectionAborted, error),
            WinError::InvalidArgument { .. } | WinError::AliasedPid { .. } => {
                io::Error::new(io::ErrorKind::InvalidInput, error)
            }
            WinError::Io { kind, code, .. } => match code {
                Some(raw) => io::Error::from_raw_os_error(raw),
                None => io::Error::new(kind, error),
            },
            WinError::PipeNameTaken => io::Error::new(io::ErrorKind::AddrInUse, error),
            WinError::Status { .. } | WinError::Unexpected { .. } => io::Error::other(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND};

    #[test]
    fn hresult_unwrapping() {
        assert_eq!(win32_from_hresult(0x8007_0005_u32 as i32), Some(5));
        assert_eq!(win32_from_hresult(0x8007_0000_u32 as i32), Some(0));
        // TRUST_E_NOSIGNATURE is not a Win32 facility code.
        assert_eq!(win32_from_hresult(0x800B_0100_u32 as i32), None);
        // Success codes are never errors.
        assert_eq!(win32_from_hresult(0), None);
        assert_eq!(win32_from_hresult(1), None);
    }

    #[test]
    fn display_is_stable_and_free_of_payload() {
        assert_eq!(WinError::Api { api: "OpenProcess", code: 5 }.to_string(), "OpenProcess failed with Win32 error 5");
        assert_eq!(
            WinError::Status { api: "WinVerifyTrust", status: 0x800B_0100_u32 as i32 }.to_string(),
            "WinVerifyTrust failed with status 0x800B0100"
        );
        assert_eq!(WinError::Cancelled.to_string(), "operation cancelled");
        assert_eq!(WinError::TimedOut { api: "ReadFile" }.to_string(), "ReadFile timed out");
        assert_eq!(
            WinError::AliasedPid { pid: 4107 }.to_string(),
            "invalid argument: PID 4107 has a low bit set and would be looked up as PID 4104"
        );
    }

    #[test]
    fn code_accessors() {
        let denied = WinError::win32("OpenProcess", ERROR_ACCESS_DENIED);
        assert!(denied.is_win32(ERROR_ACCESS_DENIED));
        assert!(!denied.is_win32(ERROR_FILE_NOT_FOUND));
        assert_eq!(WinError::Cancelled.win32_code(), None);
        assert_eq!(WinError::Io { op: "open", kind: io::ErrorKind::NotFound, code: Some(2) }.win32_code(), Some(2));
        assert_eq!(WinError::Io { op: "open", kind: io::ErrorKind::Other, code: Some(-1) }.win32_code(), None);
    }

    #[test]
    fn io_error_mapping() {
        let timed_out: io::Error = WinError::TimedOut { api: "ReadFile" }.into();
        assert_eq!(timed_out.kind(), io::ErrorKind::TimedOut);
        let cancelled: io::Error = WinError::Cancelled.into();
        assert_eq!(cancelled.kind(), io::ErrorKind::ConnectionAborted);
        assert_ne!(cancelled.kind(), io::ErrorKind::Interrupted);
        let denied: io::Error = WinError::Api { api: "x", code: 5 }.into();
        assert_eq!(denied.raw_os_error(), Some(5));
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
        let invalid: io::Error = WinError::InvalidArgument { what: "x" }.into();
        assert_eq!(invalid.kind(), io::ErrorKind::InvalidInput);
        let aliased: io::Error = WinError::AliasedPid { pid: 5 }.into();
        assert_eq!(aliased.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(WinError::AliasedPid { pid: 5 }.win32_code(), None);
    }
}
