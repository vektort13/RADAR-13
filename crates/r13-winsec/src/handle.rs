//! Ownership of raw Windows resources.
//!
//! Every raw handle or system-allocated block used by this crate lives in one
//! of these wrappers, so that it is released exactly once on every path,
//! including error paths and unwinding.

use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent};
use windows::core::PCWSTR;

use crate::error::WinError;

/// A kernel handle that is closed with `CloseHandle` when dropped.
///
/// Guarantees: the wrapped value is never null and never
/// `INVALID_HANDLE_VALUE`; it is closed exactly once. Not guaranteed: what
/// kind of object the handle refers to. APIs of this crate that take an
/// `OwnedHandle` report a wrong object type as an error from the system call.
#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

// SAFETY: a kernel handle is an index into the per-process handle table; it
// has no thread affinity and the kernel serialises operations on the object.
unsafe impl Send for OwnedHandle {}
// SAFETY: sharing only hands out the handle value; see `Send` above.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Takes ownership of a raw handle.
    ///
    /// Returns `None` for null and for `INVALID_HANDLE_VALUE` (the two values
    /// Win32 uses for "no handle"), in which case nothing is owned.
    ///
    /// # Safety
    ///
    /// `raw` must be a handle that the caller owns, that is valid for
    /// `CloseHandle`, and that nothing else will close.
    pub unsafe fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.0.is_null() || raw == INVALID_HANDLE_VALUE { None } else { Some(Self(raw)) }
    }

    /// The raw handle, still owned by `self`. It must not be closed by the caller.
    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    /// Gives up ownership without closing. The caller becomes responsible for `CloseHandle`.
    pub fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid handle owned exclusively by this value
        // (constructor contract) and is closed only here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// A block allocated by the system with `LocalAlloc` (security descriptors,
/// string SIDs) that is released with `LocalFree` when dropped.
#[derive(Debug)]
pub struct LocalMem(*mut c_void);

// SAFETY: the block is plain memory owned exclusively by this value.
unsafe impl Send for LocalMem {}
// SAFETY: shared access only reads the pointer value.
unsafe impl Sync for LocalMem {}

impl LocalMem {
    /// Takes ownership of a block. Returns `None` for a null pointer.
    ///
    /// # Safety
    ///
    /// `pointer` must be null or a block that must be released with
    /// `LocalFree`, owned by the caller and released by nothing else.
    pub unsafe fn from_raw(pointer: *mut c_void) -> Option<Self> {
        if pointer.is_null() { None } else { Some(Self(pointer)) }
    }

    /// The start of the block. Valid until `self` is dropped.
    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for LocalMem {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null LocalAlloc block owned exclusively by
        // this value (constructor contract).
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
}

/// An unnamed manual-reset event.
///
/// Used to complete overlapped I/O and to signal cancellation. Unnamed, so no
/// other process can open it by name.
#[derive(Debug)]
pub(crate) struct Event(OwnedHandle);

impl Event {
    /// Creates a manual-reset event with the given initial state.
    pub(crate) fn new_manual(signalled: bool) -> Result<Self, WinError> {
        // SAFETY: no security attributes and no name are passed; the returned
        // handle is owned by the caller.
        let raw = unsafe { CreateEventW(None, true, signalled, PCWSTR::null()) }
            .map_err(|error| WinError::from_win("CreateEventW", &error))?;
        // SAFETY: CreateEventW succeeded, so `raw` is a fresh handle we own.
        unsafe { OwnedHandle::from_raw(raw) }
            .map(Self)
            .ok_or(WinError::Unexpected { api: "CreateEventW", what: "null handle on success" })
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0.as_raw()
    }

    pub(crate) fn set(&self) -> Result<(), WinError> {
        // SAFETY: the handle is a valid event owned by `self`.
        unsafe { SetEvent(self.raw()) }.map_err(|error| WinError::from_win("SetEvent", &error))
    }

    pub(crate) fn reset(&self) -> Result<(), WinError> {
        // SAFETY: the handle is a valid event owned by `self`.
        unsafe { ResetEvent(self.raw()) }.map_err(|error| WinError::from_win("ResetEvent", &error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::WaitForSingleObject;

    #[test]
    fn null_and_invalid_handles_are_not_owned() {
        // SAFETY: neither value is a real handle; from_raw must refuse both.
        assert!(unsafe { OwnedHandle::from_raw(HANDLE(std::ptr::null_mut())) }.is_none());
        // SAFETY: as above.
        assert!(unsafe { OwnedHandle::from_raw(INVALID_HANDLE_VALUE) }.is_none());
        // SAFETY: a null block is explicitly allowed and owns nothing.
        assert!(unsafe { LocalMem::from_raw(std::ptr::null_mut()) }.is_none());
    }

    #[test]
    fn event_set_and_reset() {
        let event = Event::new_manual(false).unwrap();
        // SAFETY: the handle is a live event; a zero timeout never blocks.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_TIMEOUT);
        event.set().unwrap();
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_OBJECT_0);
        // Manual-reset: stays signalled until reset.
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_OBJECT_0);
        event.reset().unwrap();
        // SAFETY: as above.
        assert_eq!(unsafe { WaitForSingleObject(event.raw(), 0) }, WAIT_TIMEOUT);
    }

    #[test]
    fn into_raw_transfers_ownership() {
        let event = Event::new_manual(true).unwrap();
        let raw = event.0.into_raw();
        // SAFETY: `raw` is still open because into_raw did not close it.
        assert_eq!(unsafe { WaitForSingleObject(raw, 0) }, WAIT_OBJECT_0);
        // SAFETY: ownership came back from into_raw; re-wrapping closes it once.
        drop(unsafe { OwnedHandle::from_raw(raw) });
    }
}
