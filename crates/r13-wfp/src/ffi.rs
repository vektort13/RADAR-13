//! Small private helpers shared by the modules that call `fwpuclnt.dll`.

use std::ffi::c_void;

use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{FWP_BYTE_BLOB, FwpmFreeMemory0};

/// Owner of one allocation returned by a WFP management function
/// (`FwpmGetAppIdFromFileName0`, `Fwpm*GetByKey0`, `Fwpm*Enum0`, ...).
/// Frees it with `FwpmFreeMemory0` on drop.
pub(crate) struct BfeMemory<T> {
    ptr: *mut T,
}

impl<T> BfeMemory<T> {
    /// Takes ownership of `ptr`.
    ///
    /// # Safety
    /// `ptr` must be null or a pointer that a WFP management function handed
    /// out as "free with `FwpmFreeMemory0`", and nothing else may free it.
    pub(crate) unsafe fn adopt(ptr: *mut T) -> Self {
        Self { ptr }
    }

    /// The raw pointer; null when the function returned nothing.
    pub(crate) fn as_ptr(&self) -> *mut T {
        self.ptr
    }

    /// The allocation as a reference, or `None` when it is null.
    pub(crate) fn get(&self) -> Option<&T> {
        // SAFETY: by the contract of `adopt` the pointer is null or points to
        // a live, properly aligned `T` written by the WFP client library; it
        // stays alive until `self` is dropped, and the returned borrow cannot
        // outlive `self`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> Drop for BfeMemory<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let slot: *mut *mut T = &mut self.ptr;
            // SAFETY: `slot` points to our own pointer field, which holds an
            // allocation owned by this wrapper (contract of `adopt`).
            // `FwpmFreeMemory0` frees it and writes null back into the slot.
            unsafe { FwpmFreeMemory0(slot.cast::<*mut c_void>()) };
        }
    }
}

/// Copies the bytes of a WFP byte blob, refusing blobs that are empty, have a
/// null data pointer or are larger than `max_len`.
///
/// # Safety
/// If `blob.data` is non-null it must point to at least `blob.size` readable
/// bytes that stay valid for the duration of the call.
pub(crate) unsafe fn copy_blob(blob: &FWP_BYTE_BLOB, max_len: usize) -> Option<Vec<u8>> {
    let len = usize::try_from(blob.size).ok()?;
    if blob.data.is_null() || len == 0 || len > max_len {
        return None;
    }
    // SAFETY: `data` is non-null and, by the caller's contract, valid for
    // `len` bytes; `u8` has no alignment or validity requirements.
    Some(unsafe { std::slice::from_raw_parts(blob.data, len) }.to_vec())
}

/// Reads a NUL-terminated UTF-16 string of at most `max_units` code units.
/// A longer string is cut at `max_units`; a null pointer yields an empty
/// string. Invalid UTF-16 is replaced, never rejected.
///
/// # Safety
/// If `ptr` is non-null it must point to a UTF-16 string that is
/// NUL-terminated or at least `max_units` code units long.
pub(crate) unsafe fn read_wide(ptr: *const u16, max_units: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: by the caller's contract every unit before the terminator, up
    // to `max_units`, is readable; the loop stops at whichever comes first.
    while len < max_units && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: the loop above established that `len` units are readable.
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Encodes `text` as NUL-terminated UTF-16.
pub(crate) fn to_wide_nul(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_memory_is_harmless() {
        // SAFETY: a null pointer is explicitly allowed by `adopt`.
        let memory = unsafe { BfeMemory::<u32>::adopt(std::ptr::null_mut()) };
        assert!(memory.get().is_none());
        assert!(memory.as_ptr().is_null());
    }

    #[test]
    fn copy_blob_enforces_bounds() {
        let mut bytes = [1u8, 2, 3, 4];
        let blob = FWP_BYTE_BLOB { size: 4, data: bytes.as_mut_ptr() };
        // SAFETY: the blob describes the local array exactly.
        assert_eq!(unsafe { copy_blob(&blob, 4) }, Some(vec![1, 2, 3, 4]));
        // SAFETY: as above; the cap is below the size, so nothing is read.
        assert_eq!(unsafe { copy_blob(&blob, 3) }, None);
        let empty = FWP_BYTE_BLOB { size: 0, data: bytes.as_mut_ptr() };
        // SAFETY: size 0, nothing is read.
        assert_eq!(unsafe { copy_blob(&empty, 4) }, None);
        let null = FWP_BYTE_BLOB { size: 4, data: std::ptr::null_mut() };
        // SAFETY: null data is checked before any read.
        assert_eq!(unsafe { copy_blob(&null, 4) }, None);
    }

    #[test]
    fn read_wide_stops_at_nul_or_cap() {
        let text = to_wide_nul("RADAR-13");
        // SAFETY: `text` is NUL-terminated.
        assert_eq!(unsafe { read_wide(text.as_ptr(), 64) }, "RADAR-13");
        // SAFETY: the cap (5) is within the buffer.
        assert_eq!(unsafe { read_wide(text.as_ptr(), 5) }, "RADAR");
        // SAFETY: cap 0 reads nothing.
        assert_eq!(unsafe { read_wide(text.as_ptr(), 0) }, "");
        // SAFETY: null is allowed.
        assert_eq!(unsafe { read_wide(std::ptr::null(), 64) }, "");
    }

    #[test]
    fn read_wide_replaces_invalid_utf16() {
        let text = [0xD800u16, b'a' as u16, 0];
        // SAFETY: `text` is NUL-terminated.
        assert_eq!(unsafe { read_wide(text.as_ptr(), 8) }, "\u{FFFD}a");
    }

    #[test]
    fn to_wide_nul_appends_terminator() {
        assert_eq!(to_wide_nul(""), vec![0]);
        assert_eq!(to_wide_nul("a"), vec![b'a' as u16, 0]);
    }
}
