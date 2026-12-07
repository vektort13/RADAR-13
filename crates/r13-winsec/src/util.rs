//! Small private helpers: UTF-16 conversion with explicit bounds, hex, FILETIME.

use windows::Win32::Foundation::FILETIME;

use crate::error::WinError;

/// Longest wide string this crate will read from memory owned by the system.
///
/// 32 767 is the longest path the NT object manager accepts, so no legitimate
/// string handled here is longer; the cap keeps a missing terminator from
/// turning into an unbounded read.
pub(crate) const MAX_WIDE_CHARS: usize = 32_768;

/// Converts to a NUL-terminated UTF-16 string.
///
/// Fails when the text contains an interior NUL: Win32 would silently cut the
/// string there and act on a different name than the caller validated.
pub(crate) fn to_wide(text: &str) -> Result<Vec<u16>, WinError> {
    if text.contains('\0') {
        return Err(WinError::InvalidArgument { what: "string contains a NUL character" });
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Decodes a UTF-16 buffer up to (not including) the first NUL, or the whole
/// buffer when it has none. Unpaired surrogates become U+FFFD.
pub(crate) fn from_wide_until_nul(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(buffer.get(..end).unwrap_or(buffer))
}

/// Reads a NUL-terminated UTF-16 string from a raw pointer.
///
/// Returns `None` for a null pointer or when no terminator is found within
/// [`MAX_WIDE_CHARS`] units.
///
/// # Safety
///
/// `pointer` must be null or point to memory that is readable up to and
/// including a NUL terminator, or for at least [`MAX_WIDE_CHARS`] units,
/// for the duration of the call.
pub(crate) unsafe fn wide_ptr_to_string(pointer: *const u16) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    let mut length = 0usize;
    // SAFETY: the caller guarantees readability up to the terminator or up to
    // MAX_WIDE_CHARS units; the loop never reads past either.
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
        if length >= MAX_WIDE_CHARS {
            return None;
        }
    }
    // SAFETY: `length` units starting at `pointer` were just read above.
    let units = unsafe { std::slice::from_raw_parts(pointer, length) };
    Some(String::from_utf16_lossy(units))
}

/// Lower-case hexadecimal encoding.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789abcdef")
}

/// Upper-case hexadecimal encoding.
pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    hex(bytes, b"0123456789ABCDEF")
}

fn hex(bytes: &[u8], digits: &[u8; 16]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(digits[usize::from(byte >> 4)]));
        text.push(char::from(digits[usize::from(byte & 0x0F)]));
    }
    text
}

/// Joins the two halves of a FILETIME into 100 ns ticks since 1601-01-01 UTC.
pub(crate) fn filetime_to_u64(time: FILETIME) -> u64 {
    (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
}

/// ASCII-case-insensitive `starts_with` on whole path components: `prefix`
/// must be followed by `\` or by the end of `path`. Both arguments must
/// already be lower-case and use `\` separators.
pub(crate) fn has_dir_prefix(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('\\');
    if prefix.is_empty() {
        return false;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('\\'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_round_trip() {
        let wide = to_wide("C:\\Tëst").unwrap();
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(from_wide_until_nul(&wide), "C:\\Tëst");
        assert_eq!(from_wide_until_nul(&[]), "");
        assert_eq!(from_wide_until_nul(&[0x41, 0x42]), "AB");
        assert_eq!(from_wide_until_nul(&[0x41, 0, 0x42]), "A");
    }

    #[test]
    fn interior_nul_is_rejected() {
        assert_eq!(to_wide("a\0b"), Err(WinError::InvalidArgument { what: "string contains a NUL character" }));
    }

    #[test]
    fn unpaired_surrogate_does_not_panic() {
        assert_eq!(from_wide_until_nul(&[0xD800, 0x41]), "\u{FFFD}A");
    }

    #[test]
    fn wide_ptr_reading() {
        let text = to_wide("hello").unwrap();
        // SAFETY: `text` is NUL-terminated and alive for the call.
        assert_eq!(unsafe { wide_ptr_to_string(text.as_ptr()) }.as_deref(), Some("hello"));
        // SAFETY: a null pointer is explicitly allowed.
        assert_eq!(unsafe { wide_ptr_to_string(std::ptr::null()) }, None);
        let unterminated = vec![0x41u16; MAX_WIDE_CHARS];
        // SAFETY: the buffer is MAX_WIDE_CHARS units long, which the function never exceeds.
        assert_eq!(unsafe { wide_ptr_to_string(unterminated.as_ptr()) }, None);
    }

    #[test]
    fn hex_encoding() {
        assert_eq!(hex_lower(&[]), "");
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(hex_upper(&[0x00, 0x0f, 0xa5, 0xff]), "000FA5FF");
    }

    #[test]
    fn filetime_join() {
        let time = FILETIME { dwLowDateTime: 0x89AB_CDEF, dwHighDateTime: 0x0123_4567 };
        assert_eq!(filetime_to_u64(time), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn dir_prefix_respects_component_boundaries() {
        assert!(has_dir_prefix(r"c:\windows\system32\x.exe", r"c:\windows"));
        assert!(has_dir_prefix(r"c:\windows", r"c:\windows"));
        assert!(has_dir_prefix(r"c:\windows\x", r"c:\windows\"));
        assert!(!has_dir_prefix(r"c:\windows.old\x.exe", r"c:\windows"));
        assert!(!has_dir_prefix(r"c:\win", r"c:\windows"));
        assert!(!has_dir_prefix(r"c:\windows", ""));
        assert!(!has_dir_prefix(r"c:\windows", r"\"));
    }
}
