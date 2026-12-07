//! The WFP application identifier: what a per-application filter is keyed on.

use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{FWP_BYTE_BLOB, FwpmGetAppIdFromFileName0};
use windows::core::PCWSTR;

use crate::error::{PathProblem, WfpError, code};
use crate::ffi::{BfeMemory, copy_blob};

/// Longest path accepted by [`AppId::from_file`], in UTF-16 code units
/// (the Windows limit for extended-length paths).
pub const MAX_PATH_UNITS: usize = 32_767;

/// Largest application-identifier blob the crate accepts from the engine or
/// from a net event, in bytes: a path of [`MAX_PATH_UNITS`] code units plus
/// the terminator. Anything larger is treated as malformed and ignored.
pub const MAX_APP_ID_BYTES: usize = (MAX_PATH_UNITS + 1) * 2;

/// The identity WFP uses for "an application" in filter conditions and net
/// events.
///
/// # What it is
///
/// An application identifier is **the NT device path of the executable
/// image**, lower-cased, for example
/// `\device\harddiskvolume3\program files\foo\foo.exe`. WFP stores it as a
/// byte blob (UTF-16LE with a terminating NUL) and compares that blob with the
/// path of the image of the process that owns the socket. This type keeps the
/// blob exactly as `FwpmGetAppIdFromFileName0` returned it, plus the path as a
/// string for display and for matching against [`crate::NetDrop::app_path`].
///
/// # What it is not
///
/// * **Not a content identity.** A filter keyed on an `AppId` is a *path
///   rule*. If the file at that path is replaced (an update, or an attacker
///   with write access to the directory), the new content inherits the rule,
///   whether it is a block or a permit. Pinning rules to a content hash is the
///   job of the service (`SubjectMatch::sha256` in `r13-model`), which must
///   re-check the file and re-install filters; this crate does not do it.
/// * **Not a process identity.** Every process started from that path matches,
///   whoever started it and with whatever arguments.
/// * **Not stable across paths.** A copy of the same file at a different path
///   has a different `AppId` and is *not* matched. A per-path block is
///   therefore bypassed by copying the program elsewhere. (By the same
///   definition a hard link under another name should behave like a copy;
///   that case was not measured.)
/// * **Not stable across volume re-numbering.** The device part
///   (`\device\harddiskvolumeN`) is resolved when [`AppId::from_file`] runs.
///   If the volume later appears under another device name (removable media,
///   some re-partitioning), a filter created earlier silently stops matching.
/// * **Not the program behind a host process.** Code that runs inside another
///   image (a script in `powershell.exe`, a DLL in `rundll32.exe`, a service
///   in `svchost.exe`) is seen as that host image.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AppId {
    blob: Vec<u8>,
    nt_path: String,
}

impl AppId {
    /// Derives the application identifier of the executable at `path`.
    ///
    /// The path must be absolute and the file must exist: the identifier is
    /// produced by `FwpmGetAppIdFromFileName0`, which opens the file to
    /// resolve its device path (following symbolic links, junctions and
    /// `subst` drives at that moment). No engine session is needed.
    ///
    /// # Errors
    /// * [`WfpError::InvalidPath`] for an empty, relative, NUL-containing or
    ///   over-long path (checked before any system call);
    /// * [`WfpError::ImageNotFound`] when the file or its directory does not
    ///   exist;
    /// * [`WfpError::AccessDenied`] / [`WfpError::Api`] for other failures;
    /// * [`WfpError::MalformedReply`] if the system returns an unusable blob.
    pub fn from_file(path: impl AsRef<Path>) -> Result<AppId, WfpError> {
        const CALL: &str = "FwpmGetAppIdFromFileName0";
        let path = path.as_ref();
        let wide = encode_path(path)?;
        let blob = match query_app_id(&wide) {
            Ok(blob) => blob,
            Err(code::FILE_NOT_FOUND | code::PATH_NOT_FOUND) => {
                return Err(WfpError::ImageNotFound { path: path.display().to_string() });
            }
            Err(code::ACCESS_DENIED) => return Err(WfpError::AccessDenied { call: CALL }),
            Err(code::SUCCESS) => return Err(WfpError::MalformedReply { call: CALL }),
            Err(other) => return Err(WfpError::Api { call: CALL, code: other }),
        };
        AppId::from_blob(blob).ok_or(WfpError::MalformedReply { call: CALL })
    }

    /// The identifier of an NT device path the engine reported earlier (a
    /// [`crate::BlockedApp::nt_path`], a [`crate::FilterInfo::app_path`]),
    /// without opening any file: the blob is the path as UTF-16LE plus the
    /// terminating NUL, which is the form `FwpmGetAppIdFromFileName0`
    /// returns. Used to keep the filter of a program whose file cannot be
    /// opened right now (being updated, its volume not yet mounted).
    ///
    /// `None` for an empty path, one with a NUL, or one longer than
    /// [`MAX_PATH_UNITS`].
    ///
    /// What it does NOT check: that the path names a file, or ever did; a
    /// path not taken from the engine yields a filter that matches nothing
    /// or something else.
    pub fn from_nt_path(nt_path: &str) -> Option<AppId> {
        let units: Vec<u16> = nt_path.encode_utf16().collect();
        if units.is_empty() || units.len() > MAX_PATH_UNITS || units.contains(&0) {
            return None;
        }
        let blob = units.into_iter().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect();
        AppId::from_blob(blob)
    }

    /// Builds an identifier from a blob in WFP's format. `None` when the blob
    /// does not decode to a non-empty path (see [`decode_nt_path`]).
    pub(crate) fn from_blob(blob: Vec<u8>) -> Option<AppId> {
        let nt_path = decode_nt_path(&blob)?;
        Some(AppId { blob, nt_path })
    }

    /// The NT device path of the image, as WFP spells it (lower case), for
    /// display and for comparison with [`crate::NetDrop::app_path`].
    pub fn nt_path(&self) -> &str {
        &self.nt_path
    }

    /// The identifier exactly as WFP stores it: the path as UTF-16LE bytes
    /// including the terminating NUL.
    pub fn as_blob(&self) -> &[u8] {
        &self.blob
    }

    /// Whether `nt_path` (for example the `app_path` of a net event) names the
    /// same image. The comparison ignores case, like the NT object manager
    /// does for file paths; it does not resolve links or 8.3 short names.
    pub fn matches_nt_path(&self, nt_path: &str) -> bool {
        self.nt_path.to_lowercase() == nt_path.to_lowercase()
    }
}

impl fmt::Debug for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AppId").field(&self.nt_path).finish()
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.nt_path)
    }
}

/// Decodes an application-identifier blob (UTF-16LE, usually NUL-terminated)
/// into the path it holds.
///
/// Returns `None` when the blob is empty, has an odd length, is larger than
/// [`MAX_APP_ID_BYTES`], or holds no character before the first NUL. Text
/// after the first NUL is ignored. Unpaired surrogates are replaced with
/// U+FFFD rather than rejected, so a strange file name never hides an event.
pub(crate) fn decode_nt_path(blob: &[u8]) -> Option<String> {
    if blob.is_empty() || blob.len() > MAX_APP_ID_BYTES || !blob.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = blob.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).take_while(|unit| *unit != 0).collect();
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

/// Validates `path` and encodes it as NUL-terminated UTF-16.
fn encode_path(path: &Path) -> Result<Vec<u16>, WfpError> {
    let invalid = |reason| WfpError::InvalidPath { reason };
    if path.as_os_str().is_empty() {
        return Err(invalid(PathProblem::Empty));
    }
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid(PathProblem::ContainsNul));
    }
    if wide.len() > MAX_PATH_UNITS {
        return Err(invalid(PathProblem::TooLong));
    }
    if !path.is_absolute() {
        return Err(invalid(PathProblem::NotAbsolute));
    }
    wide.push(0);
    Ok(wide)
}

/// Calls `FwpmGetAppIdFromFileName0` and returns a copy of the blob, or the
/// raw error code. `Err(0)` means the call reported success but returned no
/// usable blob.
fn query_app_id(wide_nul: &[u16]) -> Result<Vec<u8>, u32> {
    if wide_nul.last() != Some(&0) {
        return Err(code::INVALID_PARAMETER);
    }
    let mut raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: `wide_nul` is a live, NUL-terminated UTF-16 buffer (checked
    // above) and `raw` is a valid out-pointer for the duration of the call.
    let result = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_nul.as_ptr()), &mut raw) };
    // SAFETY: on success `raw` is an allocation that must be released with
    // `FwpmFreeMemory0`; on failure it is still null. Nothing else frees it.
    let memory = unsafe { BfeMemory::adopt(raw) };
    if result != code::SUCCESS {
        return Err(result);
    }
    let blob = memory.get().ok_or(code::SUCCESS)?;
    // SAFETY: the blob was produced by the WFP client library, which
    // guarantees `data` points to `size` bytes inside the allocation that
    // `memory` keeps alive until the end of this function.
    unsafe { copy_blob(blob, MAX_APP_ID_BYTES) }.ok_or(code::SUCCESS)
}

#[cfg(test)]
pub(crate) fn blob_for_tests(nt_path: &str) -> Vec<u8> {
    nt_path.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_terminated_path() {
        let blob = blob_for_tests(r"\device\harddiskvolume3\windows\system32\curl.exe");
        assert_eq!(decode_nt_path(&blob).as_deref(), Some(r"\device\harddiskvolume3\windows\system32\curl.exe"));
    }

    #[test]
    fn decodes_an_unterminated_path_and_ignores_text_after_nul() {
        let unterminated: Vec<u8> = "ab".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_nt_path(&unterminated).as_deref(), Some("ab"));
        let with_tail: Vec<u8> = "ab\0cd\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_nt_path(&with_tail).as_deref(), Some("ab"));
    }

    #[test]
    fn refuses_empty_odd_nul_only_and_oversized_blobs() {
        assert_eq!(decode_nt_path(&[]), None);
        assert_eq!(decode_nt_path(&[0x61]), None);
        assert_eq!(decode_nt_path(&[0x61, 0x00, 0x62]), None);
        assert_eq!(decode_nt_path(&[0, 0]), None);
        assert_eq!(decode_nt_path(&[0, 0, 0x61, 0]), None);
        let oversized = vec![0x61u8; MAX_APP_ID_BYTES + 2];
        assert_eq!(decode_nt_path(&oversized), None);
        // Exactly at the cap is accepted.
        let mut at_cap = vec![0u8; MAX_APP_ID_BYTES];
        for pair in at_cap.as_chunks_mut::<2>().0 {
            pair[0] = 0x61;
        }
        assert_eq!(decode_nt_path(&at_cap).map(|s| s.len()), Some(MAX_APP_ID_BYTES / 2));
    }

    #[test]
    fn replaces_unpaired_surrogates() {
        let blob: Vec<u8> = [0xD800u16, 0x61, 0].into_iter().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_nt_path(&blob).as_deref(), Some("\u{FFFD}a"));
    }

    #[test]
    fn from_blob_keeps_the_exact_bytes() {
        let blob = blob_for_tests(r"\device\harddiskvolume3\x.exe");
        let app = AppId::from_blob(blob.clone()).unwrap();
        assert_eq!(app.as_blob(), &blob[..]);
        assert_eq!(app.nt_path(), r"\device\harddiskvolume3\x.exe");
        assert_eq!(app.to_string(), r"\device\harddiskvolume3\x.exe");
        assert_eq!(format!("{app:?}"), r#"AppId("\\device\\harddiskvolume3\\x.exe")"#);
        assert!(AppId::from_blob(Vec::new()).is_none());
    }

    #[test]
    fn an_nt_path_from_the_engine_gives_the_same_identifier() {
        let nt = r"\device\harddiskvolume3\tools\ёж.exe";
        let app = AppId::from_nt_path(nt).unwrap();
        assert_eq!(app, AppId::from_blob(blob_for_tests(nt)).unwrap());
        assert_eq!(app.nt_path(), nt);
        assert_eq!(AppId::from_nt_path(""), None);
        assert_eq!(AppId::from_nt_path("a\0b"), None);
        assert!(AppId::from_nt_path(&"a".repeat(MAX_PATH_UNITS)).is_some(), "the longest path is accepted");
        assert_eq!(AppId::from_nt_path(&"a".repeat(MAX_PATH_UNITS + 1)), None);
        let exe = std::env::current_exe().unwrap();
        let resolved = AppId::from_file(&exe).unwrap();
        assert_eq!(AppId::from_nt_path(resolved.nt_path()), Some(resolved), "the same blob as the resolver's");
    }

    #[test]
    fn matching_ignores_case_only() {
        let app = AppId::from_blob(blob_for_tests(r"\device\harddiskvolume3\tools\ёж.exe")).unwrap();
        assert!(app.matches_nt_path(r"\Device\HarddiskVolume3\Tools\ЁЖ.EXE"));
        assert!(app.matches_nt_path(r"\device\harddiskvolume3\tools\ёж.exe"));
        assert!(!app.matches_nt_path(r"\device\harddiskvolume4\tools\ёж.exe"));
        assert!(!app.matches_nt_path(r"\device\harddiskvolume3\tools\ёж.exe "));
        assert!(!app.matches_nt_path(""));
    }

    #[test]
    fn path_validation_happens_before_any_system_call() {
        let invalid = |reason| Err(WfpError::InvalidPath { reason });
        assert_eq!(AppId::from_file(""), invalid(PathProblem::Empty));
        assert_eq!(AppId::from_file("foo.exe"), invalid(PathProblem::NotAbsolute));
        assert_eq!(AppId::from_file(r"dir\foo.exe"), invalid(PathProblem::NotAbsolute));
        assert_eq!(AppId::from_file(r"\foo.exe"), invalid(PathProblem::NotAbsolute));
        assert_eq!(AppId::from_file(r"C:foo.exe"), invalid(PathProblem::NotAbsolute));
        assert_eq!(AppId::from_file("C:\\a\0b.exe"), invalid(PathProblem::ContainsNul));
        let long = format!(r"C:\{}", "a".repeat(MAX_PATH_UNITS));
        assert_eq!(AppId::from_file(&long), invalid(PathProblem::TooLong));
    }

    #[test]
    fn encode_path_accepts_the_longest_path_and_terminates() {
        let longest = format!(r"C:\{}", "a".repeat(MAX_PATH_UNITS - 3));
        let wide = encode_path(Path::new(&longest)).unwrap();
        assert_eq!(wide.len(), MAX_PATH_UNITS + 1);
        assert_eq!(wide.last(), Some(&0));
    }

    #[test]
    fn query_refuses_an_unterminated_buffer() {
        assert_eq!(query_app_id(&[b'C' as u16]), Err(code::INVALID_PARAMETER));
        assert_eq!(query_app_id(&[]), Err(code::INVALID_PARAMETER));
    }

    // The next two tests call FwpmGetAppIdFromFileName0. It only opens the
    // file to resolve its path: no engine session, no elevation, no change to
    // the system.

    #[test]
    fn missing_file_is_image_not_found() {
        let missing = std::env::temp_dir().join("r13-wfp-no-such-dir-7ba44c69").join("nothing.exe");
        match AppId::from_file(&missing) {
            Err(WfpError::ImageNotFound { path }) => assert!(path.ends_with("nothing.exe")),
            other => panic!("expected ImageNotFound, got {other:?}"),
        }
    }

    #[test]
    fn own_executable_resolves_to_a_lower_case_device_path() {
        let exe = std::env::current_exe().unwrap();
        let app = AppId::from_file(&exe).unwrap();
        let nt = app.nt_path();
        assert!(nt.starts_with(r"\device\"), "unexpected form: {nt}");
        assert_eq!(nt, nt.to_lowercase());
        let file_name = exe.file_name().unwrap().to_string_lossy().to_lowercase();
        assert!(nt.ends_with(&file_name), "{nt} should end with {file_name}");
        // The blob is the path as UTF-16LE plus a terminating NUL.
        assert_eq!(app.as_blob(), &blob_for_tests(nt)[..]);
        assert!(app.matches_nt_path(&nt.to_uppercase()));
        // Deriving it twice gives the same identity.
        assert_eq!(AppId::from_file(&exe).unwrap(), app);
    }
}
