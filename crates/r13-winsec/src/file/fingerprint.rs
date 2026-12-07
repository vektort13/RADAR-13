//! A file-cache key read through one handle, held without write/delete
//! sharing while its identity is checked. Unsupported metadata is an error;
//! callers must inspect afresh instead of reusing an unverifiable key.
//!
//! `FileIdInfo` identifies the object (volume and 128-bit file id), while
//! `FileBasicInfo.ChangeTime` notices ordinary metadata restoration as well
//! as writes. A file's size and last-write time alone are not a cache key.
//! See Microsoft Learn's `GetFileInformationByHandleEx`, `FILE_ID_INFO`
//! and `FILE_BASIC_INFO` documentation.

use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, Prefix};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_READ,
    FILE_STANDARD_INFO, FILE_TYPE_DISK, FileBasicInfo, FileIdInfo, FileStandardInfo, GetFileInformationByHandleEx,
    GetFileType, SECURITY_IDENTIFICATION,
};

use crate::error::WinError;

/// Object identity and change metadata of one regular disk file. Access
/// time is deliberately excluded: inspecting a file must not invalidate it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileFingerprint {
    volume: u64,
    file_id: [u8; 16],
    size: u64,
    written: i64,
    changed: i64,
    attributes: u32,
}

/// A read handle that keeps new content writers and deletion/rename
/// of the opened file out until the guard is dropped. Existing writers,
/// links, missing files and unsupported fingerprint queries fail closed for
/// caching; a caller can still perform a fresh identity inspection.
#[derive(Debug)]
pub struct FileIdentityGuard {
    file: File,
}

impl FileIdentityGuard {
    /// Reads the content through the held object, without reopening its path.
    /// An unavailable or capped digest must bypass identity-cache reuse.
    pub fn content_sha256(&mut self, max_bytes: u64) -> Result<Option<String>, WinError> {
        super::hash::sha256_opened(&mut self.file, max_bytes)
    }

    /// Opens an absolute drive/UNC path for cache validation. Device and pipe
    /// namespaces are rejected before opening anything. The final component
    /// is opened without following a reparse point.
    pub fn open(path: &Path) -> Result<Self, WinError> {
        if !path.is_absolute()
            || !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_) | Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _)))
        {
            return Err(WinError::InvalidArgument { what: "the identity-cache path must be an absolute file path" });
        }
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .security_qos_flags(SECURITY_IDENTIFICATION.0)
            .open(path)
            .map_err(|error| WinError::io("open identity-cache guard", &error))?;
        let guard = Self { file };
        guard.fingerprint()?;
        Ok(guard)
    }

    /// Queries all key fields through the same open handle. No fallback to
    /// a path/size/time-only key is made when a file system cannot answer.
    pub fn fingerprint(&self) -> Result<FileFingerprint, WinError> {
        let handle = HANDLE(self.file.as_raw_handle());
        // SAFETY: `file` owns this live handle throughout all queries.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(WinError::InvalidArgument { what: "the identity-cache file is not a disk file" });
        }
        let mut basic = FILE_BASIC_INFO::default();
        let mut id = FILE_ID_INFO::default();
        let mut standard = FILE_STANDARD_INFO::default();
        // SAFETY: each information class matches its initialized, aligned
        // output structure and exact buffer size; the handle remains live.
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                std::ptr::from_mut(&mut basic).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
            .map_err(|error| WinError::from_win("GetFileInformationByHandleEx", &error))?;
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                std::ptr::from_mut(&mut id).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
            .map_err(|error| WinError::from_win("GetFileInformationByHandleEx", &error))?;
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                std::ptr::from_mut(&mut standard).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
            .map_err(|error| WinError::from_win("GetFileInformationByHandleEx", &error))?;
        }
        if standard.Directory || standard.DeletePending || basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
            return Err(WinError::InvalidArgument { what: "the identity-cache file is not a stable regular file" });
        }
        let size = u64::try_from(standard.EndOfFile)
            .map_err(|_| WinError::Unexpected { api: "GetFileInformationByHandleEx", what: "negative file size" })?;
        if basic.ChangeTime <= 0 || id.FileId.Identifier == [0; 16] {
            return Err(WinError::Unexpected {
                api: "GetFileInformationByHandleEx",
                what: "file change metadata is unavailable",
            });
        }
        Ok(FileFingerprint {
            volume: id.VolumeSerialNumber,
            file_id: id.FileId.Identifier,
            size,
            written: basic.LastWriteTime,
            changed: basic.ChangeTime,
            attributes: basic.FileAttributes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::testing::TempFile;

    #[test]
    fn the_guard_allows_readers_but_refuses_writers_and_replacement() {
        let file = TempFile::with_content("fingerprint-guard", b"contents");
        let guard = FileIdentityGuard::open(file.path()).unwrap();
        let before = guard.fingerprint().unwrap();
        assert!(File::open(file.path()).is_ok());
        assert!(File::options().write(true).open(file.path()).is_err());
        assert!(std::fs::remove_file(file.path()).is_err());
        assert_eq!(guard.fingerprint().unwrap(), before);
        assert!(crate::file::identify(&file.path().to_string_lossy()).sha256.is_some());
    }

    #[test]
    fn device_and_relative_paths_are_not_opened_as_cache_files() {
        for path in [r"\\.\pipe\radar13-identity-never-open", r"\\.\NUL", "relative.exe", r"C:relative.exe"] {
            assert!(FileIdentityGuard::open(Path::new(path)).is_err(), "{path}");
        }
    }

    #[test]
    fn the_guard_is_compatible_with_embedded_and_catalog_signature_checks() {
        let windows = std::env::var("SystemRoot").unwrap();
        for path in [format!(r"{windows}\System32\notepad.exe"), crate::file::testing::embedded_signed_component()] {
            let guard = FileIdentityGuard::open(Path::new(&path)).unwrap();
            let before = guard.fingerprint().unwrap();
            let identity = crate::file::identify(&path);
            assert_eq!(identity.signature, r13_model::SignatureState::Trusted, "{path}");
            assert!(identity.sha256.is_some(), "{path}");
            assert_eq!(guard.fingerprint().unwrap(), before, "inspection must not change the cache key");
        }
    }
}
