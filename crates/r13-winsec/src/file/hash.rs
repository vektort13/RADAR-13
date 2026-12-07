//! Streaming SHA-256 of a file with a size cap.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;

use sha2::{Digest, Sha256};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_MD5_ALGORITHM, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData,
    BCryptOpenAlgorithmProvider,
};
use windows::core::PCWSTR;

use crate::error::WinError;
use crate::util::hex_lower;

/// Default cap for [`sha256_file`]: 512 MiB. Larger files are not hashed.
pub const DEFAULT_MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;

/// Read buffer of the hashing loop.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

const FILE_SHARE_READ: u32 = 0x1;
const FILE_SHARE_WRITE: u32 = 0x2;
const FILE_SHARE_DELETE: u32 = 0x4;
const ERROR_SHARING_VIOLATION: i32 = 32;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FileHashes {
    pub sha256: String,
    pub md5: Option<String>,
}

struct Md5(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE);

impl Md5 {
    fn new() -> Option<Self> {
        let mut algorithm = BCRYPT_ALG_HANDLE::default();
        // SAFETY: the algorithm identifier is static and the out handle is writable.
        unsafe {
            BCryptOpenAlgorithmProvider(
                &mut algorithm,
                BCRYPT_MD5_ALGORITHM,
                PCWSTR::null(),
                BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
            )
        }
        .ok()
        .ok()?;
        let mut this = Self(algorithm, BCRYPT_HASH_HANDLE::default());
        // SAFETY: the provider is live. CNG owns the hash object allocation when no buffer is supplied.
        unsafe { BCryptCreateHash(this.0, &mut this.1, None, None, 0) }.ok().ok()?;
        Some(this)
    }

    fn update(&mut self, bytes: &[u8]) -> bool {
        // SAFETY: the hash handle is live and the slice is valid for the call.
        unsafe { BCryptHashData(self.1, bytes, 0) }.is_ok()
    }

    fn finish(self) -> Option<String> {
        let mut digest = [0u8; 16];
        // SAFETY: the live MD5 hash writes exactly 16 bytes to this output.
        unsafe { BCryptFinishHash(self.1, &mut digest, 0) }.ok().ok()?;
        Some(hex_lower(&digest))
    }
}

impl Drop for Md5 {
    fn drop(&mut self) {
        // SAFETY: these handles are owned here; destroy the hash before its provider.
        unsafe {
            if !self.1.0.is_null() {
                let _ = BCryptDestroyHash(self.1);
            }
            let _ = BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}

/// Opens `path` for reading and says whether writers are locked out.
///
/// First without write sharing (`FILE_SHARE_READ | FILE_SHARE_DELETE`): while
/// such a handle is open no writer can exist, so a hash and a signature
/// check made through it describe identical content. If somebody already
/// holds the file open for writing that attempt fails with a sharing
/// violation; the file is then opened with full sharing and the returned
/// flag is `false`: the content may change while it is being inspected.
pub(crate) fn open_for_inspection(path: &Path) -> Result<(File, bool), WinError> {
    let strict = File::options().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE).open(path);
    match strict {
        Ok(file) => Ok((file, true)),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            let file = File::options()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(path)
                .map_err(|error| WinError::io("open", &error))?;
            Ok((file, false))
        }
        Err(error) => Err(WinError::io("open", &error)),
    }
}

/// SHA-256 of everything `reader` yields, as 64 lower-case hex digits.
///
/// Returns `Ok(None)` as soon as more than `max_bytes` bytes have been read:
/// the cap is enforced on the bytes actually consumed, not on a size that
/// was reported beforehand.
pub(crate) fn sha256_reader(reader: &mut impl Read, max_bytes: u64) -> std::io::Result<Option<String>> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Ok(None);
        }
        hasher.update(&buffer[..read]);
    }
    Ok(Some(hex_lower(&hasher.finalize())))
}

fn hashes_reader(reader: &mut impl Read, max_bytes: u64) -> std::io::Result<Option<FileHashes>> {
    let mut hasher = Sha256::new();
    let mut md5 = Md5::new();
    let mut buffer = vec![0u8; HASH_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Ok(None);
        }
        hasher.update(buffer.get(..read).unwrap_or(&buffer));
        if md5.as_mut().is_some_and(|hash| !hash.update(&buffer[..read])) {
            md5 = None;
        }
    }
    Ok(Some(FileHashes { sha256: hex_lower(&hasher.finalize()), md5: md5.and_then(Md5::finish) }))
}

/// Hashes an already opened file from its beginning and rewinds it afterwards.
pub(crate) fn sha256_opened(file: &mut File, max_bytes: u64) -> Result<Option<String>, WinError> {
    digest_opened(file, max_bytes, sha256_reader)
}

pub(crate) fn hashes_opened(file: &mut File, max_bytes: u64) -> Result<Option<FileHashes>, WinError> {
    digest_opened(file, max_bytes, hashes_reader)
}

fn digest_opened<T>(
    file: &mut File,
    max_bytes: u64,
    read_digest: impl FnOnce(&mut File, u64) -> std::io::Result<Option<T>>,
) -> Result<Option<T>, WinError> {
    let metadata = file.metadata().map_err(|error| WinError::io("stat", &error))?;
    if !metadata.is_file() {
        return Err(WinError::InvalidArgument { what: "not a regular file" });
    }
    if metadata.len() > max_bytes {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0)).map_err(|error| WinError::io("seek", &error))?;
    let digest = read_digest(file, max_bytes).map_err(|error| WinError::io("read", &error))?;
    file.seek(SeekFrom::Start(0)).map_err(|error| WinError::io("seek", &error))?;
    Ok(digest)
}

/// SHA-256 of the content of the file at `path`, as 64 lower-case hex digits.
///
/// # Algorithm
///
/// The file is opened for reading (without write sharing when possible),
/// its size is checked against `max_bytes`, and the content is read in
/// 64 KiB pieces into the hash. The number of bytes actually read is counted
/// as well, so a file that grows while it is being read cannot exceed the cap.
///
/// # Result
///
/// * `Ok(Some(hex))`: the hash of the complete content;
/// * `Ok(None)`: the file is larger than `max_bytes` and was not hashed
///   (pass [`DEFAULT_MAX_HASH_BYTES`] for the product default of 512 MiB);
/// * `Err`: the file could not be opened or read, or is not a regular file.
///
/// # Limits
///
/// The hash covers the unnamed data stream only (no alternate data streams).
/// If the file was already open for writing elsewhere, it may change while
/// being read and the hash then matches no state the file ever had.
pub fn sha256_file(path: impl AsRef<Path>, max_bytes: u64) -> Result<Option<String>, WinError> {
    let (mut file, _write_locked) = open_for_inspection(path.as_ref())?;
    sha256_opened(&mut file, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::testing::TempFile;
    use std::io::Write;

    #[test]
    fn md5_and_sha256_cover_the_same_complete_stream() {
        for (bytes, md5, sha) in [
            (&b""[..], "d41d8cd98f00b204e9800998ecf8427e", EMPTY),
            (&b"abc"[..], "900150983cd24fb0d6963f7d28e17f72", ABC),
        ] {
            let hashes = hashes_reader(&mut &bytes[..], bytes.len() as u64).unwrap().unwrap();
            assert_eq!(hashes.sha256, sha);
            assert_eq!(hashes.md5.as_deref(), Some(md5));
        }
        assert!(hashes_reader(&mut &b"abc"[..], 2).unwrap().is_none());
        let bytes = vec![b'a'; 1_000_000];
        let hashes = hashes_reader(&mut &bytes[..], 1_000_000).unwrap().unwrap();
        assert_eq!(hashes.md5.as_deref(), Some("7707d6ae4e027c70eea2a935c2296f21"));
        assert_eq!(hashes.sha256, MILLION_A);
    }

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    /// SHA-256 of one million ASCII 'a' (FIPS 180-4 test vector).
    const MILLION_A: &str = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

    #[test]
    fn reader_known_vectors() {
        assert_eq!(sha256_reader(&mut &b""[..], 0).unwrap().as_deref(), Some(EMPTY));
        assert_eq!(sha256_reader(&mut &b"abc"[..], 3).unwrap().as_deref(), Some(ABC));
        let million = vec![b'a'; 1_000_000];
        assert_eq!(sha256_reader(&mut &million[..], u64::MAX).unwrap().as_deref(), Some(MILLION_A));
    }

    #[test]
    fn reader_cap_boundaries() {
        // Exactly at the cap: hashed. One byte over: refused.
        assert_eq!(sha256_reader(&mut &b"abc"[..], 3).unwrap().as_deref(), Some(ABC));
        assert_eq!(sha256_reader(&mut &b"abc"[..], 2).unwrap(), None);
        assert_eq!(sha256_reader(&mut &b"a"[..], 0).unwrap(), None);
        // The cap applies across chunk boundaries.
        let data = vec![7u8; HASH_CHUNK_BYTES + 1];
        assert_eq!(sha256_reader(&mut &data[..], HASH_CHUNK_BYTES as u64).unwrap(), None);
        assert!(sha256_reader(&mut &data[..], HASH_CHUNK_BYTES as u64 + 1).unwrap().is_some());
    }

    #[test]
    fn reader_errors_propagate() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }
        }
        assert_eq!(sha256_reader(&mut Failing, 10).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn file_known_vectors_and_cap() {
        let temp = TempFile::with_content("hash-abc", b"abc");
        assert_eq!(sha256_file(temp.path(), DEFAULT_MAX_HASH_BYTES).unwrap().as_deref(), Some(ABC));
        assert_eq!(sha256_file(temp.path(), 3).unwrap().as_deref(), Some(ABC));
        assert_eq!(sha256_file(temp.path(), 2).unwrap(), None);

        let empty = TempFile::with_content("hash-empty", b"");
        assert_eq!(sha256_file(empty.path(), 0).unwrap().as_deref(), Some(EMPTY));

        let million = TempFile::with_content("hash-million", &vec![b'a'; 1_000_000]);
        assert_eq!(sha256_file(million.path(), DEFAULT_MAX_HASH_BYTES).unwrap().as_deref(), Some(MILLION_A));
    }

    #[test]
    fn missing_file_and_directory_are_errors() {
        let temp = TempFile::with_content("hash-gone", b"x");
        let path = temp.path().to_path_buf();
        drop(temp);
        assert!(matches!(sha256_file(&path, 10), Err(WinError::Io { kind: std::io::ErrorKind::NotFound, .. })));
        assert!(sha256_file(crate::file::testing::temp_dir(), 10).is_err());
    }

    #[test]
    fn a_file_open_for_writing_is_still_hashed() {
        let temp = TempFile::with_content("hash-shared", b"abc");
        // Keep a writer open: the strict open must fall back, not fail.
        let mut writer = File::options().write(true).open(temp.path()).unwrap();
        let (file, write_locked) = open_for_inspection(temp.path()).unwrap();
        assert!(!write_locked);
        drop(file);
        assert_eq!(sha256_file(temp.path(), 10).unwrap().as_deref(), Some(ABC));
        writer.flush().unwrap();
        drop(writer);
        assert!(open_for_inspection(temp.path()).unwrap().1);
    }

    #[test]
    fn a_write_locked_file_cannot_be_opened_for_writing() {
        let temp = TempFile::with_content("hash-locked", b"abc");
        let (_file, write_locked) = open_for_inspection(temp.path()).unwrap();
        assert!(write_locked);
        let attempt = File::options().write(true).open(temp.path());
        assert_eq!(attempt.unwrap_err().raw_os_error(), Some(ERROR_SHARING_VIOLATION));
    }
}
