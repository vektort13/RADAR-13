//! Small state files of an elevated process in a directory that a less
//! privileged user may be able to write: read and written without following
//! links, without overwriting through a name, and without opening a pipe.
//!
//! # Why
//!
//! A service that runs elevated keeps a few small files in its data
//! directory. If an unprivileged user can create entries in that directory
//! (the developer data directory lies in the user's profile), a plain
//! `File::create(dir\name)` or `fs::read(dir\name)` follows whatever the user
//! put at that name:
//!
//! * a **symbolic link** to a file the user cannot write makes the elevated
//!   process overwrite that file (`File::create` truncates the link's
//!   target). Since Windows 10 1703 an unprivileged user may create symbolic
//!   links when Developer Mode is on;
//! * a link to `\\.\pipe\<name>` makes a read open the user's pipe server:
//!   the read blocks for as long as the server wants (a hang of whichever
//!   thread reads), and without a security quality of service the server may
//!   impersonate the elevated token;
//! * a fixed temporary name (`x.tmp`) can be pre-created or raced by a second
//!   writer.
//!
//! # Reading ([`read_regular`])
//!
//! 1. Open the name with `CreateFileW` through [`std::fs::OpenOptions`]:
//!    `GENERIC_READ`, share mode `FILE_SHARE_READ` (no writer can change the
//!    content while it is read), `FILE_FLAG_OPEN_REPARSE_POINT` (a link is
//!    opened **itself**, its target is never opened) and
//!    `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (a pipe server could
//!    at most identify, never impersonate, the caller). A name that does not
//!    exist is `Ok(None)`.
//! 2. Refuse the handle unless `GetFileType` says `FILE_TYPE_DISK`, its
//!    attributes have neither `FILE_ATTRIBUTE_REPARSE_POINT` nor
//!    `FILE_ATTRIBUTE_DIRECTORY`, and its size is at most the caller's cap.
//! 3. Read through the same handle, at most cap + 1 bytes; more than the cap
//!    is refused (the file grew between step 2 and step 3).
//!
//! # Writing ([`create_once`], [`replace_file`])
//!
//! 1. The name must be a simple file name (no `\`, `/` or `:`, not `.` or
//!    `..`, at most [`MAX_NAME_UNITS`] UTF-16 units), so that the final file
//!    is always in `dir`.
//! 2. Create `<name>.<16 random hex digits>.tmp` with `CREATE_NEW` and
//!    `FILE_FLAG_OPEN_REPARSE_POINT`, access `GENERIC_WRITE | DELETE`, share
//!    mode none: the name cannot have existed (also not as a dangling link,
//!    which `CREATE_NEW` would otherwise follow) and nobody else can open it.
//! 3. Write the content and flush it to disk (`FlushFileBuffers`).
//! 4. Rename the open handle to `dir\name` (`SetFileInformationByHandle`
//!    with `FileRenameInfo`, no root directory, the full path: measured,
//!    `kernel32` resolves a bare name against the process's current
//!    directory, not against the file's directory). The temporary file is
//!    moved, never copied, so its content cannot change on the way.
//!    [`create_once`] passes `ReplaceIfExists = FALSE`: when
//!    the name exists in any form (file, link, directory) the rename fails
//!    with `ERROR_ALREADY_EXISTS`, nothing is overwritten and the result is
//!    [`Created::Exists`]. [`replace_file`] passes `TRUE`: the directory
//!    entry is replaced, so a link at the name is replaced **itself** and its
//!    target stays untouched; a directory at the name makes it fail.
//! 5. On any failure after step 2, the temporary file is deleted through its
//!    handle (`FileDispositionInfo`), so no temporary name stays behind
//!    unless the process dies between steps 2 and 5.
//!
//! A crash leaves either the old state or the complete new file under the
//! final name; the directory entry itself is not flushed (Windows offers no
//! directory flush to applications).
//!
//! # What this does NOT protect against
//!
//! * **The directory itself.** Whoever can rename or replace the directory
//!   (or a parent, e.g. by a junction) decides which directory the path
//!   names. Only an administrators-only directory (the installed service's
//!   `%ProgramData%` directory) closes that.
//! * **Content.** Whoever can write the directory can delete the file, or
//!   put another *regular* file with any content at the name between two
//!   operations. These functions guarantee *how* a file is opened, not *who*
//!   wrote it; callers must treat the content as untrusted input.
//! * **Hard links.** A hard link at the name is a regular file and is read.
//!   Windows lets a user create a hard link only to a file that user may
//!   write to (`FILE_WRITE_ATTRIBUTES`), and nothing is ever written through
//!   an existing name, so a hard link can only make a read return content the
//!   user could have written anyway.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_WRITE, FILE_RENAME_INFO, FILE_SHARE_READ, FILE_TYPE_DISK,
    FileDispositionInfo, FileRenameInfo, GetFileType, SECURITY_IDENTIFICATION, SetFileInformationByHandle,
};

use crate::error::WinError;
use crate::random::nonce_hex;

/// Random bytes in the name of a temporary file (16 hex digits).
pub const TEMP_NONCE_BYTES: usize = 8;
/// Longest file name accepted, in UTF-16 code units (the NTFS limit is 255;
/// the temporary name adds 21 units).
pub const MAX_NAME_UNITS: usize = 200;

/// What [`create_once`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// The file was created with the content.
    Written,
    /// Something existed at the name; it was left untouched and nothing was
    /// written.
    Exists,
}

/// Reads the regular file at `path`: `Ok(None)` when nothing is at that
/// name; [`WinError::Unexpected`] when it is a link, a directory, not a disk
/// file or larger than `max_bytes`. See the
/// [module documentation](self#reading-read_regular).
pub fn read_regular(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>, WinError> {
    let opened = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(WinError::io("open", &error)),
    };
    check_regular(&file)?;
    let size = file.metadata().map_err(|error| WinError::io("metadata", &error))?.len();
    if size > max_bytes {
        return Err(too_large());
    }
    let mut content = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut content).map_err(|error| WinError::io("read", &error))?;
    if u64::try_from(content.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(too_large());
    }
    Ok(Some(content))
}

/// Creates `dir\name` with `content` unless something exists at that name.
/// See the [module documentation](self#writing-create_once-replace_file).
pub fn create_once(dir: &Path, name: &str, content: &[u8]) -> Result<Created, WinError> {
    match write_then_rename(dir, name, content, false) {
        Ok(()) => Ok(Created::Written),
        Err(error) if error.is_win32(ERROR_ALREADY_EXISTS) => Ok(Created::Exists),
        Err(error) => Err(error),
    }
}

/// Puts a file with `content` at `dir\name`, replacing whatever directory
/// entry is there (a link is replaced itself, never written through). See
/// the [module documentation](self#writing-create_once-replace_file).
pub fn replace_file(dir: &Path, name: &str, content: &[u8]) -> Result<(), WinError> {
    write_then_rename(dir, name, content, true)
}

fn too_large() -> WinError {
    WinError::Unexpected { api: "ReadFile", what: "the file is larger than the caller's cap" }
}

/// Step 2 of reading.
fn check_regular(file: &File) -> Result<(), WinError> {
    // SAFETY: the handle is open for the lifetime of `file`; GetFileType only
    // queries it.
    let kind = unsafe { GetFileType(raw(file)) };
    if kind != FILE_TYPE_DISK {
        return Err(WinError::Unexpected { api: "GetFileType", what: "the name is not a disk file" });
    }
    let attributes = file.metadata().map_err(|error| WinError::io("metadata", &error))?.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(WinError::Unexpected {
            api: "CreateFileW",
            what: "the name is a reparse point (a link); it was not followed",
        });
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err(WinError::Unexpected { api: "CreateFileW", what: "the name is a directory" });
    }
    Ok(())
}

/// Step 1 of writing.
fn check_name(name: &str) -> Result<(), WinError> {
    let units = name.encode_utf16().count();
    let bad = name.is_empty()
        || units > MAX_NAME_UNITS
        || name == "."
        || name == ".."
        || name.contains(['\\', '/', ':', '\0']);
    if bad {
        return Err(WinError::InvalidArgument { what: "the file name must be a simple name of 1 to 200 units" });
    }
    Ok(())
}

/// Steps 1 to 5 of writing.
fn write_then_rename(dir: &Path, name: &str, content: &[u8], replace: bool) -> Result<(), WinError> {
    check_name(name)?;
    let temp = dir.join(format!("{name}.{}.tmp", nonce_hex(TEMP_NONCE_BYTES)?));
    let mut file = OpenOptions::new()
        .write(true)
        .access_mode(FILE_GENERIC_WRITE.0 | DELETE.0)
        .share_mode(0)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(&temp)
        .map_err(|error| WinError::io("create", &error))?;
    let result = file
        .write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|error| WinError::io("write", &error))
        .and_then(|()| rename_by_handle(&file, &dir.join(name), replace));
    if result.is_err() {
        // Step 5; a failure leaves a temporary name behind, nothing else.
        let _ = delete_by_handle(&file);
    }
    result
}

fn raw(file: &File) -> HANDLE {
    HANDLE(file.as_raw_handle())
}

/// Step 4: renames the open file to `destination`.
fn rename_by_handle(file: &File, destination: &Path, replace: bool) -> Result<(), WinError> {
    let wide: Vec<u16> = destination.as_os_str().encode_wide().collect();
    let name_bytes = wide.len() * size_of::<u16>();
    let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    // The name plus a terminating NUL, and never less than the structure.
    let total = (header + name_bytes + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
    let (Ok(name_len), Ok(total_len)) = (u32::try_from(name_bytes), u32::try_from(total)) else {
        return Err(WinError::InvalidArgument { what: "file name too long" });
    };
    // u64 elements: aligned for FILE_RENAME_INFO (alignment 8), zeroed.
    let mut buffer = vec![0u64; total.div_ceil(size_of::<u64>())];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `buffer` is zeroed, 8-aligned and at least `total` bytes, so it
    // holds one FILE_RENAME_INFO followed by room for `wide` and a NUL from
    // offset `header`; `info` is derived from the whole buffer. The fields
    // are plain data written through raw pointers.
    unsafe {
        (&raw mut (*info).Anonymous.ReplaceIfExists).write(replace);
        (&raw mut (*info).RootDirectory).write(HANDLE::default());
        (&raw mut (*info).FileNameLength).write(name_len);
        let name_at = info.cast::<u8>().add(header).cast::<u16>();
        std::ptr::copy_nonoverlapping(wide.as_ptr(), name_at, wide.len());
    }
    // SAFETY: the handle is open with DELETE access for the lifetime of
    // `file`; `buffer` holds a valid FILE_RENAME_INFO of `total_len` bytes
    // and outlives the call.
    unsafe { SetFileInformationByHandle(raw(file), FileRenameInfo, buffer.as_ptr().cast(), total_len) }
        .map_err(|error| WinError::from_win("SetFileInformationByHandle", &error))
}

/// Step 5: marks the open file for deletion when its last handle closes.
fn delete_by_handle(file: &File) -> Result<(), WinError> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(1);
    // SAFETY: the handle is open with DELETE access for the lifetime of
    // `file`; `info` is a valid FILE_DISPOSITION_INFO alive for the call.
    unsafe { SetFileInformationByHandle(raw(file), FileDispositionInfo, (&raw const info).cast(), size) }
        .map_err(|error| WinError::from_win("SetFileInformationByHandle", &error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// A fresh directory under the system temporary directory, removed by `Drop`.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!("r13-guarded-{tag}-{}", nonce_hex(8).unwrap()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> =
            fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Creates a file symbolic link, or `None` when this account may not
    /// (no Developer Mode and no SeCreateSymbolicLinkPrivilege).
    fn symlink(target: &Path, link: &Path) -> Option<()> {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => Some(()),
            Err(error) if error.raw_os_error() == Some(1314) => {
                eprintln!("skipped: this account may not create symbolic links");
                None
            }
            Err(error) => panic!("symlink_file: {error}"),
        }
    }

    #[test]
    fn create_once_writes_once_and_never_overwrites() {
        let dir = TempDir::new("once");
        assert_eq!(create_once(&dir.0, "a.json", b"first"), Ok(Created::Written));
        assert_eq!(create_once(&dir.0, "a.json", b"second"), Ok(Created::Exists));
        assert_eq!(read_regular(&dir.0.join("a.json"), 100), Ok(Some(b"first".to_vec())));
        assert_eq!(names(&dir.0), ["a.json"], "the file stays in its directory; no temporary file is left");
    }

    #[test]
    fn replace_file_replaces() {
        let dir = TempDir::new("replace");
        replace_file(&dir.0, "p.json", b"one").unwrap();
        replace_file(&dir.0, "p.json", b"two").unwrap();
        assert_eq!(fs::read(dir.0.join("p.json")).unwrap(), b"two");
        assert_eq!(names(&dir.0), ["p.json"]);
    }

    #[test]
    fn names_with_a_path_are_refused() {
        let dir = TempDir::new("names");
        for bad in ["", ".", "..", "a\\b", "a/b", "c:x", "a\0b", &"n".repeat(MAX_NAME_UNITS + 1)] {
            assert!(matches!(create_once(&dir.0, bad, b"x"), Err(WinError::InvalidArgument { .. })), "{bad:?}");
        }
        assert!(names(&dir.0).is_empty());
    }

    #[test]
    fn reading_refuses_what_is_not_a_small_regular_file() {
        let dir = TempDir::new("read");
        assert_eq!(read_regular(&dir.0.join("none"), 10), Ok(None));
        fs::write(dir.0.join("big"), [b'x'; 11]).unwrap();
        assert!(matches!(read_regular(&dir.0.join("big"), 10), Err(WinError::Unexpected { .. })));
        assert_eq!(read_regular(&dir.0.join("big"), 11), Ok(Some(vec![b'x'; 11])));
        fs::create_dir(dir.0.join("sub")).unwrap();
        assert!(read_regular(&dir.0.join("sub"), 10).is_err());
    }

    #[test]
    fn a_link_at_the_name_is_never_followed() {
        let dir = TempDir::new("link");
        let target = dir.0.join("target.txt");
        fs::write(&target, b"protected").unwrap();
        let link = dir.0.join("state.json");
        let Some(()) = symlink(&target, &link) else { return };

        // Reading refuses the link.
        assert!(matches!(read_regular(&link, 100), Err(WinError::Unexpected { .. })));
        // Creating once sees an existing name and writes nothing.
        assert_eq!(create_once(&dir.0, "state.json", b"planted"), Ok(Created::Exists));
        assert_eq!(fs::read(&target).unwrap(), b"protected");
        // Replacing replaces the link itself; the target is untouched.
        replace_file(&dir.0, "state.json", b"mine").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"protected");
        assert!(!fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"mine");
        assert_eq!(names(&dir.0), ["state.json", "target.txt"]);
    }

    #[test]
    fn a_link_to_a_pipe_is_refused_without_waiting() {
        let dir = TempDir::new("pipe");
        let link = dir.0.join("state.json");
        let pipe = PathBuf::from(format!(r"\\.\pipe\r13-guarded-test-{}", nonce_hex(8).unwrap()));
        let Some(()) = symlink(&pipe, &link) else { return };
        let started = Instant::now();
        assert!(read_regular(&link, 100).is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
