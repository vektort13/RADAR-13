//! Every operation of the installer that reads or changes the computer.
//!
//! The installer's logic (facts, payload check, plan, execution, log) calls
//! the computer only through two traits:
//!
//! * [`SystemRead`]: questions with no effect (elevation, known folders,
//!   files, the service's configuration, registry values, running window
//!   hosts, the clock). `status` and `--dry-run` receive only a
//!   `&dyn SystemRead`, so the type system keeps them from changing
//!   anything.
//! * [`SystemOps`]: `SystemRead` plus every change (folders and their
//!   access rules, file copies, renames and deletions, the service, the
//!   registry, the setup log, questions to the running service, the
//!   filtering-platform purge).
//!
//! Two implementations exist: `real::WindowsOps` (Windows API) and
//! `fake::RecordingOps` (an in-memory computer that records every call; the
//! tests use it, and it never touches the real one).
//!
//! # Contracts every implementation keeps
//!
//! 1. Paths are absolute. A relative path is refused with
//!    [`OpsError::Invalid`]; the current directory is never used.
//! 2. Registry keys are paths below `HKEY_LOCAL_MACHINE`, read and written
//!    in the 64-bit view.
//! 3. A change that fails half-way undoes its own half where the operation
//!    says so (for example [`SystemOps::create_service`] deletes a service
//!    it created when the further settings fail), so the executor sees
//!    "done" or "not done".
//! 4. Nothing follows a link: a reparse point where a folder is expected is
//!    reported as [`PathKind::Link`]; tree operations remove a link itself,
//!    never what it points to.
//! 5. Errors are values ([`OpsError`]); no operation panics on what it
//!    finds on the computer.

use std::fmt;
use std::path::{Path, PathBuf};

/// Why an operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpsError {
    /// A Windows API call failed.
    Os {
        /// The API.
        api: &'static str,
        /// The Win32 error code.
        code: u32,
        /// What was being done (a path, a key, a service name).
        what: String,
    },
    /// The operation is not available in this build.
    NotAvailable(String),
    /// The request itself is wrong (a relative path, a name too long).
    Invalid(String),
    /// Something did not happen within its time limit.
    Timeout(String),
    /// The computer is not in the state the operation needs.
    Refused(String),
}

impl fmt::Display for OpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpsError::Os { api, code, what } => write!(f, "{api} failed with error {code} ({what})"),
            OpsError::NotAvailable(text) => write!(f, "not available: {text}"),
            OpsError::Invalid(text) => write!(f, "invalid request: {text}"),
            OpsError::Timeout(text) => write!(f, "timed out: {text}"),
            OpsError::Refused(text) => write!(f, "refused: {text}"),
        }
    }
}

impl std::error::Error for OpsError {}

/// Result of an operation.
pub type OpsResult<T> = Result<T, OpsError>;

/// Win32 `ERROR_FILE_NOT_FOUND`.
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
/// Win32 `ERROR_ACCESS_DENIED`.
pub const ERROR_ACCESS_DENIED: u32 = 5;
/// Win32 `ERROR_SHARING_VIOLATION`.
pub const ERROR_SHARING_VIOLATION: u32 = 32;

/// The known folders the installer uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folders {
    /// `FOLDERID_ProgramFiles` (64-bit), e.g. `C:\Program Files`.
    pub program_files: PathBuf,
    /// `FOLDERID_ProgramData`, e.g. `C:\ProgramData`.
    pub program_data: PathBuf,
    /// `FOLDERID_CommonPrograms`: the Start menu of all users.
    pub common_programs: PathBuf,
    /// The system's Windows folder (`GetSystemWindowsDirectoryW`, the
    /// folder `%SystemRoot%` names), e.g. `C:\Windows`. Only the event
    /// source's message file is looked for below it.
    pub windows: PathBuf,
}

/// What is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// Nothing.
    Missing,
    /// A file.
    File,
    /// A folder.
    Dir,
    /// A reparse point (symbolic link, junction, mount point).
    Link,
}

/// Who owns a folder, as far as the installer cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// `S-1-5-18`, LocalSystem.
    System,
    /// `S-1-5-32-544`, `BUILTIN\Administrators`.
    Administrators,
    /// Anyone else (a user who created the folder first, for example).
    Other,
}

impl Owner {
    /// Whether only the system or an administrator can have made it.
    pub fn is_trusted(self) -> bool {
        matches!(self, Owner::System | Owner::Administrators)
    }
}

/// Facts about a folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirFacts {
    /// What is there.
    pub kind: PathKind,
    /// The owner, when something is there and it could be read.
    pub owner: Option<Owner>,
}

impl DirFacts {
    /// Nothing at the path.
    pub const MISSING: DirFacts = DirFacts { kind: PathKind::Missing, owner: None };

    /// A folder owned by `owner`.
    pub fn dir(owner: Owner) -> DirFacts {
        DirFacts { kind: PathKind::Dir, owner: Some(owner) }
    }

    /// Whether something is at the path.
    pub fn exists(&self) -> bool {
        self.kind != PathKind::Missing
    }
}

/// Size and SHA-256 of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileDigest {
    /// Bytes.
    pub size: u64,
    /// SHA-256 of the content.
    pub sha256: [u8; 32],
}

/// One file of a listed tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// Path below the listed folder, segments separated by `/`.
    pub relative: String,
    /// Bytes.
    pub size: u64,
}

/// A registry value as the installer writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegValue {
    /// `REG_SZ`.
    Sz(String),
    /// `REG_EXPAND_SZ`.
    ExpandSz(String),
    /// `REG_DWORD`.
    Dword(u32),
    /// Any other type; the installer never writes one.
    Other(u32),
}

impl fmt::Display for RegValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegValue::Sz(text) => write!(f, "REG_SZ {text:?}"),
            RegValue::ExpandSz(text) => write!(f, "REG_EXPAND_SZ {text:?}"),
            RegValue::Dword(value) => write!(f, "REG_DWORD {value}"),
            RegValue::Other(kind) => write!(f, "(type {kind})"),
        }
    }
}

/// How the service starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartType {
    /// `SERVICE_BOOT_START` (drivers).
    Boot,
    /// `SERVICE_SYSTEM_START` (drivers).
    System,
    /// `SERVICE_AUTO_START`.
    Auto,
    /// `SERVICE_DEMAND_START`.
    Demand,
    /// `SERVICE_DISABLED`.
    Disabled,
}

/// The service's SID type (`SERVICE_CONFIG_SERVICE_SID_INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidType {
    /// `SERVICE_SID_TYPE_NONE`.
    None,
    /// `SERVICE_SID_TYPE_UNRESTRICTED`.
    Unrestricted,
    /// `SERVICE_SID_TYPE_RESTRICTED`.
    Restricted,
}

/// What the service manager does when the service fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureActions {
    /// Seconds without failure after which the count starts again.
    pub reset_s: u32,
    /// Restart delays in milliseconds: first, second, third and later failure.
    pub restart_delays_ms: Vec<u32>,
    /// `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`: also act when the service
    /// stops itself with an error exit code (not only when it crashes).
    pub on_non_crash_failure: bool,
}

/// The configuration of a service, as far as the installer sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Display name.
    pub display_name: String,
    /// The command line the service manager runs (`lpBinaryPathName`).
    pub binary_path: String,
    /// Whether the service runs in a process of its own.
    pub own_process: bool,
    /// Start type.
    pub start: StartType,
    /// Delayed automatic start.
    pub delayed_auto_start: bool,
    /// Account (`LocalSystem` for the local system account).
    pub account: String,
    /// Description shown by the Services console.
    pub description: String,
    /// SID type.
    pub sid_type: SidType,
    /// Failure actions.
    pub failure: FailureActions,
}

/// Whether the service runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRun {
    /// `SERVICE_STOPPED`.
    Stopped,
    /// `SERVICE_RUNNING`.
    Running,
    /// Any pending or paused state (the Win32 state number).
    Other(u32),
}

/// A service that exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceFacts {
    /// Whether it runs.
    pub run: ServiceRun,
    /// Its configuration.
    pub config: ServiceConfig,
    /// Complete DACL in SDDL form, including its protection flag, for rollback.
    pub security_sddl: String,
}

/// A question to the running service, through its control pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAsk {
    /// `ctl scan-events enable`.
    ScanEventsEnable,
    /// `ctl scan-events disable`.
    ScanEventsDisable,
}

impl ServiceAsk {
    /// The `ctl` words.
    pub fn ctl_words(self) -> [&'static str; 2] {
        match self {
            ServiceAsk::ScanEventsEnable => ["scan-events", "enable"],
            ServiceAsk::ScanEventsDisable => ["scan-events", "disable"],
        }
    }
}

/// The service's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceAnswer {
    /// Whether it did what was asked.
    pub ok: bool,
    /// Its reason code when not.
    pub reason: Option<String>,
}

/// The result of asking window hosts to exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostsClosed {
    /// Windows that were asked (only the installer's own session can be asked).
    pub asked: u32,
    /// Window hosts started from the program folder still running afterwards
    /// (in any session).
    pub remaining: u32,
}

/// The result of removing a file or a tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Removed {
    /// Files and folders removed now.
    pub removed: u64,
    /// Files and folders scheduled for deletion at the next restart, by the
    /// path they have now (for a file moved aside: its path in the tombstone
    /// folder).
    pub at_reboot: Vec<PathBuf>,
    /// The tombstone folder files in use were moved into
    /// ([`SystemOps::remove_tree`]), when one was needed.
    pub tombstone: Option<PathBuf>,
    /// Files and folders that stay at their own path until the restart
    /// (they could not be moved aside); a later install refuses to run over
    /// them ([`PendingAtReboot`]).
    pub left_in_place: u64,
}

/// Win32 `ERROR_ALREADY_EXISTS`.
pub const ERROR_ALREADY_EXISTS: u32 = 183;

/// Most tombstone folders tried next to one tree
/// ([`SystemOps::remove_tree`]); beyond, files in use stay in place.
pub const MAX_TOMBSTONES: u32 = 64;

/// Largest file [`SystemOps::copy_file`] copies (it holds the whole file in
/// memory): 256 MiB, several times the largest file of the package.
pub const MAX_COPY_BYTES: u64 = 256 * 1024 * 1024;

/// The name of the `n`-th tombstone folder of the tree `tree`:
/// `<tree>.removed-<n>`, next to it.
pub fn tombstone_path(tree: &Path, n: u32) -> PathBuf {
    let mut name = tree.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
    name.push(format!(".removed-{n}"));
    tree.with_file_name(name)
}

/// The deletions and renames Windows will carry out at the next restart
/// (`PendingFileRenameOperations` and `PendingFileRenameOperations2` of
/// `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`), as far as they
/// could be read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingAtReboot {
    /// Every path named (the source of each entry and, for a rename, its
    /// target), at most [`MAX_PENDING_PATHS`].
    pub paths: Vec<PathBuf>,
    /// More paths were named than kept, or a value was larger than
    /// [`MAX_PENDING_BYTES`] and was not read: the list is incomplete.
    pub incomplete: bool,
}

/// Most paths of [`PendingAtReboot::paths`] kept.
pub const MAX_PENDING_PATHS: usize = 16_384;

/// Largest `PendingFileRenameOperations` value read (1 MiB: a few thousand
/// entries; Windows Update can leave long lists, and a longer one makes the
/// list incomplete, which the install treats as "cannot tell").
pub const MAX_PENDING_BYTES: u32 = 1024 * 1024;

/// Parses a `PendingFileRenameOperations` value (`REG_MULTI_SZ` as UTF-16
/// units): pairs of source and target, a target of `""` meaning "delete".
/// Paths carry the NT prefix `\??\` (and a target may carry a leading `!`,
/// "replace existing"); both are removed. At most `cap` paths are kept; the
/// `bool` is `true` when more were named.
pub fn parse_pending_renames(units: &[u16], cap: usize) -> (Vec<PathBuf>, bool) {
    let mut paths = Vec::new();
    let mut truncated = false;
    let mut strings = units.split(|unit| *unit == 0);
    while let Some(source) = strings.next() {
        let target = strings.next().unwrap_or(&[]);
        if source.is_empty() && target.is_empty() {
            // The terminating empty string(s) of the multi-string.
            continue;
        }
        for (index, units) in [source, target].into_iter().enumerate() {
            if units.is_empty() {
                continue;
            }
            let text = String::from_utf16_lossy(units);
            let text = if index == 1 { text.strip_prefix('!').unwrap_or(&text).to_string() } else { text };
            let text = text.strip_prefix(r"\??\").unwrap_or(&text).to_string();
            if paths.len() < cap {
                paths.push(PathBuf::from(text));
            } else {
                truncated = true;
            }
        }
    }
    (paths, truncated)
}

/// Whether `path` is `dir` or lies below it (letter case ignored, `/` and
/// `\` alike, no file-system access).
pub fn is_at_or_below(path: &Path, dir: &Path) -> bool {
    let normal = |p: &Path| p.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    let (path, dir) = (normal(path), normal(dir));
    path == dir || (path.starts_with(&dir) && path.as_bytes().get(dir.len()) == Some(&b'\\'))
}

/// The result of the filtering-platform purge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WfpPurged {
    /// Filters deleted.
    pub filters: u32,
    /// Sublayers deleted (0 or 1).
    pub sublayers: u32,
    /// Providers deleted (0 or 1).
    pub providers: u32,
}

/// Questions with no effect on the computer.
pub trait SystemRead {
    /// Elevated logon task and both legacy Run values, for rollback.
    fn startup(&self) -> OpsResult<crate::startup::State>;
    /// Whether this process runs with an elevated administrator token.
    fn is_elevated(&self) -> OpsResult<bool>;
    /// The known folders.
    fn folders(&self) -> OpsResult<Folders>;
    /// The full path of the running installer.
    fn own_exe(&self) -> OpsResult<PathBuf>;
    /// Milliseconds since 1970-01-01 UTC (for the setup log).
    fn now_utc_ms(&self) -> i64;
    /// What is at `path` and who owns it.
    fn dir_facts(&self, path: &Path) -> OpsResult<DirFacts>;
    /// Every file below `dir` (not following links), at most `cap` + 1
    /// entries; a link inside the tree is an error.
    fn list_tree(&self, dir: &Path, cap: usize) -> OpsResult<Vec<FileEntry>>;
    /// A whole file of at most `cap` bytes (a longer one is an error).
    fn read_file(&self, path: &Path, cap: u64) -> OpsResult<Vec<u8>>;
    /// Size and SHA-256 of a file.
    fn hash_file(&self, path: &Path) -> OpsResult<FileDigest>;
    /// The service `name`, or `None` when it does not exist.
    fn query_service(&self, name: &str) -> OpsResult<Option<ServiceFacts>>;
    /// Whether `HKLM\key` exists.
    fn reg_key_exists(&self, key: &str) -> OpsResult<bool>;
    /// The value `name` of `HKLM\key`, or `None`.
    fn reg_value(&self, key: &str, name: &str) -> OpsResult<Option<RegValue>>;
    /// Window hosts (`radar13.exe`) started from `install_dir` and running
    /// in any session.
    fn window_hosts_running(&self, install_dir: &Path) -> OpsResult<u32>;
    /// Modules of this process loaded from outside the system folders
    /// (System32 and WinSxS), other than the program itself; file names only.
    fn modules_outside_system(&self) -> OpsResult<Vec<String>>;
    /// The deletions and renames scheduled for the next restart.
    fn pending_at_reboot(&self) -> OpsResult<PendingAtReboot>;
    /// Entries below the folder `dir` (not `dir` itself) that a user may
    /// control: links, and files or folders not owned by `SYSTEM` or
    /// `BUILTIN\Administrators`. Walks without following links, at most
    /// `cap` entries in all (more is an error); at most `cap` are returned.
    fn untrusted_below(&self, dir: &Path, cap: usize) -> OpsResult<Vec<PathBuf>>;
    /// The image of the process of the running service `name`; `None` when
    /// it does not run.
    fn service_image(&self, name: &str) -> OpsResult<Option<PathBuf>>;
}

/// [`SystemRead`] plus every change the installer makes.
pub trait SystemOps: SystemRead {
    /// Applies the elevated task first, then the legacy Run values.
    /// The executor restores the complete snapshot after a partial failure.
    fn set_startup(&self, state: &crate::startup::State) -> OpsResult<()>;
    /// Creates `path` with the security descriptor `sddl`, or, when it is
    /// already a folder owned by the system or the administrators, applies
    /// the owner and the protected DACL of `sddl` to it. A link, a file or
    /// a folder of another owner is refused.
    fn secure_dir(&self, path: &Path, sddl: &str) -> OpsResult<()>;
    /// Creates a plain folder (inheriting its parent's access rules); an
    /// existing folder is refused.
    fn create_dir(&self, path: &Path) -> OpsResult<()>;
    /// Copies a file whose content is exactly `expected` (size and SHA-256);
    /// the parent folder must exist and the target must not. The source is
    /// read whole, without following a link (a link is refused), and checked
    /// *before* anything is written; the target is written from what was
    /// checked. So a source replaced between the check of the facts and the
    /// copy is never copied, not even in part. At most [`MAX_COPY_BYTES`].
    fn copy_file(&self, from: &Path, to: &Path, expected: &FileDigest) -> OpsResult<()>;
    /// Renames a file or folder on the same volume; an existing target is
    /// refused (`MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`).
    fn rename(&self, from: &Path, to: &Path) -> OpsResult<()>;
    /// Removes a tree bottom-up without following links. What is in use:
    ///
    /// 1. every file that cannot be deleted is moved into a new tombstone
    ///    folder next to the tree, `<tree name>.removed-<n>` (the first `n`
    ///    from 1 up to [`MAX_TOMBSTONES`] that does not exist, created with
    ///    the program folder's descriptor), as `<i>-<file name>`;
    /// 2. the folders of the tree are then removed;
    /// 3. the moved files and then the tombstone folder are scheduled for
    ///    deletion at the next restart.
    ///
    /// So the tree's own paths are free at once, and a reinstall before the
    /// restart is not undone by it. A file that cannot be moved either, and
    /// the folders above it, are scheduled at their own paths
    /// ([`Removed::left_in_place`]).
    fn remove_tree(&self, path: &Path) -> OpsResult<Removed>;
    /// Gives the administrators full control of every object below `path`
    /// (owner and DACL reset), so that [`SystemOps::remove_tree`] can
    /// remove data the service owns.
    fn take_tree(&self, path: &Path) -> OpsResult<()>;
    /// Removes one file; in use = scheduled at restart.
    fn remove_file(&self, path: &Path) -> OpsResult<Removed>;
    /// Appends `text` to the log file `path`; a file of `cap` bytes or more
    /// is first renamed to `<path>.1`, replacing an older one.
    fn append_log(&self, path: &Path, text: &str, cap: u64) -> OpsResult<()>;
    /// Creates the service with the whole configuration; on a failure after
    /// the creation the new service is deleted again.
    fn create_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()>;
    /// Changes an existing service to the whole configuration.
    fn update_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()>;
    /// Replaces the service DACL and verifies the complete descriptor by
    /// readback. The executor restores the previous snapshot after failure.
    fn set_service_security(&self, name: &str, sddl: &str) -> OpsResult<()>;
    /// Starts the service and waits until it runs.
    fn start_service(&self, name: &str, timeout_ms: u32) -> OpsResult<()>;
    /// Stops the service and waits until it stopped.
    fn stop_service(&self, name: &str, timeout_ms: u32) -> OpsResult<()>;
    /// Deletes the service (it disappears once it has stopped and every
    /// handle to it is closed).
    fn delete_service(&self, name: &str) -> OpsResult<()>;
    /// Waits until a pipe of that name accepts connections.
    fn wait_pipe(&self, pipe: &str, timeout_ms: u32) -> OpsResult<()>;
    /// Asks the running service, through its control pipe, using the
    /// installed `service_exe`'s own `ctl` client.
    fn ask_service(&self, service_exe: &Path, ask: ServiceAsk, timeout_ms: u32) -> OpsResult<ServiceAnswer>;
    /// Sets `HKLM\key\name`, creating the key.
    fn set_reg_value(&self, key: &str, name: &str, value: &RegValue) -> OpsResult<()>;
    /// Deletes `HKLM\key\name`; absent is success.
    fn delete_reg_value(&self, key: &str, name: &str) -> OpsResult<()>;
    /// Deletes the key `HKLM\key` (without subkeys); absent is success.
    fn delete_reg_key(&self, key: &str) -> OpsResult<()>;
    /// Asks the window hosts started from `install_dir` to exit and waits
    /// up to `timeout_ms` for them.
    fn close_window_hosts(&self, install_dir: &Path, timeout_ms: u32) -> OpsResult<HostsClosed>;
    /// Deletes every filtering-platform filter, the sublayer and the
    /// provider of the installed service's provider key (own objects only).
    fn purge_wfp(&self) -> OpsResult<WfpPurged>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn multi(strings: &[&str]) -> Vec<u16> {
        let mut units = Vec::new();
        for text in strings {
            units.extend(text.encode_utf16());
            units.push(0);
        }
        units.push(0);
        units
    }

    #[test]
    fn pending_renames_name_sources_and_targets_without_the_nt_prefix() {
        let value = multi(&[
            r"\??\C:\Program Files\RADAR-13\radar13.exe",
            "",
            r"\??\C:\Windows\Temp\a.tmp",
            r"!\??\C:\Windows\System32\b.dll",
        ]);
        let (paths, truncated) = parse_pending_renames(&value, 16);
        assert_eq!(
            paths,
            [
                PathBuf::from(r"C:\Program Files\RADAR-13\radar13.exe"),
                PathBuf::from(r"C:\Windows\Temp\a.tmp"),
                PathBuf::from(r"C:\Windows\System32\b.dll"),
            ]
        );
        assert!(!truncated);
        // At the cap: the first `cap` paths, and the list says it is incomplete.
        let (paths, truncated) = parse_pending_renames(&value, 2);
        assert_eq!(paths.len(), 2);
        assert!(truncated);
        assert_eq!(parse_pending_renames(&[], 16), (Vec::new(), false));
        assert_eq!(parse_pending_renames(&[0, 0], 16), (Vec::new(), false));
    }

    #[test]
    fn at_or_below_ignores_case_and_needs_a_whole_name() {
        let dir = Path::new(r"C:\Program Files\RADAR-13");
        assert!(is_at_or_below(Path::new(r"c:\program files\radar-13"), dir));
        assert!(is_at_or_below(Path::new(r"C:\PROGRAM FILES\RADAR-13\ui\index.html"), dir));
        assert!(!is_at_or_below(Path::new(r"C:\Program Files\RADAR-13.removed-1\1-radar13.exe"), dir));
        assert!(!is_at_or_below(Path::new(r"C:\Program Files"), dir));
    }

    #[test]
    fn a_tombstone_is_a_sibling_of_its_tree() {
        assert_eq!(
            tombstone_path(Path::new(r"C:\Program Files\RADAR-13"), 3),
            PathBuf::from(r"C:\Program Files\RADAR-13.removed-3")
        );
        assert_eq!(
            tombstone_path(Path::new(r"C:\Program Files\RADAR-13.previous"), 1),
            PathBuf::from(r"C:\Program Files\RADAR-13.previous.removed-1")
        );
    }
}
