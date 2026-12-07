//! `WindowsOps`: [`SystemRead`] and [`SystemOps`] with the Windows API, and
//! [`harden_process`], the first call of `main`.
//!
//! # How each operation is carried out
//!
//! | operation | Windows API |
//! |---|---|
//! | elevation | `OpenProcessToken` + `GetTokenInformation(TokenElevation)` |
//! | known folders | `SHGetKnownFolderPath` with `KF_FLAG_DONT_VERIFY \| KF_FLAG_NO_ALIAS` (Program Files of the 64-bit view) |
//! | folder facts | `symlink_metadata` (a reparse point is a link), owner by `GetNamedSecurityInfoW` |
//! | trees | `FindFirstFileW` enumeration through `std::fs::read_dir`; entry metadata never follows a link |
//! | secure a folder | `CreateDirectoryW` with the SDDL, or `SetSecurityInfo` through a pinned non-reparse directory handle opened with restore access (owner + protected DACL) |
//! | copy | the source opened with `FILE_FLAG_OPEN_REPARSE_POINT` (a link is refused), read whole (at most `MAX_COPY_BYTES`), size and SHA-256 compared with the checked digest, then the data stream only (no alternate streams such as the download mark) written from that buffer into a new file (`CREATE_NEW`), flushed |
//! | rename | `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`, never `MOVEFILE_REPLACE_EXISTING` |
//! | remove | `DeleteFileW` / `RemoveDirectoryW` bottom-up; a link is removed itself; a file in use (access denied, sharing violation) is renamed into a new tombstone folder `<tree>.removed-<n>` next to the tree (`CreateDirectoryW` with the program folder's descriptor), then the tombstone's files and the tombstone are scheduled with `MoveFileExW(.., NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`; only what cannot be renamed is scheduled at its own path |
//! | restart list | `PendingFileRenameOperations` and `...2` of `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager`, read only (at most `MAX_PENDING_BYTES` each) |
//! | owners below a folder | `FindFirstFileW` walk without following links, `GetNamedSecurityInfoW` per entry |
//! | running service image | `QueryServiceStatusEx(SC_STATUS_PROCESS_INFO)` + `QueryFullProcessImageNameW` |
//! | take a tree | `SeTakeOwnership`/`SeRestore`/`SeBackup` enabled, `TreeResetNamedSecurityInfoW` with the data root's descriptor |
//! | service | service control manager: `CreateServiceW`, `ChangeServiceConfigW`, `ChangeServiceConfig2W` (description, delayed start, SID type, failure actions and their flag), `StartServiceW`, `ControlService(STOP)`, `DeleteService`, polling `QueryServiceStatus` every 200 ms. A stop waits while the service is in a pending state (it cannot take a stop then) and sends the stop once it runs, until stopped or the time limit |
//! | pipe | `WaitNamedPipeW` until the pipe exists and has a free instance (it does not connect) |
//! | ask the service | the installed `radar13-service.exe ctl --pipe \\.\pipe\radar13-v1 scan-events ...` without a window; its JSON line is the answer |
//! | registry | `HKEY_LOCAL_MACHINE`, `KEY_WOW64_64KEY` on every open |
//! | window hosts | Toolhelp process list + `QueryFullProcessImageNameW`; exit request = the registered message [`layout::WINDOW_EXIT_MESSAGE`] posted to main windows of those processes |
//! | own modules | Toolhelp module list of this process |
//! | filtering-platform purge | `r13_wfp::purge(WfpMode::Installed)`: one engine session of its own, one transaction; only objects of the installed provider key, read back before each delete ([`wfp_purged_of`]) |
//!
//! Every list built from what the computer returns has a cap ([`MAX_TREE_DEPTH`],
//! [`MAX_PROCESSES`], [`MAX_WINDOWS`], [`MAX_MODULES`], [`MAX_AT_REBOOT_LISTED`],
//! [`MAX_SERVICE_CONFIG_BYTES`], [`MAX_REG_VALUE_BYTES`], [`MAX_CTL_OUTPUT`],
//! [`MAX_FAILURE_ACTIONS`]).
//!
//! # Trust assumptions
//!
//! * `secure_dir` re-applies a descriptor only to a folder that is not a
//!   link and is owned by SYSTEM or Administrators: a user cannot have
//!   created it, and a user cannot replace it, because its parent
//!   (`%ProgramData%\RADAR-13` or `%ProgramData%` itself) does not let users
//!   delete a folder they do not own.
//! * `take_tree` refuses a link and a folder of another owner for the same
//!   reason; below the data root only the service (SYSTEM) writes.

use std::ffi::{OsStr, OsString, c_void};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND, ERROR_NOT_ALL_ASSIGNED, ERROR_SEM_TIMEOUT,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
    ERROR_SERVICE_NOT_ACTIVE, ERROR_SUCCESS, GetLastError, HANDLE, HLOCAL, HWND, LPARAM, LUID, LocalFree, WIN32_ERROR,
    WPARAM,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, GetSecurityInfo, ProgressInvokeNever, SDDL_REVISION_1, SE_FILE_OBJECT, SE_SERVICE,
    SetSecurityInfo, TreeResetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, IsWellKnownSid, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
    SECURITY_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
    UNPROTECTED_DACL_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, DeleteFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    MoveFileExW, RemoveDirectoryW, SetFileAttributesW, SetSearchPathMode,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W, Process32FirstW,
    Process32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories, SetDllDirectoryW};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatus, QueryServiceStatusEx, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_BOOT_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONFIG_SERVICE_SID_INFO,
    SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START, SERVICE_DESCRIPTIONW,
    SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG, SERVICE_FAILURE_ACTIONSW,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_SID_INFO, SERVICE_START, SERVICE_START_TYPE,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_SYSTEM_START, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramData, FOLDERID_ProgramFiles, KF_FLAG_DONT_VERIFY, KF_FLAG_NO_ALIAS,
    SHGetKnownFolderPath,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetWindowThreadProcessId, PostMessageW, RegisterWindowMessageW,
};
use windows::core::{GUID, HRESULT, PCWSTR, PWSTR, w};

use crate::layout::{self, ROOT_SDDL};
use crate::ops::{
    DirFacts, FailureActions, FileDigest, FileEntry, Folders, HostsClosed, MAX_PENDING_BYTES, MAX_PENDING_PATHS,
    OpsError, OpsResult, Owner, PathKind, PendingAtReboot, RegValue, Removed, ServiceAnswer, ServiceAsk, ServiceConfig,
    ServiceFacts, ServiceRun, SidType, StartType, SystemOps, SystemRead, WfpPurged, parse_pending_renames,
};
use crate::plan::SERVICE_PIPE;

/// Deepest folder nesting walked by tree operations.
pub const MAX_TREE_DEPTH: usize = 64;
/// Largest service configuration block read.
pub const MAX_SERVICE_CONFIG_BYTES: u32 = 64 * 1024;
/// Largest registry value read.
pub const MAX_REG_VALUE_BYTES: u32 = 64 * 1024;
/// Most processes looked at in one process list.
pub const MAX_PROCESSES: usize = 65_536;
/// Most top-level windows of the window host's class looked at.
pub const MAX_WINDOWS: usize = 1_024;
/// Most modules of this process looked at.
pub const MAX_MODULES: usize = 4_096;
/// Most paths listed in one [`Removed::at_reboot`] (all are scheduled).
pub const MAX_AT_REBOOT_LISTED: usize = 1_024;
/// Most output bytes read from `radar13-service.exe ctl`.
pub const MAX_CTL_OUTPUT: u64 = 64 * 1024;
/// Most failure actions read from a service.
pub const MAX_FAILURE_ACTIONS: u32 = 16;

/// `BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE` (`SetSearchPathMode`).
const BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE: u32 = 0x0000_0001;
/// `BASE_SEARCH_PATH_PERMANENT` (`SetSearchPathMode`).
const BASE_SEARCH_PATH_PERMANENT: u32 = 0x0000_8000;
/// `SERVICE_SID_TYPE_RESTRICTED`.
const SID_TYPE_RESTRICTED: u32 = 3;
/// `SERVICE_WIN32_SHARE_PROCESS`.
const SERVICE_WIN32_SHARE_PROCESS: ENUM_SERVICE_TYPE = ENUM_SERVICE_TYPE(0x20);
/// Standard `DELETE` access right.
const DELETE_ACCESS: u32 = 0x0001_0000;
/// `ERROR_SERVICE_CANNOT_ACCEPT_CTRL`.
const ERROR_SERVICE_CANNOT_ACCEPT_CTRL: u32 = 1061;
/// Polling interval of service state waits.
const POLL: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------- helpers

/// A NUL-terminated UTF-16 string.
struct Wide(Vec<u16>);

impl Wide {
    fn pcwstr(&self) -> PCWSTR {
        PCWSTR(self.0.as_ptr())
    }
}

fn wide_os(text: &OsStr, what: &str) -> OpsResult<Wide> {
    let mut units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(OpsError::Invalid(format!("{what} contains a NUL character")));
    }
    units.push(0);
    Ok(Wide(units))
}

fn wide_str(text: &str) -> OpsResult<Wide> {
    wide_os(OsStr::new(text), text)
}

fn absolute(path: &Path) -> OpsResult<()> {
    if path.is_absolute() { Ok(()) } else { Err(OpsError::Invalid(format!("relative path {}", path.display()))) }
}

fn wide_path(path: &Path) -> OpsResult<Wide> {
    absolute(path)?;
    wide_os(path.as_os_str(), &path.display().to_string())
}

/// The Win32 error code inside an `HRESULT` (`HRESULT_FROM_WIN32`), or the
/// whole value.
fn win32_code(code: HRESULT) -> u32 {
    let value = code.0.cast_unsigned();
    if value & 0xFFFF_0000 == 0x8007_0000 { value & 0xFFFF } else { value }
}

fn api_error(api: &'static str, what: impl Into<String>, error: &windows::core::Error) -> OpsError {
    OpsError::Os { api, code: win32_code(error.code()), what: what.into() }
}

fn status_error(api: &'static str, what: impl Into<String>, status: WIN32_ERROR) -> OpsError {
    OpsError::Os { api, code: status.0, what: what.into() }
}

fn io_error(api: &'static str, what: &Path, error: &std::io::Error) -> OpsError {
    OpsError::Os {
        api,
        code: error.raw_os_error().map_or(0, i32::cast_unsigned),
        what: format!("{} ({error})", what.display()),
    }
}

fn last_error() -> WIN32_ERROR {
    // SAFETY: reads the calling thread's last-error value; no pointers.
    unsafe { GetLastError() }
}

fn size_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX)
}

/// Text of a NUL-terminated UTF-16 array (stops at the first NUL).
fn array_text(units: &[u16]) -> String {
    let end = units.iter().position(|unit| *unit == 0).unwrap_or(units.len());
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
}

/// Text of a registry string value (UTF-16LE bytes, trailing NULs removed).
fn reg_text(bytes: &[u8]) -> String {
    let (pairs, _odd) = bytes.as_chunks::<2>();
    let mut units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    String::from_utf16_lossy(&units)
}

/// Bytes of a registry string value, NUL included.
fn reg_bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

/// Text of a `PWSTR` that may be null.
///
/// # Safety
///
/// A non-null `text` points to a NUL-terminated UTF-16 string that stays
/// valid during the call.
unsafe fn pwstr_text(text: PWSTR) -> String {
    if text.is_null() {
        return String::new();
    }
    // SAFETY: non-null and NUL-terminated, as the caller guarantees.
    String::from_utf16_lossy(unsafe { text.as_wide() })
}

/// Lower-case path text without a trailing separator, for comparisons.
fn path_key(path: &Path) -> String {
    path.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

/// Whether `path` is `dir` or below it (without letter case).
fn is_within(path: &Path, dir: &Path) -> bool {
    let (path, dir) = (path_key(path), path_key(dir));
    path == dir || (path.starts_with(&dir) && path.as_bytes().get(dir.len()) == Some(&b'\\'))
}

fn is_reparse(meta: &Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by the API and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned open by the service manager and is closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: the key was opened by RegOpenKeyExW/RegCreateKeyExW and is closed once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

/// A security descriptor allocated by the system with `LocalAlloc`.
struct LocalDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            // SAFETY: the memory was allocated by the API with LocalAlloc and is freed once.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

impl LocalDescriptor {
    fn from_sddl(sddl: &str) -> OpsResult<LocalDescriptor> {
        let text = wide_str(sddl)?;
        let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
        // SAFETY: `text` is NUL-terminated and outlives the call; `descriptor` is a valid out pointer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.pcwstr(), SDDL_REVISION_1, &mut descriptor, None)
        }
        .map_err(|error| api_error("ConvertStringSecurityDescriptorToSecurityDescriptorW", sddl, &error))?;
        Ok(LocalDescriptor(descriptor))
    }

    /// The owner and the DACL; both point into the descriptor.
    fn owner_and_dacl(&self) -> OpsResult<(PSID, *const ACL)> {
        let mut owner = PSID(std::ptr::null_mut());
        let mut defaulted = windows::core::BOOL(0);
        // SAFETY: the descriptor is valid while `self` lives; out pointers are valid.
        unsafe { GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted) }
            .map_err(|error| api_error("GetSecurityDescriptorOwner", "descriptor", &error))?;
        let mut present = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        // SAFETY: as above.
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|error| api_error("GetSecurityDescriptorDacl", "descriptor", &error))?;
        if owner.0.is_null() || !present.as_bool() || dacl.is_null() {
            return Err(OpsError::Invalid("the descriptor has no owner or no DACL".to_string()));
        }
        Ok((owner, dacl.cast_const()))
    }
}

fn system_dir() -> OpsResult<PathBuf> {
    let mut buffer = [0u16; 520];
    // SAFETY: the buffer is writable for its whole length.
    let length = usize::try_from(unsafe { GetSystemDirectoryW(Some(&mut buffer)) }).unwrap_or(0);
    match buffer.get(..length) {
        Some(units) if length > 0 => Ok(PathBuf::from(OsString::from_wide(units))),
        _ => Err(status_error("GetSystemDirectoryW", "System32", last_error())),
    }
}

fn windows_dir() -> OpsResult<PathBuf> {
    let mut buffer = [0u16; 520];
    // SAFETY: the buffer is writable for its whole length.
    let length = usize::try_from(unsafe { GetSystemWindowsDirectoryW(Some(&mut buffer)) }).unwrap_or(0);
    match buffer.get(..length) {
        Some(units) if length > 0 => Ok(PathBuf::from(OsString::from_wide(units))),
        _ => Err(status_error("GetSystemWindowsDirectoryW", "Windows", last_error())),
    }
}

fn known_folder(id: &GUID, what: &str) -> OpsResult<PathBuf> {
    // SAFETY: `id` points to a GUID; no token (the current user's view, which
    // for these machine-wide folders is the same for everyone). The path is
    // neither created nor checked (`KF_FLAG_DONT_VERIFY`) and never an alias
    // (`KF_FLAG_NO_ALIAS`); `facts::gather` checks where it points.
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY | KF_FLAG_NO_ALIAS, None) }
        .map_err(|error| api_error("SHGetKnownFolderPath", what, &error))?;
    // SAFETY: on success `raw` is a NUL-terminated string.
    let units = unsafe { raw.as_wide() }.to_vec();
    // SAFETY: the string was allocated by SHGetKnownFolderPath with CoTaskMemAlloc and is freed once.
    unsafe { CoTaskMemFree(Some(raw.0.cast_const().cast::<c_void>())) };
    Ok(PathBuf::from(OsString::from_wide(&units)))
}

fn owner_of(path: &Path) -> OpsResult<Owner> {
    let name = wide_path(path)?;
    let mut owner = PSID(std::ptr::null_mut());
    let mut descriptor = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: `name` is NUL-terminated; the out pointers are valid; the
    // descriptor is freed by `LocalDescriptor`.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.pcwstr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            &mut descriptor,
        )
    };
    let descriptor = LocalDescriptor(descriptor);
    if status != ERROR_SUCCESS {
        return Err(status_error("GetNamedSecurityInfoW", path.display().to_string(), status));
    }
    if owner.0.is_null() {
        return Ok(Owner::Other);
    }
    // SAFETY: `owner` points into the descriptor, which lives until the end of this function.
    let system = unsafe { IsWellKnownSid(owner, WinLocalSystemSid) }.as_bool();
    // SAFETY: as above.
    let administrators = unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) }.as_bool();
    drop(descriptor);
    Ok(if system {
        Owner::System
    } else if administrators {
        Owner::Administrators
    } else {
        Owner::Other
    })
}

fn open_scm(access: u32) -> OpsResult<ScHandle> {
    // SAFETY: null machine and database names select the local active database.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(ScHandle)
        .map_err(|error| api_error("OpenSCManagerW", "local service control manager", &error))
}

fn open_service(scm: &ScHandle, name: &str, access: u32) -> OpsResult<ScHandle> {
    let wide = wide_str(name)?;
    // SAFETY: `scm` is open; `wide` is NUL-terminated and outlives the call.
    unsafe { OpenServiceW(scm.0, wide.pcwstr(), access) }
        .map(ScHandle)
        .map_err(|error| api_error("OpenServiceW", name, &error))
}

/// Converts through Windows rather than comparing source SDDL spellings:
/// numeric access masks and named rights have the same canonical output.
fn dacl_sddl(descriptor: PSECURITY_DESCRIPTOR) -> OpsResult<String> {
    let mut text = PWSTR::null();
    // SAFETY: descriptor is valid and text is an initialized out pointer.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(|error| api_error("ConvertSecurityDescriptorToStringSecurityDescriptorW", "service DACL", &error))?;
    // SAFETY: Windows returns a NUL-terminated LocalAlloc string.
    let result = unsafe { pwstr_text(text) };
    // SAFETY: the string was allocated by Windows and is freed exactly once.
    let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    Ok(result)
}

fn service_security(handle: &ScHandle, name: &str) -> OpsResult<String> {
    let mut raw = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    // SAFETY: handle is an open service with READ_CONTROL; raw is a valid
    // out pointer. The returned allocation is owned by LocalDescriptor.
    let code = unsafe {
        GetSecurityInfo(
            HANDLE(handle.0.0),
            SE_SERVICE,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut raw),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(status_error("GetSecurityInfo(service)", name, code));
    }
    let descriptor = LocalDescriptor(raw);
    dacl_sddl(descriptor.0)
}

fn replace_service_security(handle: &ScHandle, name: &str, sddl: &str) -> OpsResult<()> {
    let descriptor = LocalDescriptor::from_sddl(sddl)?;
    let expected = dacl_sddl(descriptor.0)?;
    let mut present = windows::core::BOOL(0);
    let mut defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: descriptor lives through SetSecurityInfo; out pointers are valid.
    unsafe { GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) }
        .map_err(|error| api_error("GetSecurityDescriptorDacl", name, &error))?;
    if !present.as_bool() {
        return Err(OpsError::Invalid(format!("service {name}: missing DACL")));
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: descriptor and out pointers are valid.
    unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) }
        .map_err(|error| api_error("GetSecurityDescriptorControl", name, &error))?;
    let protection =
        if control & 0x1000 != 0 { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
    // SAFETY: handle has WRITE_DAC; dacl points into the live descriptor
    // (or is null for a previous NULL DACL being restored). No ACE merging.
    let code = unsafe {
        SetSecurityInfo(
            HANDLE(handle.0.0),
            SE_SERVICE,
            DACL_SECURITY_INFORMATION | protection,
            None,
            None,
            Some(dacl.cast_const()),
            None,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(status_error("SetSecurityInfo(service)", name, code));
    }
    if service_security(handle, name)? != expected {
        return Err(OpsError::Refused(format!("service {name}: security readback differs")));
    }
    Ok(())
}

fn service_status(handle: &ScHandle, name: &str) -> OpsResult<SERVICE_STATUS> {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `handle` is open with SERVICE_QUERY_STATUS; `status` is a valid out pointer.
    unsafe { QueryServiceStatus(handle.0, &mut status) }
        .map_err(|error| api_error("QueryServiceStatus", name, &error))?;
    Ok(status)
}

fn run_of(state: SERVICE_STATUS_CURRENT_STATE) -> ServiceRun {
    if state == SERVICE_RUNNING {
        ServiceRun::Running
    } else if state == SERVICE_STOPPED {
        ServiceRun::Stopped
    } else {
        ServiceRun::Other(state.0)
    }
}

/// An 8-byte aligned buffer of at least `bytes` bytes.
fn aligned(bytes: u32) -> Vec<u64> {
    vec![0u64; usize::try_from(bytes).unwrap_or(0).div_ceil(8).max(1)]
}

/// A `T` at the start of `buffer`, when the buffer is large enough.
fn view<T>(buffer: &[u64]) -> Option<&T> {
    let fits = buffer.len().saturating_mul(8) >= std::mem::size_of::<T>() && std::mem::align_of::<T>() <= 8;
    // SAFETY: the buffer is 8-byte aligned, large enough for a `T`, and was
    // filled by the API that defines `T`; `T` is plain data.
    fits.then(|| unsafe { &*buffer.as_ptr().cast::<T>() })
}

fn query_config2(handle: &ScHandle, level: SERVICE_CONFIG, name: &str) -> OpsResult<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: a size query without a buffer; `needed` is a valid out pointer.
    let _ = unsafe { QueryServiceConfig2W(handle.0, level, None, &mut needed) };
    if needed == 0 || needed > MAX_SERVICE_CONFIG_BYTES {
        return Err(OpsError::Invalid(format!("service {name}: configuration block of {needed} bytes")));
    }
    let mut buffer = aligned(needed);
    let length = buffer.len().saturating_mul(8);
    // SAFETY: the byte view covers exactly the vector's memory.
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), length) };
    // SAFETY: `bytes` is writable for its length; `needed` is a valid out pointer.
    unsafe { QueryServiceConfig2W(handle.0, level, Some(bytes), &mut needed) }
        .map_err(|error| api_error("QueryServiceConfig2W", name, &error))?;
    Ok(buffer)
}

fn read_config(handle: &ScHandle, name: &str) -> OpsResult<ServiceConfig> {
    let mut needed = 0u32;
    // SAFETY: a size query without a buffer.
    let _ = unsafe { QueryServiceConfigW(handle.0, None, 0, &mut needed) };
    if needed == 0 || needed > MAX_SERVICE_CONFIG_BYTES {
        return Err(OpsError::Invalid(format!("service {name}: configuration of {needed} bytes")));
    }
    let mut buffer = aligned(needed);
    let size = u32::try_from(buffer.len().saturating_mul(8)).unwrap_or(needed);
    // SAFETY: the buffer is 8-byte aligned and `size` bytes long.
    unsafe {
        QueryServiceConfigW(handle.0, Some(buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()), size, &mut needed)
    }
    .map_err(|error| api_error("QueryServiceConfigW", name, &error))?;
    let raw = view::<QUERY_SERVICE_CONFIGW>(&buffer)
        .ok_or_else(|| OpsError::Invalid(format!("service {name}: short configuration")))?;
    // SAFETY: the string pointers point into `buffer`, which is alive.
    let (binary_path, account, display_name) = unsafe {
        (pwstr_text(raw.lpBinaryPathName), pwstr_text(raw.lpServiceStartName), pwstr_text(raw.lpDisplayName))
    };
    let start = match raw.dwStartType {
        SERVICE_AUTO_START => StartType::Auto,
        SERVICE_DEMAND_START => StartType::Demand,
        SERVICE_DISABLED => StartType::Disabled,
        SERVICE_BOOT_START => StartType::Boot,
        SERVICE_SYSTEM_START => StartType::System,
        _ => StartType::Demand,
    };
    let own_process = raw.dwServiceType.0 & SERVICE_WIN32_OWN_PROCESS.0 != 0;
    let description = query_config2(handle, SERVICE_CONFIG_DESCRIPTION, name)?;
    let description = view::<SERVICE_DESCRIPTIONW>(&description)
        // SAFETY: the string points into the configuration buffer, alive here.
        .map(|info| unsafe { pwstr_text(info.lpDescription) })
        .unwrap_or_default();
    let delayed = query_config2(handle, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, name)?;
    let delayed_auto_start =
        view::<SERVICE_DELAYED_AUTO_START_INFO>(&delayed).is_some_and(|info| info.fDelayedAutostart.as_bool());
    let sid = query_config2(handle, SERVICE_CONFIG_SERVICE_SID_INFO, name)?;
    let sid_type = match view::<SERVICE_SID_INFO>(&sid).map(|info| info.dwServiceSidType) {
        Some(1) => SidType::Unrestricted,
        Some(SID_TYPE_RESTRICTED) => SidType::Restricted,
        _ => SidType::None,
    };
    let failure = query_config2(handle, SERVICE_CONFIG_FAILURE_ACTIONS, name)?;
    let mut restart_delays_ms = Vec::new();
    let mut reset_s = 0;
    if let Some(info) = view::<SERVICE_FAILURE_ACTIONSW>(&failure) {
        reset_s = info.dwResetPeriod;
        if !info.lpsaActions.is_null() && info.cActions <= MAX_FAILURE_ACTIONS {
            // SAFETY: `cActions` entries follow in the configuration buffer, which is alive.
            let actions =
                unsafe { std::slice::from_raw_parts(info.lpsaActions, usize::try_from(info.cActions).unwrap_or(0)) };
            restart_delays_ms = actions
                .iter()
                .take_while(|action| action.Type == SC_ACTION_RESTART)
                .map(|action| action.Delay)
                .collect();
        }
    }
    let flag = query_config2(handle, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, name)?;
    let on_non_crash_failure = view::<SERVICE_FAILURE_ACTIONS_FLAG>(&flag)
        .is_some_and(|info| info.fFailureActionsOnNonCrashFailures.as_bool());
    Ok(ServiceConfig {
        display_name,
        binary_path,
        own_process,
        start,
        delayed_auto_start,
        account,
        description,
        sid_type,
        failure: FailureActions { reset_s, restart_delays_ms, on_non_crash_failure },
    })
}

fn start_type(start: StartType) -> SERVICE_START_TYPE {
    match start {
        StartType::Auto => SERVICE_AUTO_START,
        StartType::Demand => SERVICE_DEMAND_START,
        StartType::Disabled => SERVICE_DISABLED,
        StartType::Boot => SERVICE_BOOT_START,
        StartType::System => SERVICE_SYSTEM_START,
    }
}

fn service_type(config: &ServiceConfig) -> ENUM_SERVICE_TYPE {
    if config.own_process { SERVICE_WIN32_OWN_PROCESS } else { SERVICE_WIN32_SHARE_PROCESS }
}

fn is_local_system(account: &str) -> bool {
    account.eq_ignore_ascii_case("LocalSystem") || account.eq_ignore_ascii_case(r".\LocalSystem")
}

fn change_config2<T>(handle: &ScHandle, level: SERVICE_CONFIG, info: &T, name: &str) -> OpsResult<()> {
    // SAFETY: `info` is the structure the level defines and lives across the call.
    unsafe { ChangeServiceConfig2W(handle.0, level, Some(std::ptr::from_ref(info).cast::<c_void>())) }
        .map_err(|error| api_error("ChangeServiceConfig2W", format!("{name} level {}", level.0), &error))
}

/// Description, delayed start, SID type, failure actions and their flag.
/// The handle needs `SERVICE_CHANGE_CONFIG` and `SERVICE_START` (restart
/// actions).
fn apply_config2(handle: &ScHandle, name: &str, config: &ServiceConfig) -> OpsResult<()> {
    let mut description = wide_str(&config.description)?;
    let info = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(description.0.as_mut_ptr()) };
    change_config2(handle, SERVICE_CONFIG_DESCRIPTION, &info, name)?;
    let delayed = SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: config.delayed_auto_start.into() };
    change_config2(handle, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, &delayed, name)?;
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: match config.sid_type {
            SidType::None => 0,
            SidType::Unrestricted => 1,
            SidType::Restricted => SID_TYPE_RESTRICTED,
        },
    };
    change_config2(handle, SERVICE_CONFIG_SERVICE_SID_INFO, &sid, name)?;
    let mut actions: Vec<SC_ACTION> = config
        .failure
        .restart_delays_ms
        .iter()
        .take(usize::try_from(MAX_FAILURE_ACTIONS).unwrap_or(16))
        .map(|delay| SC_ACTION { Type: SC_ACTION_RESTART, Delay: *delay })
        .collect();
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: config.failure.reset_s,
        lpRebootMsg: PWSTR::null(),
        lpCommand: PWSTR::null(),
        cActions: u32::try_from(actions.len()).unwrap_or(0),
        lpsaActions: if actions.is_empty() { std::ptr::null_mut() } else { actions.as_mut_ptr() },
    };
    change_config2(handle, SERVICE_CONFIG_FAILURE_ACTIONS, &failure, name)?;
    let flag =
        SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: config.failure.on_non_crash_failure.into() };
    change_config2(handle, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag, name)
}

/// What [`SystemOps::stop_service`] does in a service state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopStep {
    /// `SERVICE_STOPPED`: done.
    Done,
    /// A pending state (`START_PENDING` 2, `STOP_PENDING` 3,
    /// `CONTINUE_PENDING` 5, `PAUSE_PENDING` 6): a service in it cannot take
    /// a stop (it answers `ERROR_SERVICE_CANNOT_ACCEPT_CTRL`), so wait for it
    /// to settle; a starting service is stopped once it runs.
    Wait,
    /// `RUNNING` 4, `PAUSED` 7 (or a state this version does not know):
    /// send the stop.
    SendStop,
}

/// The stop step of a Win32 service state.
fn stop_step(state: u32) -> StopStep {
    match state {
        1 => StopStep::Done,
        2 | 3 | 5 | 6 => StopStep::Wait,
        _ => StopStep::SendStop,
    }
}

/// Polls until the service reaches `target`; a service that stops while
/// starting is an error carrying its exit codes.
fn wait_state(handle: &ScHandle, name: &str, target: SERVICE_STATUS_CURRENT_STATE, timeout_ms: u32) -> OpsResult<()> {
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    loop {
        let status = service_status(handle, name)?;
        if status.dwCurrentState == target {
            return Ok(());
        }
        if target == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED {
            return Err(OpsError::Os {
                api: "StartServiceW",
                code: status.dwWin32ExitCode,
                what: format!(
                    "{name} stopped while starting (service-specific code {})",
                    status.dwServiceSpecificExitCode
                ),
            });
        }
        if Instant::now() >= deadline {
            return Err(OpsError::Timeout(format!(
                "{name} is in state {} after {} s",
                status.dwCurrentState.0,
                timeout_ms / 1000
            )));
        }
        std::thread::sleep(POLL);
    }
}

fn open_key(key: &str, access: REG_SAM_FLAGS) -> OpsResult<Option<RegKey>> {
    let wide = wide_str(key)?;
    let mut handle = HKEY(std::ptr::null_mut());
    // SAFETY: `wide` is NUL-terminated and outlives the call; `handle` is a valid out pointer.
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.pcwstr(), Some(0), access | KEY_WOW64_64KEY, &mut handle) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(status_error("RegOpenKeyExW", format!(r"HKLM\{key}"), status));
    }
    Ok(Some(RegKey(handle)))
}

/// A registry value as read.
enum RawValue {
    /// No such value.
    Missing,
    /// Larger than the cap; not read.
    TooLarge,
    /// Type and bytes.
    Data(REG_VALUE_TYPE, Vec<u8>),
}

/// Reads the value `name` of the open key (`key` for messages) when it has
/// at most `cap` bytes.
fn query_value(handle: &RegKey, key: &str, name: &str, cap: u32) -> OpsResult<RawValue> {
    let value_name = wide_str(name)?;
    let mut kind = REG_VALUE_TYPE(0);
    let mut size = 0u32;
    // SAFETY: a size query; the out pointers are valid.
    let status = unsafe {
        RegQueryValueExW(handle.0, value_name.pcwstr(), None, Some(&raw mut kind), None, Some(&raw mut size))
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(RawValue::Missing);
    }
    if status != ERROR_SUCCESS {
        return Err(status_error("RegQueryValueExW", format!(r"HKLM\{key}\{name}"), status));
    }
    if size > cap {
        return Ok(RawValue::TooLarge);
    }
    let mut data = vec![0u8; usize::try_from(size).unwrap_or(0)];
    // SAFETY: `data` is writable for `size` bytes; the out pointers are valid.
    let status = unsafe {
        RegQueryValueExW(
            handle.0,
            value_name.pcwstr(),
            None,
            Some(&raw mut kind),
            Some(data.as_mut_ptr()),
            Some(&raw mut size),
        )
    };
    if status == ERROR_MORE_DATA_STATUS {
        // The value grew between the two calls: larger than what was asked for.
        return Ok(RawValue::TooLarge);
    }
    if status != ERROR_SUCCESS {
        return Err(status_error("RegQueryValueExW", format!(r"HKLM\{key}\{name}"), status));
    }
    data.truncate(usize::try_from(size).unwrap_or(0));
    Ok(RawValue::Data(kind, data))
}

/// `ERROR_MORE_DATA` as a status.
const ERROR_MORE_DATA_STATUS: WIN32_ERROR = WIN32_ERROR(234);

/// The key that holds the deletions and renames at restart.
const SESSION_MANAGER_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
/// Its two values (Windows reads both).
const PENDING_VALUES: [&str; 2] = ["PendingFileRenameOperations", "PendingFileRenameOperations2"];

/// Entries below `dir` that are links or not owned by `SYSTEM` or the
/// administrators ([`SystemRead::untrusted_below`]).
fn untrusted_walk(dir: &Path, depth: usize, cap: usize, seen: &mut usize, out: &mut Vec<PathBuf>) -> OpsResult<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(OpsError::Refused(format!("{} is nested deeper than {MAX_TREE_DEPTH} folders", dir.display())));
    }
    for entry in fs::read_dir(dir).map_err(|error| io_error("FindFirstFileW", dir, &error))? {
        let entry = entry.map_err(|error| io_error("FindNextFileW", dir, &error))?;
        *seen += 1;
        if *seen > cap {
            return Err(OpsError::Refused(format!("{} holds more than {cap} entries", dir.display())));
        }
        let child = entry.path();
        let meta = entry.metadata().map_err(|error| io_error("FindNextFileW", &child, &error))?;
        let trusted = !is_reparse(&meta) && owner_of(&child).is_ok_and(Owner::is_trusted);
        if !trusted {
            out.push(child.clone());
        }
        if meta.is_dir() && !is_reparse(&meta) {
            untrusted_walk(&child, depth + 1, cap, seen, out)?;
        }
    }
    Ok(())
}

/// Process ids of running `exe_name` processes whose image lies directly in
/// `dir`, any session.
fn processes_in(dir: &Path, exe_name: &str) -> OpsResult<Vec<u32>> {
    // SAFETY: a process snapshot of the whole system; the handle is closed by `OwnedHandle`.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map(OwnedHandle)
        .map_err(|error| api_error("CreateToolhelp32Snapshot", "processes", &error))?;
    let mut entry = PROCESSENTRY32W { dwSize: size_u32::<PROCESSENTRY32W>(), ..Default::default() };
    // SAFETY: `entry` is a valid PROCESSENTRY32W with its size set.
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok();
    let mut found = Vec::new();
    let mut seen = 0usize;
    while more && seen < MAX_PROCESSES {
        seen += 1;
        if array_text(&entry.szExeFile).eq_ignore_ascii_case(exe_name)
            && let Some(image) = process_image(entry.th32ProcessID)
            && image.parent().is_some_and(|parent| path_key(parent) == path_key(dir))
        {
            found.push(entry.th32ProcessID);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot.0, &mut entry) }.is_ok();
    }
    Ok(found)
}

fn process_image(pid: u32) -> Option<PathBuf> {
    // SAFETY: opens the process for limited queries only; closed by `OwnedHandle`.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok().map(OwnedHandle)?;
    let mut buffer = [0u16; 1_024];
    let mut size = u32::try_from(buffer.len()).unwrap_or(0);
    // SAFETY: the buffer holds `size` UTF-16 units; `size` is a valid in/out pointer.
    unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut size) }.ok()?;
    buffer.get(..usize::try_from(size).unwrap_or(0)).map(|units| PathBuf::from(OsString::from_wide(units)))
}

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link itself, not its target.
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Reads the whole file `path` when its content is exactly `expected`
/// ([`SystemOps::copy_file`]): opened without following a link (a link or a
/// folder is refused), at most [`crate::ops::MAX_COPY_BYTES`], size and
/// SHA-256 compared before the content is returned.
fn read_checked(path: &Path, expected: &FileDigest) -> OpsResult<Vec<u8>> {
    use std::os::windows::fs::OpenOptionsExt;
    if expected.size > crate::ops::MAX_COPY_BYTES {
        return Err(OpsError::Refused(format!(
            "{} is larger than {} bytes",
            path.display(),
            crate::ops::MAX_COPY_BYTES
        )));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|error| io_error("CreateFileW", path, &error))?;
    let meta = file.metadata().map_err(|error| io_error("GetFileInformationByHandle", path, &error))?;
    if is_reparse(&meta) || meta.is_dir() {
        return Err(OpsError::Refused(format!("{} is a link or a folder", path.display())));
    }
    let mut content = Vec::with_capacity(usize::try_from(expected.size).unwrap_or(0));
    file.take(expected.size.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|error| io_error("ReadFile", path, &error))?;
    let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
    let sha256: [u8; 32] = Sha256::digest(&content).into();
    if size != expected.size || sha256 != expected.sha256 {
        return Err(OpsError::Refused(format!(
            "{} changed after it was checked ({size} bytes now); nothing was copied",
            path.display()
        )));
    }
    Ok(content)
}

/// Schedules `path` for deletion at the next restart
/// (`MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)`).
fn schedule_at_reboot(path: &Path) -> OpsResult<()> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is NUL-terminated; a null target with DELAY_UNTIL_REBOOT means "delete at restart".
    unsafe { MoveFileExW(wide.pcwstr(), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }
        .map_err(|error| api_error("MoveFileExW", path.display().to_string(), &error))
}

/// Schedules through `schedule` and lists the path.
fn schedule_listed(
    path: &Path,
    removed: &mut Removed,
    schedule: &mut dyn FnMut(&Path) -> OpsResult<()>,
) -> OpsResult<()> {
    schedule(path)?;
    if removed.at_reboot.len() < MAX_AT_REBOOT_LISTED {
        removed.at_reboot.push(path.to_path_buf());
    }
    Ok(())
}

fn in_use(code: u32) -> bool {
    code == crate::ops::ERROR_ACCESS_DENIED || code == crate::ops::ERROR_SHARING_VIOLATION
}

/// Deletes a file (or a file link); `false` when it is in use.
fn delete_file(path: &Path, attributes: u32) -> OpsResult<bool> {
    let wide = wide_path(path)?;
    if attributes & FILE_ATTRIBUTE_READONLY.0 != 0 {
        // SAFETY: `wide` is NUL-terminated.
        unsafe { SetFileAttributesW(wide.pcwstr(), FILE_ATTRIBUTE_NORMAL) }
            .map_err(|error| api_error("SetFileAttributesW", path.display().to_string(), &error))?;
    }
    // SAFETY: `wide` is NUL-terminated; for a link this removes the link itself.
    match unsafe { DeleteFileW(wide.pcwstr()) } {
        Ok(()) => Ok(true),
        Err(error) if in_use(win32_code(error.code())) => Ok(false),
        Err(error) => Err(api_error("DeleteFileW", path.display().to_string(), &error)),
    }
}

/// Removes an empty folder (or a folder link); `false` when it is not
/// empty or in use.
fn remove_dir(path: &Path) -> OpsResult<bool> {
    let wide = wide_path(path)?;
    // SAFETY: `wide` is NUL-terminated; for a directory link this removes the link itself.
    match unsafe { RemoveDirectoryW(wide.pcwstr()) } {
        Ok(()) => Ok(true),
        Err(error) if win32_code(error.code()) == ERROR_DIR_NOT_EMPTY.0 || in_use(win32_code(error.code())) => {
            Ok(false)
        }
        Err(error) => Err(api_error("RemoveDirectoryW", path.display().to_string(), &error)),
    }
}

/// What the first pass of a tree removal could not remove: at most
/// [`MAX_AT_REBOOT_LISTED`] entries in all; one more refuses the removal
/// (nothing is scheduled then; what was removed stays removed).
#[derive(Debug, Default)]
struct Busy {
    /// Files in use, in the order found.
    files: Vec<PathBuf>,
    /// Folders not removed, children before parents.
    dirs: Vec<PathBuf>,
}

impl Busy {
    fn note(&mut self, path: &Path, folder: bool) -> OpsResult<()> {
        if self.files.len() + self.dirs.len() >= MAX_AT_REBOOT_LISTED {
            return Err(OpsError::Refused(format!(
                "more than {MAX_AT_REBOOT_LISTED} entries in use; the tree is left as it is from {}",
                path.display()
            )));
        }
        if folder {
            self.dirs.push(path.to_path_buf())
        } else {
            self.files.push(path.to_path_buf())
        }
        Ok(())
    }
}

fn remove_link(path: &Path, meta: &Metadata, removed: &mut Removed, busy: &mut Busy) -> OpsResult<()> {
    let folder = meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
    let gone = if folder { remove_dir(path)? } else { delete_file(path, meta.file_attributes())? };
    if gone {
        removed.removed += 1;
        Ok(())
    } else {
        busy.note(path, folder)
    }
}

/// First pass: removes everything below `dir` that can be removed now and
/// notes the rest.
fn remove_below(dir: &Path, depth: usize, removed: &mut Removed, busy: &mut Busy) -> OpsResult<()> {
    if depth > MAX_TREE_DEPTH {
        return Err(OpsError::Refused(format!("{} is nested deeper than {MAX_TREE_DEPTH} folders", dir.display())));
    }
    for entry in fs::read_dir(dir).map_err(|error| io_error("FindFirstFileW", dir, &error))? {
        let entry = entry.map_err(|error| io_error("FindNextFileW", dir, &error))?;
        let child = entry.path();
        let meta = entry.metadata().map_err(|error| io_error("FindNextFileW", &child, &error))?;
        if is_reparse(&meta) {
            remove_link(&child, &meta, removed, busy)?;
        } else if meta.is_dir() {
            remove_below(&child, depth + 1, removed, busy)?;
            if remove_dir(&child)? {
                removed.removed += 1;
            } else {
                busy.note(&child, true)?;
            }
        } else if delete_file(&child, meta.file_attributes())? {
            removed.removed += 1;
        } else {
            busy.note(&child, false)?;
        }
    }
    Ok(())
}

/// Creates the first free tombstone folder next to `tree` with the program
/// folder's descriptor ([`crate::ops::tombstone_path`]).
fn create_tombstone(tree: &Path) -> OpsResult<PathBuf> {
    let descriptor = LocalDescriptor::from_sddl(ROOT_SDDL)?;
    for n in 1..=crate::ops::MAX_TOMBSTONES {
        let tomb = crate::ops::tombstone_path(tree, n);
        let wide = wide_path(&tomb)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_u32::<SECURITY_ATTRIBUTES>(),
            lpSecurityDescriptor: descriptor.0.0,
            bInheritHandle: false.into(),
        };
        // SAFETY: `wide` is NUL-terminated; `attributes` and its descriptor outlive the call.
        match unsafe { CreateDirectoryW(wide.pcwstr(), Some(&raw const attributes)) } {
            Ok(()) => return Ok(tomb),
            Err(error) if win32_code(error.code()) == crate::ops::ERROR_ALREADY_EXISTS => {}
            Err(error) => return Err(api_error("CreateDirectoryW", tomb.display().to_string(), &error)),
        }
    }
    Err(OpsError::Refused(format!(
        "{} tombstone folders next to {} exist already",
        crate::ops::MAX_TOMBSTONES,
        tree.display()
    )))
}

/// Renames without replacing.
fn move_file(from: &Path, to: &Path) -> OpsResult<()> {
    let (source, target) = (wide_path(from)?, wide_path(to)?);
    // SAFETY: both strings are NUL-terminated; no replace flag, so an existing target fails.
    unsafe { MoveFileExW(source.pcwstr(), target.pcwstr(), MOVEFILE_WRITE_THROUGH) }
        .map_err(|error| api_error("MoveFileExW", format!("{} -> {}", from.display(), to.display()), &error))
}

/// [`SystemOps::remove_tree`] with the scheduling at restart passed in
/// (the tests pass a recorder, so they never write the restart list).
fn remove_tree_with(path: &Path, schedule: &mut dyn FnMut(&Path) -> OpsResult<()>) -> OpsResult<Removed> {
    absolute(path)?;
    let meta = fs::symlink_metadata(path).map_err(|error| io_error("GetFileAttributesExW", path, &error))?;
    let mut removed = Removed::default();
    let mut busy = Busy::default();
    if is_reparse(&meta) {
        remove_link(path, &meta, &mut removed, &mut busy)?;
    } else if !meta.is_dir() {
        return Err(OpsError::Invalid(format!("{} is not a folder", path.display())));
    } else {
        remove_below(path, 0, &mut removed, &mut busy)?;
        if remove_dir(path)? {
            removed.removed += 1;
        } else {
            busy.dirs.push(path.to_path_buf());
        }
    }
    // (The root may exceed the cap by one entry: it is always listed.)
    if busy.files.is_empty() && busy.dirs.is_empty() {
        return Ok(removed);
    }
    // Step 1: files in use move aside into a tombstone folder.
    let mut moved = Vec::new();
    let mut stuck = Vec::new();
    if !busy.files.is_empty() {
        match create_tombstone(path) {
            Ok(tomb) => {
                for (index, file) in busy.files.iter().enumerate() {
                    let name = file.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
                    let target = tomb.join(format!("{}-{name}", index + 1));
                    match move_file(file, &target) {
                        Ok(()) => moved.push(target),
                        Err(_) => stuck.push(file.clone()),
                    }
                }
                removed.tombstone = Some(tomb);
            }
            Err(_) => stuck.clone_from(&busy.files),
        }
    }
    // Step 2: the folders, now empty unless something stayed.
    let mut stuck_dirs = Vec::new();
    for dir in &busy.dirs {
        if remove_dir(dir)? {
            removed.removed += 1;
        } else {
            stuck_dirs.push(dir.clone());
        }
    }
    // Step 3: deletion at restart, tombstone files before their folder.
    for file in &moved {
        schedule_listed(file, &mut removed, schedule)?;
    }
    if let Some(tomb) = removed.tombstone.clone() {
        if moved.is_empty() {
            let _ = remove_dir(&tomb)?;
            removed.tombstone = None;
        } else {
            schedule_listed(&tomb, &mut removed, schedule)?;
        }
    }
    for left in stuck.iter().chain(stuck_dirs.iter()) {
        schedule_listed(left, &mut removed, schedule)?;
        removed.left_in_place += 1;
    }
    Ok(removed)
}

fn list_below(
    dir: &Path,
    prefix: &str,
    depth: usize,
    cap: usize,
    out: &mut Vec<FileEntry>,
    folders: &mut usize,
) -> OpsResult<bool> {
    if depth > MAX_TREE_DEPTH {
        return Err(OpsError::Refused(format!("{} is nested deeper than {MAX_TREE_DEPTH} folders", dir.display())));
    }
    for entry in fs::read_dir(dir).map_err(|error| io_error("FindFirstFileW", dir, &error))? {
        let entry = entry.map_err(|error| io_error("FindNextFileW", dir, &error))?;
        let child = entry.path();
        let meta = entry.metadata().map_err(|error| io_error("FindNextFileW", &child, &error))?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| OpsError::Invalid(format!("{}: a name that is not valid Unicode", child.display())))?;
        let relative = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        if is_reparse(&meta) {
            return Err(OpsError::Refused(format!("{} is a link", child.display())));
        }
        if meta.is_dir() {
            *folders += 1;
            if *folders > cap {
                return Err(OpsError::Refused(format!("{} holds more than {cap} folders", dir.display())));
            }
            if list_below(&child, &relative, depth + 1, cap, out, folders)? {
                return Ok(true);
            }
        } else {
            out.push(FileEntry { relative, size: meta.len() });
            if out.len() > cap {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn enable_privileges(names: &[&str]) -> OpsResult<()> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo handle of this process; `token` is a valid out pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) }
        .map_err(|error| api_error("OpenProcessToken", "this process", &error))?;
    let token = OwnedHandle(token);
    for name in names {
        let wide = wide_str(name)?;
        let mut luid = LUID::default();
        // SAFETY: `wide` is NUL-terminated; `luid` is a valid out pointer.
        unsafe { LookupPrivilegeValueW(PCWSTR::null(), wide.pcwstr(), &mut luid) }
            .map_err(|error| api_error("LookupPrivilegeValueW", *name, &error))?;
        let state = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        // SAFETY: `state` is a valid TOKEN_PRIVILEGES with one entry; no previous state is requested.
        unsafe { AdjustTokenPrivileges(token.0, false, Some(&raw const state), 0, None, None) }
            .map_err(|error| api_error("AdjustTokenPrivileges", *name, &error))?;
        if last_error() == ERROR_NOT_ALL_ASSIGNED {
            return Err(OpsError::Refused(format!("this process does not hold {name}")));
        }
    }
    Ok(())
}

/// The answer in the output of `radar13-service ctl ... scan-events ...`:
/// the `ctl_scan_events` line, else the `ctl_error` line, else the exit code.
pub fn parse_ctl_answer(output: &str, exit_code: Option<i32>) -> OpsResult<ServiceAnswer> {
    let mut error_text = None;
    for line in output.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line.trim()) else { continue };
        match value.get("type").and_then(serde_json::Value::as_str) {
            Some("ctl_scan_events") => {
                let ok = value.get("ok").and_then(serde_json::Value::as_bool).unwrap_or(false);
                let reason = value.get("reason").and_then(serde_json::Value::as_str).map(str::to_string);
                return Ok(ServiceAnswer { ok, reason });
            }
            Some("ctl_error") => {
                error_text = value.get("error").and_then(serde_json::Value::as_str).map(str::to_string);
            }
            _ => {}
        }
    }
    Err(OpsError::Refused(match (error_text, exit_code) {
        (Some(text), _) => format!("ctl: {text}"),
        (None, Some(code)) => format!("ctl gave no answer (exit code {code})"),
        (None, None) => "ctl gave no answer".to_string(),
    }))
}

// ---------------------------------------------------------------- public

/// Restricts how this process finds DLLs and files. `main` calls it before
/// anything else (crate documentation, *The executable*):
///
/// 1. `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`: every later
///    load, the delay-loaded imports included, searches System32 only.
/// 2. `SetDllDirectoryW("")`: the current directory leaves the legacy
///    search order too.
/// 3. `SetSearchPathMode(safe search, permanent)`.
/// 4. The current directory becomes System32, so nothing is ever resolved
///    against the folder the installer was started from.
pub fn harden_process() -> OpsResult<()> {
    // SAFETY: a flag value only; changes later DLL loads of this process.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|error| api_error("SetDefaultDllDirectories", "LOAD_LIBRARY_SEARCH_SYSTEM32", &error))?;
    // SAFETY: a static NUL-terminated empty string.
    unsafe { SetDllDirectoryW(w!("")) }.map_err(|error| api_error("SetDllDirectoryW", "empty", &error))?;
    // SAFETY: flag values only.
    unsafe { SetSearchPathMode(BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE | BASE_SEARCH_PATH_PERMANENT) }
        .map_err(|error| api_error("SetSearchPathMode", "safe search", &error))?;
    let system = system_dir()?;
    std::env::set_current_dir(&system).map_err(|error| io_error("SetCurrentDirectoryW", &system, &error))
}

/// The real computer.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsOps;

impl WindowsOps {
    /// The real computer.
    pub fn new() -> WindowsOps {
        WindowsOps
    }
}

impl SystemRead for WindowsOps {
    fn startup(&self) -> OpsResult<crate::startup::State> {
        Ok(crate::startup::State {
            task: crate::startup::windows::read()?,
            run: self.reg_value(layout::RUN_KEY, layout::RUN_VALUE)?,
            run32: self.reg_value(crate::startup::RUN32_KEY, layout::RUN_VALUE)?,
        })
    }
    fn is_elevated(&self) -> OpsResult<bool> {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo handle of this process; `token` is a valid out pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|error| api_error("OpenProcessToken", "this process", &error))?;
        let token = OwnedHandle(token);
        let mut elevation = TOKEN_ELEVATION::default();
        let mut length = 0u32;
        // SAFETY: the buffer is a TOKEN_ELEVATION of the size passed; `length` is a valid out pointer.
        unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(std::ptr::from_mut(&mut elevation).cast::<c_void>()),
                size_u32::<TOKEN_ELEVATION>(),
                &mut length,
            )
        }
        .map_err(|error| api_error("GetTokenInformation", "TokenElevation", &error))?;
        Ok(elevation.TokenIsElevated != 0)
    }

    fn folders(&self) -> OpsResult<Folders> {
        Ok(Folders {
            program_files: known_folder(&FOLDERID_ProgramFiles, "Program Files")?,
            program_data: known_folder(&FOLDERID_ProgramData, "ProgramData")?,
            common_programs: known_folder(&FOLDERID_CommonPrograms, "Start menu programs (all users)")?,
            windows: windows_dir()?,
        })
    }

    fn own_exe(&self) -> OpsResult<PathBuf> {
        std::env::current_exe().map_err(|error| io_error("GetModuleFileNameW", Path::new("this program"), &error))
    }

    fn now_utc_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
    }

    fn dir_facts(&self, path: &Path) -> OpsResult<DirFacts> {
        absolute(path)?;
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(DirFacts::MISSING),
            Err(error) => return Err(io_error("GetFileAttributesExW", path, &error)),
        };
        if is_reparse(&meta) {
            return Ok(DirFacts { kind: PathKind::Link, owner: None });
        }
        if !meta.is_dir() {
            return Ok(DirFacts { kind: PathKind::File, owner: None });
        }
        Ok(DirFacts { kind: PathKind::Dir, owner: owner_of(path).ok() })
    }

    fn list_tree(&self, dir: &Path, cap: usize) -> OpsResult<Vec<FileEntry>> {
        absolute(dir)?;
        let meta = fs::symlink_metadata(dir).map_err(|error| io_error("GetFileAttributesExW", dir, &error))?;
        if is_reparse(&meta) {
            return Err(OpsError::Refused(format!("{} is a link", dir.display())));
        }
        if !meta.is_dir() {
            return Err(OpsError::Invalid(format!("{} is not a folder", dir.display())));
        }
        let mut out = Vec::new();
        let mut folders = 0usize;
        list_below(dir, "", 0, cap, &mut out, &mut folders)?;
        Ok(out)
    }

    fn read_file(&self, path: &Path, cap: u64) -> OpsResult<Vec<u8>> {
        absolute(path)?;
        let file = File::open(path).map_err(|error| io_error("CreateFileW", path, &error))?;
        let length = file.metadata().map_err(|error| io_error("GetFileInformationByHandle", path, &error))?.len();
        if length > cap {
            return Err(OpsError::Invalid(format!("{} is larger than {cap} bytes", path.display())));
        }
        let mut data = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
        file.take(cap.saturating_add(1)).read_to_end(&mut data).map_err(|error| io_error("ReadFile", path, &error))?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > cap {
            return Err(OpsError::Invalid(format!("{} is larger than {cap} bytes", path.display())));
        }
        Ok(data)
    }

    fn hash_file(&self, path: &Path) -> OpsResult<FileDigest> {
        absolute(path)?;
        let mut file = File::open(path).map_err(|error| io_error("CreateFileW", path, &error))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut size: u64 = 0;
        loop {
            let count = file.read(&mut buffer).map_err(|error| io_error("ReadFile", path, &error))?;
            if count == 0 {
                break;
            }
            hasher.update(buffer.get(..count).unwrap_or_default());
            size = size.saturating_add(u64::try_from(count).unwrap_or(0));
        }
        Ok(FileDigest { size, sha256: hasher.finalize().into() })
    }

    fn query_service(&self, name: &str) -> OpsResult<Option<ServiceFacts>> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = match open_service(&scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | 0x0002_0000) {
            Ok(handle) => handle,
            Err(OpsError::Os { code, .. }) if code == ERROR_SERVICE_DOES_NOT_EXIST.0 => return Ok(None),
            Err(error) => return Err(error),
        };
        let status = service_status(&handle, name)?;
        let config = read_config(&handle, name)?;
        let security_sddl = service_security(&handle, name)?;
        Ok(Some(ServiceFacts { run: run_of(status.dwCurrentState), config, security_sddl }))
    }

    fn reg_key_exists(&self, key: &str) -> OpsResult<bool> {
        Ok(open_key(key, KEY_QUERY_VALUE)?.is_some())
    }

    fn reg_value(&self, key: &str, name: &str) -> OpsResult<Option<RegValue>> {
        let Some(handle) = open_key(key, KEY_QUERY_VALUE)? else { return Ok(None) };
        let (kind, data) = match query_value(&handle, key, name, MAX_REG_VALUE_BYTES)? {
            RawValue::Missing => return Ok(None),
            RawValue::TooLarge => {
                return Err(OpsError::Invalid(format!(
                    r"HKLM\{key}\{name} holds more than {MAX_REG_VALUE_BYTES} bytes"
                )));
            }
            RawValue::Data(kind, data) => (kind, data),
        };
        Ok(Some(match kind {
            REG_SZ => RegValue::Sz(reg_text(&data)),
            REG_EXPAND_SZ => RegValue::ExpandSz(reg_text(&data)),
            REG_DWORD => match data.get(..4) {
                Some(&[a, b, c, d]) => RegValue::Dword(u32::from_le_bytes([a, b, c, d])),
                _ => RegValue::Other(kind.0),
            },
            other => RegValue::Other(other.0),
        }))
    }

    fn window_hosts_running(&self, install_dir: &Path) -> OpsResult<u32> {
        absolute(install_dir)?;
        Ok(u32::try_from(processes_in(install_dir, layout::WINDOW_EXE)?.len()).unwrap_or(u32::MAX))
    }

    fn modules_outside_system(&self) -> OpsResult<Vec<String>> {
        let system = system_dir()?;
        let winsxs = windows_dir()?.join("WinSxS");
        let own = self.own_exe()?;
        // SAFETY: a module snapshot of this process; closed by `OwnedHandle`.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0) }
            .map(OwnedHandle)
            .map_err(|error| api_error("CreateToolhelp32Snapshot", "modules", &error))?;
        let mut entry = MODULEENTRY32W { dwSize: size_u32::<MODULEENTRY32W>(), ..Default::default() };
        // SAFETY: `entry` is a valid MODULEENTRY32W with its size set.
        let mut more = unsafe { Module32FirstW(snapshot.0, &mut entry) }.is_ok();
        let mut outside = Vec::new();
        let mut seen = 0usize;
        while more && seen < MAX_MODULES {
            seen += 1;
            let path = PathBuf::from(array_text(&entry.szExePath));
            if path_key(&path) != path_key(&own) && !is_within(&path, &system) && !is_within(&path, &winsxs) {
                outside.push(array_text(&entry.szModule));
            }
            // SAFETY: as above.
            more = unsafe { Module32NextW(snapshot.0, &mut entry) }.is_ok();
        }
        Ok(outside)
    }

    fn pending_at_reboot(&self) -> OpsResult<PendingAtReboot> {
        let mut pending = PendingAtReboot::default();
        let Some(handle) = open_key(SESSION_MANAGER_KEY, KEY_QUERY_VALUE)? else { return Ok(pending) };
        for name in PENDING_VALUES {
            match query_value(&handle, SESSION_MANAGER_KEY, name, MAX_PENDING_BYTES)? {
                RawValue::Missing => {}
                RawValue::TooLarge => pending.incomplete = true,
                RawValue::Data(_, data) => {
                    let units: Vec<u16> =
                        data.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
                    let room = MAX_PENDING_PATHS.saturating_sub(pending.paths.len());
                    let (paths, truncated) = parse_pending_renames(&units, room);
                    pending.paths.extend(paths);
                    pending.incomplete |= truncated;
                }
            }
        }
        Ok(pending)
    }

    fn untrusted_below(&self, dir: &Path, cap: usize) -> OpsResult<Vec<PathBuf>> {
        absolute(dir)?;
        let meta = fs::symlink_metadata(dir).map_err(|error| io_error("GetFileAttributesExW", dir, &error))?;
        if is_reparse(&meta) || !meta.is_dir() {
            return Err(OpsError::Refused(format!("{} is a link or not a folder", dir.display())));
        }
        let mut out = Vec::new();
        let mut seen = 0usize;
        untrusted_walk(dir, 0, cap, &mut seen, &mut out)?;
        Ok(out)
    }

    fn service_image(&self, name: &str) -> OpsResult<Option<PathBuf>> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = match open_service(&scm, name, SERVICE_QUERY_STATUS) {
            Ok(handle) => handle,
            Err(OpsError::Os { code, .. }) if code == ERROR_SERVICE_DOES_NOT_EXIST.0 => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        // SAFETY: the byte view covers exactly `status`, which outlives the call.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                std::ptr::from_mut(&mut status).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        // SAFETY: `handle` is open with SERVICE_QUERY_STATUS; `bytes` and `needed` are valid.
        unsafe { QueryServiceStatusEx(handle.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed) }
            .map_err(|error| api_error("QueryServiceStatusEx", name, &error))?;
        if status.dwCurrentState == SERVICE_STOPPED || status.dwProcessId == 0 {
            return Ok(None);
        }
        process_image(status.dwProcessId)
            .map(Some)
            .ok_or_else(|| OpsError::Refused(format!("the process of service {name} cannot be opened")))
    }
}

impl SystemOps for WindowsOps {
    fn set_startup(&self, state: &crate::startup::State) -> OpsResult<()> {
        crate::startup::windows::write(state.task.as_ref())?;
        for (key, value) in [(layout::RUN_KEY, &state.run), (crate::startup::RUN32_KEY, &state.run32)] {
            match value {
                Some(value) => self.set_reg_value(key, layout::RUN_VALUE, value)?,
                None => self.delete_reg_value(key, layout::RUN_VALUE)?,
            }
        }
        Ok(())
    }
    fn secure_dir(&self, path: &Path, sddl: &str) -> OpsResult<()> {
        let wide = wide_path(path)?;
        let facts = self.dir_facts(path)?;
        let descriptor = LocalDescriptor::from_sddl(sddl)?;
        match (facts.kind, facts.owner) {
            (PathKind::Missing, _) => {
                let attributes = SECURITY_ATTRIBUTES {
                    nLength: size_u32::<SECURITY_ATTRIBUTES>(),
                    lpSecurityDescriptor: descriptor.0.0,
                    bInheritHandle: false.into(),
                };
                // SAFETY: `wide` is NUL-terminated; `attributes` and its descriptor outlive the call.
                unsafe { CreateDirectoryW(wide.pcwstr(), Some(&raw const attributes)) }
                    .map_err(|error| api_error("CreateDirectoryW", path.display().to_string(), &error))
            }
            (PathKind::Dir, Some(owner)) if owner.is_trusted() => {
                use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
                use windows::Win32::Storage::FileSystem::{
                    FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
                };
                // A running service protects these folders with SYSTEM as owner
                // and read-only administrator access. Restore access is local to
                // this installer process; the resulting protected ACL is unchanged.
                enable_privileges(&["SeRestorePrivilege"])?;
                let directory = OpenOptions::new()
                    .access_mode((READ_CONTROL | WRITE_DAC | WRITE_OWNER).0)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | OPEN_REPARSE_POINT)
                    .share_mode(7)
                    .open(path)
                    .map_err(|error| io_error("CreateFileW(restore directory security)", path, &error))?;
                let metadata =
                    directory.metadata().map_err(|error| io_error("GetFileInformationByHandle", path, &error))?;
                if !metadata.is_dir() || is_reparse(&metadata) {
                    return Err(OpsError::Refused(format!("{} is a link or not a folder", path.display())));
                }
                let (owner, dacl) = descriptor.owner_and_dacl()?;
                // SAFETY: the pinned directory handle stays live; owner and
                // DACL point into the live descriptor. No link is followed.
                let status = unsafe {
                    SetSecurityInfo(
                        HANDLE(directory.as_raw_handle()),
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        Some(owner),
                        None,
                        Some(dacl),
                        None,
                    )
                };
                if status == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(status_error("SetSecurityInfo", path.display().to_string(), status))
                }
            }
            _ => Err(OpsError::Refused(format!(
                "{} is a link, a file or a folder not owned by SYSTEM or Administrators",
                path.display()
            ))),
        }
    }

    fn create_dir(&self, path: &Path) -> OpsResult<()> {
        absolute(path)?;
        fs::create_dir(path).map_err(|error| io_error("CreateDirectoryW", path, &error))
    }

    fn copy_file(&self, from: &Path, to: &Path, expected: &FileDigest) -> OpsResult<()> {
        absolute(from)?;
        absolute(to)?;
        let content = read_checked(from, expected)?;
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(to)
            .map_err(|error| io_error("CreateFileW", to, &error))?;
        target.write_all(&content).map_err(|error| io_error("WriteFile", to, &error))?;
        target.sync_all().map_err(|error| io_error("FlushFileBuffers", to, &error))
    }

    fn rename(&self, from: &Path, to: &Path) -> OpsResult<()> {
        let (source, target) = (wide_path(from)?, wide_path(to)?);
        // SAFETY: both strings are NUL-terminated; no replace flag, so an existing target fails.
        unsafe { MoveFileExW(source.pcwstr(), target.pcwstr(), MOVEFILE_WRITE_THROUGH) }
            .map_err(|error| api_error("MoveFileExW", format!("{} -> {}", from.display(), to.display()), &error))
    }

    fn remove_tree(&self, path: &Path) -> OpsResult<Removed> {
        remove_tree_with(path, &mut schedule_at_reboot)
    }

    fn take_tree(&self, path: &Path) -> OpsResult<()> {
        let wide = wide_path(path)?;
        let facts = self.dir_facts(path)?;
        if facts.kind != PathKind::Dir || !facts.owner.is_some_and(Owner::is_trusted) {
            return Err(OpsError::Refused(format!(
                "{} is not a folder owned by SYSTEM or Administrators; its contents are not taken over",
                path.display()
            )));
        }
        enable_privileges(&["SeTakeOwnershipPrivilege", "SeRestorePrivilege", "SeBackupPrivilege"])?;
        let descriptor = LocalDescriptor::from_sddl(ROOT_SDDL)?;
        let (owner, dacl) = descriptor.owner_and_dacl()?;
        // SAFETY: `wide` is NUL-terminated; owner and DACL point into the live descriptor; no progress callback.
        let status = unsafe {
            TreeResetNamedSecurityInfoW(
                wide.pcwstr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                Some(owner),
                None,
                Some(dacl),
                None,
                false,
                None,
                ProgressInvokeNever,
                None,
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(status_error("TreeResetNamedSecurityInfoW", path.display().to_string(), status))
        }
    }

    fn remove_file(&self, path: &Path) -> OpsResult<Removed> {
        absolute(path)?;
        let meta = fs::symlink_metadata(path).map_err(|error| io_error("GetFileAttributesExW", path, &error))?;
        if meta.is_dir() && !is_reparse(&meta) {
            return Err(OpsError::Invalid(format!("{} is a folder", path.display())));
        }
        let mut removed = Removed::default();
        let gone = if is_reparse(&meta) && meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
            remove_dir(path)?
        } else {
            delete_file(path, meta.file_attributes())?
        };
        if gone {
            removed.removed = 1;
        } else {
            // Only the Start-menu link is removed this way; no install creates
            // it again, so it may wait for the restart at its own path.
            schedule_listed(path, &mut removed, &mut schedule_at_reboot)?;
            removed.left_in_place = 1;
        }
        Ok(removed)
    }

    fn append_log(&self, path: &Path, text: &str, cap: u64) -> OpsResult<()> {
        let wide = wide_path(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if is_reparse(&meta) || meta.is_dir() => {
                return Err(OpsError::Refused(format!("{} is a link or a folder", path.display())));
            }
            Ok(meta) if meta.len() >= cap => {
                let mut rotated = path.as_os_str().to_owned();
                rotated.push(".1");
                let rotated = wide_os(&rotated, "rotated log")?;
                // SAFETY: both strings are NUL-terminated.
                unsafe {
                    MoveFileExW(wide.pcwstr(), rotated.pcwstr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
                }
                .map_err(|error| api_error("MoveFileExW", path.display().to_string(), &error))?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("GetFileAttributesExW", path, &error)),
        }
        let mut file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|error| io_error("CreateFileW", path, &error))?;
        file.write_all(text.as_bytes()).map_err(|error| io_error("WriteFile", path, &error))
    }

    fn create_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        let (service, display, binary) =
            (wide_str(name)?, wide_str(&config.display_name)?, wide_str(&config.binary_path)?);
        let account = if is_local_system(&config.account) { None } else { Some(wide_str(&config.account)?) };
        // SAFETY: every string is NUL-terminated and outlives the call; null
        // account = LocalSystem; no group, tag, dependencies or password.
        let handle = unsafe {
            CreateServiceW(
                scm.0,
                service.pcwstr(),
                display.pcwstr(),
                SERVICE_ALL_ACCESS,
                service_type(config),
                start_type(config.start),
                SERVICE_ERROR_NORMAL,
                binary.pcwstr(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                account.as_ref().map_or(PCWSTR::null(), Wide::pcwstr),
                PCWSTR::null(),
            )
        }
        .map(ScHandle)
        .map_err(|error| api_error("CreateServiceW", name, &error))?;
        if let Err(error) = apply_config2(&handle, name, config) {
            // SAFETY: the handle was opened with SERVICE_ALL_ACCESS, which includes DELETE.
            let _ = unsafe { DeleteService(handle.0) };
            return Err(error);
        }
        Ok(())
    }

    fn update_service(&self, name: &str, config: &ServiceConfig) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = open_service(&scm, name, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_START)?;
        let (display, binary, account) =
            (wide_str(&config.display_name)?, wide_str(&config.binary_path)?, wide_str(&config.account)?);
        let password = w!("");
        // SAFETY: every string is NUL-terminated and outlives the call; null
        // group and dependencies stay unchanged; the empty password is the
        // one LocalSystem takes, and for another account the password stays unchanged.
        unsafe {
            ChangeServiceConfigW(
                handle.0,
                service_type(config),
                start_type(config.start),
                SERVICE_ERROR_NORMAL,
                binary.pcwstr(),
                PCWSTR::null(),
                None,
                PCWSTR::null(),
                account.pcwstr(),
                if is_local_system(&config.account) { password } else { PCWSTR::null() },
                display.pcwstr(),
            )
        }
        .map_err(|error| api_error("ChangeServiceConfigW", name, &error))?;
        apply_config2(&handle, name, config)
    }

    fn set_service_security(&self, name: &str, sddl: &str) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        // READ_CONTROL | WRITE_DAC, without changing service ownership.
        let handle = open_service(&scm, name, 0x0002_0000 | 0x0004_0000)?;
        replace_service_security(&handle, name, sddl)
    }

    fn start_service(&self, name: &str, timeout_ms: u32) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = open_service(&scm, name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        // SAFETY: the handle has SERVICE_START; no arguments.
        match unsafe { StartServiceW(handle.0, None) } {
            Ok(()) => {}
            Err(error) if win32_code(error.code()) == ERROR_SERVICE_ALREADY_RUNNING.0 => {}
            Err(error) => return Err(api_error("StartServiceW", name, &error)),
        }
        wait_state(&handle, name, SERVICE_RUNNING, timeout_ms)
    }

    fn stop_service(&self, name: &str, timeout_ms: u32) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = open_service(&scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            let state = service_status(&handle, name)?.dwCurrentState;
            match stop_step(state.0) {
                StopStep::Done => return Ok(()),
                StopStep::Wait => {}
                StopStep::SendStop => {
                    let mut status = SERVICE_STATUS::default();
                    // SAFETY: the handle has SERVICE_STOP; `status` is a valid out pointer.
                    match unsafe { ControlService(handle.0, SERVICE_CONTROL_STOP, &mut status) } {
                        Ok(()) => {}
                        // Stopped meanwhile, or between states: the next poll decides.
                        Err(error)
                            if [ERROR_SERVICE_NOT_ACTIVE.0, ERROR_SERVICE_CANNOT_ACCEPT_CTRL]
                                .contains(&win32_code(error.code())) => {}
                        Err(error) => return Err(api_error("ControlService", name, &error)),
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(OpsError::Timeout(format!("{name} is in state {} after {} s", state.0, timeout_ms / 1000)));
            }
            std::thread::sleep(POLL);
        }
    }

    fn delete_service(&self, name: &str) -> OpsResult<()> {
        let scm = open_scm(SC_MANAGER_CONNECT)?;
        let handle = open_service(&scm, name, DELETE_ACCESS)?;
        // SAFETY: the handle has DELETE.
        match unsafe { DeleteService(handle.0) } {
            Ok(()) => Ok(()),
            Err(error) if win32_code(error.code()) == ERROR_SERVICE_MARKED_FOR_DELETE.0 => Ok(()),
            Err(error) => Err(api_error("DeleteService", name, &error)),
        }
    }

    fn wait_pipe(&self, pipe: &str, timeout_ms: u32) -> OpsResult<()> {
        let wide = wide_str(pipe)?;
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let left_ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1);
            // SAFETY: `wide` is NUL-terminated; waits without connecting.
            if unsafe { WaitNamedPipeW(wide.pcwstr(), left_ms) }.as_bool() {
                return Ok(());
            }
            let code = last_error();
            if Instant::now() >= deadline || code == ERROR_SEM_TIMEOUT {
                return Err(OpsError::Timeout(format!(
                    "the pipe {pipe} did not appear within {} s",
                    timeout_ms / 1000
                )));
            }
            if code != ERROR_FILE_NOT_FOUND {
                return Err(status_error("WaitNamedPipeW", pipe, code));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn ask_service(&self, service_exe: &Path, ask: ServiceAsk, timeout_ms: u32) -> OpsResult<ServiceAnswer> {
        absolute(service_exe)?;
        let [first, second] = ask.ctl_words();
        let mut child = Command::new(service_exe)
            .args(["ctl", "--pipe", SERVICE_PIPE, first, second])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .map_err(|error| io_error("CreateProcessW", service_exe, &error))?;
        let stdout = child.stdout.take();
        let reader = std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(stdout) = stdout {
                let _ = stdout.take(MAX_CTL_OUTPUT).read_to_end(&mut text);
            }
            text
        });
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err(io_error("WaitForSingleObject", service_exe, &error));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(OpsError::Timeout(format!("ctl did not answer within {} s", timeout_ms / 1000)));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let output = reader.join().unwrap_or_default();
        parse_ctl_answer(&String::from_utf8_lossy(&output), status.code())
    }

    fn set_reg_value(&self, key: &str, name: &str, value: &RegValue) -> OpsResult<()> {
        let (kind, bytes) = match value {
            RegValue::Sz(text) => (REG_SZ, reg_bytes(text)),
            RegValue::ExpandSz(text) => (REG_EXPAND_SZ, reg_bytes(text)),
            RegValue::Dword(number) => (REG_DWORD, number.to_le_bytes().to_vec()),
            RegValue::Other(kind) => {
                return Err(OpsError::Invalid(format!("the installer writes no registry value of type {kind}")));
            }
        };
        let (wide_key, value_name) = (wide_str(key)?, wide_str(name)?);
        let mut handle = HKEY(std::ptr::null_mut());
        // SAFETY: `wide_key` is NUL-terminated; no class; default security; `handle` is a valid out pointer.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_key.pcwstr(),
                Some(0),
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_WOW64_64KEY,
                None,
                &mut handle,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status_error("RegCreateKeyExW", format!(r"HKLM\{key}"), status));
        }
        let handle = RegKey(handle);
        // SAFETY: the key is open with KEY_SET_VALUE; `bytes` is the value's data.
        let status = unsafe { RegSetValueExW(handle.0, value_name.pcwstr(), Some(0), kind, Some(&bytes)) };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(status_error("RegSetValueExW", format!(r"HKLM\{key}\{name}"), status))
        }
    }

    fn delete_reg_value(&self, key: &str, name: &str) -> OpsResult<()> {
        let Some(handle) = open_key(key, KEY_SET_VALUE)? else { return Ok(()) };
        let value_name = wide_str(name)?;
        // SAFETY: the key is open with KEY_SET_VALUE; `value_name` is NUL-terminated.
        let status = unsafe { RegDeleteValueW(handle.0, value_name.pcwstr()) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(status_error("RegDeleteValueW", format!(r"HKLM\{key}\{name}"), status))
        }
    }

    fn delete_reg_key(&self, key: &str) -> OpsResult<()> {
        let wide_key = wide_str(key)?;
        // SAFETY: `wide_key` is NUL-terminated; the 64-bit view.
        let status = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, wide_key.pcwstr(), KEY_WOW64_64KEY.0, Some(0)) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(status_error("RegDeleteKeyExW", format!(r"HKLM\{key}"), status))
        }
    }

    fn close_window_hosts(&self, install_dir: &Path, timeout_ms: u32) -> OpsResult<HostsClosed> {
        absolute(install_dir)?;
        let pids = processes_in(install_dir, layout::WINDOW_EXE)?;
        let (class, message_name) = (wide_str(layout::WINDOW_CLASS)?, wide_str(layout::WINDOW_EXIT_MESSAGE)?);
        // SAFETY: `message_name` is NUL-terminated.
        let message = unsafe { RegisterWindowMessageW(message_name.pcwstr()) };
        if message == 0 {
            return Err(status_error("RegisterWindowMessageW", layout::WINDOW_EXIT_MESSAGE, last_error()));
        }
        let mut asked = 0u32;
        let mut after: Option<HWND> = None;
        for _ in 0..MAX_WINDOWS {
            // SAFETY: `class` is NUL-terminated; `after` is a window returned by the previous call.
            let Ok(window) = (unsafe { FindWindowExW(None, after, class.pcwstr(), PCWSTR::null()) }) else { break };
            if window.is_invalid() {
                break;
            }
            let mut pid = 0u32;
            // SAFETY: `window` is a window handle; `pid` is a valid out pointer.
            unsafe { GetWindowThreadProcessId(window, Some(&raw mut pid)) };
            // SAFETY: posting a registered message without pointers.
            if pids.contains(&pid) && unsafe { PostMessageW(Some(window), message, WPARAM(0), LPARAM(0)) }.is_ok() {
                asked += 1;
            }
            after = Some(window);
        }
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        let mut remaining = self.window_hosts_running(install_dir)?;
        while remaining > 0 && asked > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
            remaining = self.window_hosts_running(install_dir)?;
        }
        Ok(HostsClosed { asked, remaining })
    }

    fn purge_wfp(&self) -> OpsResult<WfpPurged> {
        let purged = r13_wfp::purge(r13_wfp::WfpMode::Installed)
            .map_err(|error| OpsError::Refused(format!("filtering-platform purge ({}): {error}", error.reason())))?;
        Ok(wfp_purged_of(&purged))
    }
}

/// The counts of a purge: filters deleted, and the sublayer and provider
/// when they were deleted (an object that was absent, or kept because
/// filters of another product sit in the sublayer, counts 0). Pure.
pub fn wfp_purged_of(purged: &r13_wfp::Purged) -> WfpPurged {
    let deleted = |fate: r13_wfp::ObjectFate| u32::from(fate == r13_wfp::ObjectFate::Deleted);
    WfpPurged {
        filters: u32::try_from(purged.filters_deleted).unwrap_or(u32::MAX),
        sublayers: deleted(purged.sublayer),
        providers: deleted(purged.provider),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "elevated local directory-security regression"]
    fn upgrade_can_reapply_security_to_system_owned_read_only_data_directory() {
        let ops = WindowsOps::new();
        assert!(ops.is_elevated().unwrap());
        enable_privileges(&["SeRestorePrivilege"]).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().join("target");
        let directory = root.join(format!("upgrade-security-{}", std::process::id()));
        assert!(!directory.exists());
        ops.secure_dir(&directory, "O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)").unwrap();
        let result = ops.secure_dir(&directory, crate::layout::DATA_SDDL);
        // Cleanup grants access only to this newly created test directory.
        ops.secure_dir(&directory, ROOT_SDDL).unwrap();
        fs::remove_dir(&directory).unwrap();
        result.expect("upgrade preserves the protected data ACL using restore access");
    }

    #[test]
    fn a_purge_counts_only_what_it_deleted() {
        use r13_wfp::{ObjectFate, Purged, WfpMode};
        let purged = |filters_deleted, sublayer, provider| Purged {
            mode: WfpMode::Installed,
            filters_deleted,
            filters_vanished: 0,
            sublayer,
            provider,
            foreign_filters_in_sublayer: 0,
            sublayer_names_other_provider: false,
        };
        assert_eq!(
            wfp_purged_of(&purged(8, ObjectFate::Deleted, ObjectFate::Deleted)),
            WfpPurged { filters: 8, sublayers: 1, providers: 1 }
        );
        assert_eq!(wfp_purged_of(&purged(0, ObjectFate::Absent, ObjectFate::Absent)), WfpPurged::default());
        assert_eq!(
            wfp_purged_of(&purged(2, ObjectFate::Kept, ObjectFate::Kept)),
            WfpPurged { filters: 2, sublayers: 0, providers: 0 }
        );
    }

    #[test]
    fn hresults_carry_win32_codes() {
        assert_eq!(win32_code(HRESULT(0x8007_0005_u32.cast_signed())), 5);
        assert_eq!(win32_code(HRESULT(0x8007_0420_u32.cast_signed())), 1056);
        assert_eq!(win32_code(HRESULT(0x8000_4005_u32.cast_signed())), 0x8000_4005);
    }

    #[test]
    fn registry_strings_round_trip() {
        let bytes = reg_bytes(r#""C:\Program Files\RADAR-13\radar13.exe" --background"#);
        assert_eq!(bytes.len() % 2, 0);
        assert_eq!(bytes.get(bytes.len() - 2..), Some(&[0u8, 0][..]), "NUL-terminated");
        assert_eq!(reg_text(&bytes), r#""C:\Program Files\RADAR-13\radar13.exe" --background"#);
        assert_eq!(reg_text(&[0x41, 0, 0, 0, 0, 0]), "A", "every trailing NUL goes");
        assert_eq!(reg_text(&[0x41, 0, 0x42]), "A", "an odd last byte is ignored");
    }

    #[test]
    fn paths_compare_without_case_and_on_whole_segments() {
        let system = Path::new(r"C:\Windows\System32");
        assert!(is_within(Path::new(r"c:\windows\system32\KERNEL32.DLL"), system));
        assert!(is_within(Path::new(r"C:\Windows\System32\"), system));
        assert!(!is_within(Path::new(r"C:\Windows\System32x\a.dll"), system));
        assert!(!is_within(Path::new(r"D:\pkg\version.dll"), system));
    }

    #[test]
    fn ctl_answers_are_read_from_their_json_line() {
        let ok = "{\"type\":\"ctl_connected\"}\n{\"type\":\"ctl_scan_events\",\"ok\":true,\"reason\":null}\n";
        assert_eq!(parse_ctl_answer(ok, Some(0)), Ok(ServiceAnswer { ok: true, reason: None }));
        let refused = "{\"type\":\"ctl_scan_events\",\"ok\":false,\"reason\":\"not_set_by_radar13\"}";
        assert_eq!(
            parse_ctl_answer(refused, Some(1)),
            Ok(ServiceAnswer { ok: false, reason: Some("not_set_by_radar13".to_string()) })
        );
        let error = "{\"type\":\"ctl_error\",\"error\":\"connect: the pipe does not exist\"}";
        assert!(matches!(parse_ctl_answer(error, Some(1)), Err(OpsError::Refused(text)) if text.contains("connect")));
        assert!(
            matches!(parse_ctl_answer("garbage", Some(1)), Err(OpsError::Refused(text)) if text.contains("exit code 1"))
        );
    }

    #[test]
    fn relative_paths_are_refused_before_any_call() {
        let ops = WindowsOps::new();
        for relative in [Path::new("payload"), Path::new(r"pkg\payload.sha256"), Path::new(r"\pkg")] {
            assert!(matches!(ops.dir_facts(relative), Err(OpsError::Invalid(_))), "{}", relative.display());
            assert!(matches!(ops.read_file(relative, 10), Err(OpsError::Invalid(_))));
            assert!(matches!(ops.list_tree(relative, 10), Err(OpsError::Invalid(_))));
        }
        assert!(matches!(wide_str("a\0b"), Err(OpsError::Invalid(_))));
    }

    /// A fresh folder below the OS temp folder, removed by the test.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r13-setup-real-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp folder");
        dir
    }

    #[test]
    fn file_operations_on_a_temp_folder() {
        let ops = WindowsOps::new();
        let dir = scratch("files");
        let source = dir.join("a.txt");
        fs::write(&source, b"payload").expect("write");
        assert_eq!(ops.dir_facts(&dir).map(|facts| facts.kind), Ok(PathKind::Dir));
        assert_eq!(ops.dir_facts(&source).map(|facts| facts.kind), Ok(PathKind::File));
        assert_eq!(ops.dir_facts(&dir.join("missing")), Ok(DirFacts::MISSING));
        let digest = ops.hash_file(&source).expect("hash");
        assert_eq!(digest.size, 7);
        assert_eq!(digest.sha256, <[u8; 32]>::from(Sha256::digest(b"payload")));
        assert_eq!(ops.read_file(&source, 7).as_deref(), Ok(&b"payload"[..]));
        assert!(matches!(ops.read_file(&source, 6), Err(OpsError::Invalid(_))), "longer than the cap");
        ops.create_dir(&dir.join("sub")).expect("create_dir");
        assert!(ops.create_dir(&dir.join("sub")).is_err(), "an existing folder is refused");
        ops.copy_file(&source, &dir.join("sub").join("b.txt"), &digest).expect("copy");
        assert!(ops.copy_file(&source, &dir.join("sub").join("b.txt"), &digest).is_err(), "no overwrite");
        // A source that is not what was checked is never copied, not even in part.
        let other = FileDigest { size: 7, sha256: [0; 32] };
        assert!(matches!(ops.copy_file(&source, &dir.join("c.txt"), &other), Err(OpsError::Refused(_))));
        assert!(!dir.join("c.txt").exists());
        ops.rename(&dir.join("sub"), &dir.join("moved")).expect("rename");
        assert!(ops.rename(&dir.join("moved"), &source).is_err(), "no replace");
        let listed = ops.list_tree(&dir, 10).expect("list");
        let mut names: Vec<&str> = listed.iter().map(|entry| entry.relative.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["a.txt", "moved/b.txt"]);
        let log = dir.join("setup.log");
        ops.append_log(&log, "one\n", 8).expect("log");
        ops.append_log(&log, "two\n", 8).expect("log");
        ops.append_log(&log, "three\n", 8).expect("log rotates at the cap");
        assert_eq!(fs::read(&log).ok().as_deref(), Some(&b"three\n"[..]));
        assert_eq!(fs::read(dir.join("setup.log.1")).ok().as_deref(), Some(&b"one\ntwo\n"[..]));
        let mut scheduled = Vec::new();
        let removed = remove_tree_with(&dir, &mut recorder(&mut scheduled)).expect("remove");
        assert!(removed.at_reboot.is_empty() && scheduled.is_empty());
        assert_eq!(removed.removed, 6, "4 files and 2 folders");
        assert!(!dir.exists());
    }

    /// The scheduling at restart of the tests: records, never writes the
    /// machine-wide restart list.
    fn recorder(into: &mut Vec<PathBuf>) -> impl FnMut(&Path) -> OpsResult<()> + '_ {
        |path: &Path| {
            into.push(path.to_path_buf());
            Ok(())
        }
    }

    #[test]
    fn a_running_program_moves_aside_and_its_folder_is_free_at_once() {
        let dir = scratch("tomb");
        let tree = dir.join("RADAR-13");
        fs::create_dir_all(tree.join("bin")).expect("folders");
        fs::write(tree.join("readme.txt"), b"x").expect("write");
        let program = tree.join("bin").join("busy.exe");
        fs::copy(system_dir().expect("System32").join("cmd.exe"), &program).expect("copy cmd.exe");
        // A console program waiting for its standard input: its image is in use.
        let mut child = Command::new(&program)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW.0)
            .spawn()
            .expect("start the copy");
        let mut scheduled = Vec::new();
        let result = remove_tree_with(&tree, &mut recorder(&mut scheduled));
        let _ = child.kill();
        let _ = child.wait();
        let removed = result.expect("remove");
        let tomb = dir.join("RADAR-13.removed-1");
        assert!(!tree.exists(), "the tree's own path is free at once");
        assert_eq!(removed.tombstone.as_deref(), Some(tomb.as_path()));
        assert_eq!(scheduled, vec![tomb.join("1-busy.exe"), tomb.clone()], "files first, then their folder");
        assert_eq!(removed.at_reboot, scheduled);
        assert_eq!(removed.left_in_place, 0);
        // A second removal next to the first tombstone takes the next number.
        fs::create_dir_all(&tree).expect("again");
        assert_eq!(create_tombstone(&tree).expect("second tombstone"), dir.join("RADAR-13.removed-2"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_cannot_be_moved_either_stays_in_place_until_the_restart() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("stuck");
        let tree = dir.join("RADAR-13");
        fs::create_dir_all(&tree).expect("folder");
        let held = tree.join("held.dat");
        fs::write(&held, b"x").expect("write");
        // Opened without FILE_SHARE_DELETE: neither deleted nor renamed.
        let handle = OpenOptions::new().read(true).share_mode(0).open(&held).expect("hold");
        let mut scheduled = Vec::new();
        let result = remove_tree_with(&tree, &mut recorder(&mut scheduled));
        drop(handle);
        let removed = result.expect("remove");
        assert_eq!(scheduled, vec![held.clone(), tree.clone()], "the file and the folder above it, in place");
        assert_eq!(removed.left_in_place, 2);
        assert_eq!(removed.tombstone, None, "an unused tombstone is removed again");
        assert!(!dir.join("RADAR-13.removed-1").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_is_sent_only_to_a_service_that_can_take_it() {
        assert_eq!(stop_step(SERVICE_STOPPED.0), StopStep::Done);
        for pending in [2, 3, 5, 6] {
            assert_eq!(stop_step(pending), StopStep::Wait, "state {pending}");
        }
        assert_eq!(stop_step(SERVICE_RUNNING.0), StopStep::SendStop);
        assert_eq!(stop_step(7), StopStep::SendStop, "paused");
    }

    #[test]
    fn listing_stops_after_the_cap_and_at_the_depth_limit() {
        let ops = WindowsOps::new();
        let dir = scratch("caps");
        for index in 0..5 {
            fs::write(dir.join(format!("{index}.txt")), b"x").expect("write");
        }
        assert_eq!(ops.list_tree(&dir, 3).map(|list| list.len()), Ok(4), "cap + 1 entries signal the overflow");
        assert_eq!(ops.list_tree(&dir, 5).map(|list| list.len()), Ok(5));
        let mut deep = dir.join("d");
        for _ in 0..=MAX_TREE_DEPTH {
            deep = deep.join("d");
        }
        fs::create_dir_all(&deep).expect("deep folders");
        assert!(matches!(ops.list_tree(&dir, 10_000), Err(OpsError::Refused(text)) if text.contains("deeper")));
        assert!(matches!(ops.untrusted_below(&dir, 10_000), Err(OpsError::Refused(text)) if text.contains("deeper")));
        assert!(matches!(ops.untrusted_below(&dir, 3), Err(OpsError::Refused(text)) if text.contains("more than 3")));
        let mut scheduled = Vec::new();
        assert!(matches!(
            remove_tree_with(&dir, &mut recorder(&mut scheduled)),
            Err(OpsError::Refused(text)) if text.contains("deeper")
        ));
        assert!(scheduled.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
