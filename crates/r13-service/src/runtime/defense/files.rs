//! Bounded, asynchronous directory metadata notifications. File contents and actors are not inferred.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use r13_model::{SecurityEvent, SecurityEventKind, SecurityFlag, SecurityOrigin};
use r13_winsec::handle::OwnedHandle;
use windows::Win32::Foundation::{ERROR_IO_INCOMPLETE, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, GetLastError, HANDLE};
use windows::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_WOW64_64KEY, RegEnumKeyExW};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent};
use windows::Win32::UI::Shell::{
    FOLDERID_PublicDesktop, FOLDERID_PublicDocuments, KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath,
};
use windows::core::{GUID, PCWSTR, PWSTR};

const MAX_WATCHES: usize = 32;
const MAX_PROFILE_KEYS: u32 = 256;
const MAX_PATHS: usize = 2_048;
const BUFFER_BYTES: usize = 64 * 1024;
const WINDOW_MS: u64 = 10_000;
const COOLDOWN_MS: u64 = 30_000;
const REPARSE_POINT: u32 = 0x400;
const DIRECTORY: u32 = 0x10;
const ADDED: u32 = 1;
const REMOVED: u32 = 2;
const MODIFIED: u32 = 3;
const RENAMED_OLD: u32 = 4;
const RENAMED_NEW: u32 = 5;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        creation: u32,
        flags: u32,
        template: HANDLE,
    ) -> HANDLE;
    fn ReadDirectoryChangesW(
        directory: HANDLE,
        buffer: *mut c_void,
        length: u32,
        subtree: i32,
        filter: u32,
        returned: *mut u32,
        overlapped: *mut OVERLAPPED,
        completion: *const c_void,
    ) -> i32;
    fn GetWindowsDirectoryW(buffer: *mut u16, length: u32) -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn os_error(operation: &str, code: u32) -> String {
    format!("file_activity.{operation}_{code}")
}

#[derive(Debug, PartialEq, Eq)]
struct Notification {
    action: u32,
    path: String,
}

fn notifications(bytes: &[u8]) -> Result<Vec<Notification>, String> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    loop {
        let header = bytes
            .get(offset..offset.checked_add(12).ok_or("file_activity.invalid_notification")?)
            .ok_or("file_activity.invalid_notification")?;
        let number = |start| u32::from_le_bytes(header[start..start + 4].try_into().expect("four-byte header field"));
        let (next, action, length) = (number(0) as usize, number(4), number(8) as usize);
        if length == 0 || length & 1 != 0 || !(ADDED..=RENAMED_NEW).contains(&action) {
            return Err("file_activity.invalid_notification".into());
        }
        let end = offset
            .checked_add(12)
            .and_then(|start| start.checked_add(length))
            .ok_or("file_activity.invalid_notification")?;
        let raw = bytes.get(offset + 12..end).ok_or("file_activity.invalid_notification")?;
        let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        let path = String::from_utf16(&units).map_err(|_| "file_activity.invalid_path_encoding")?;
        let path = path.replace('/', "\\");
        if path.len() > 4096
            || path.starts_with('\\')
            || path.contains('\0')
            || path.as_bytes().get(1) == Some(&b':')
            || path.split('\\').any(|part| part == ".." || part.is_empty())
        {
            return Err("file_activity.invalid_relative_path".into());
        }
        entries.push(Notification { action, path });
        if entries.len() > 4096 {
            return Err("file_activity.notification_capacity".into());
        }
        if next == 0 {
            return Ok(entries);
        }
        if next & 3 != 0 || next < 12 + length {
            return Err("file_activity.invalid_notification_chain".into());
        }
        offset = offset.checked_add(next).ok_or("file_activity.invalid_notification_chain")?;
    }
}

#[derive(Clone, Debug, Default)]
struct Mutation {
    last: u64,
    write: Option<u64>,
    rename: Option<u64>,
    delete: Option<u64>,
    extension: Option<u64>,
}

#[derive(Debug, Default)]
struct Burst {
    paths: BTreeMap<String, Mutation>,
    old_name: Option<(u64, String)>,
    emitted: Option<u64>,
}

fn extension(path: &str) -> Option<&str> {
    let leaf = path.rsplit('\\').next()?;
    let (stem, extension) = leaf.rsplit_once('.')?;
    (!stem.is_empty() && !extension.is_empty()).then_some(extension)
}

impl Burst {
    fn observe(&mut self, now: u64, notification: Notification) -> Result<(), String> {
        self.prune(now);
        if notification.action == RENAMED_OLD {
            self.old_name = Some((now, notification.path.to_lowercase()));
            return Ok(());
        }
        let old = self.old_name.take().filter(|(at, _)| now.saturating_sub(*at) <= 2_000).map(|(_, name)| name);
        let path = notification.path.to_lowercase();
        if self.paths.len() >= MAX_PATHS && !self.paths.contains_key(&path) {
            return Err("file_activity.aggregation_capacity".into());
        }
        let mutation = self.paths.entry(path.clone()).or_default();
        mutation.last = now;
        match notification.action {
            ADDED | MODIFIED => mutation.write = Some(now),
            REMOVED => mutation.delete = Some(now),
            RENAMED_NEW => {
                mutation.rename = Some(now);
                if old.is_some_and(|old| extension(&old) != extension(&path)) {
                    mutation.extension = Some(now);
                }
            }
            _ => return Err("file_activity.invalid_action".into()),
        }
        Ok(())
    }

    fn prune(&mut self, now: u64) {
        let since = now.saturating_sub(WINDOW_MS);
        self.paths.retain(|_, value| value.last >= since);
        if self.old_name.as_ref().is_some_and(|(at, _)| now.saturating_sub(*at) > 2_000) {
            self.old_name = None;
        }
    }

    fn event(&mut self, now: u64, root: &Path) -> Option<SecurityEvent> {
        self.prune(now);
        if self.emitted.is_some_and(|at| now.saturating_sub(at) < COOLDOWN_MS) {
            return None;
        }
        let since = now.saturating_sub(WINDOW_MS);
        let active = |at: Option<u64>| at.is_some_and(|at| at >= since);
        let writes = self.paths.values().filter(|value| active(value.write)).count();
        let deletes = self.paths.values().filter(|value| active(value.delete)).count();
        let renames = self.paths.values().filter(|value| active(value.rename)).count();
        let extensions = self.paths.values().filter(|value| active(value.extension)).count();
        if self.paths.len() < 32 || (deletes < 24 && extensions < 16 && renames < 64 && writes < 128) {
            return None;
        }
        let directories: BTreeSet<&str> =
            self.paths.keys().map(|path| path.rsplit_once('\\').map_or("", |(parent, _)| parent)).collect();
        let mut event =
            SecurityEvent::new(SecurityEventKind::FileMutation, root.to_string_lossy(), SecurityOrigin::FileWatch);
        event.count = self.paths.len() as u32;
        event.after = Some(format!(
            "window_ms={WINDOW_MS};distinct_paths={};writes={writes};deletes={deletes};renames={renames};extension_changes={extensions};attribution=unknown",
            self.paths.len()
        ));
        event.flags = vec![SecurityFlag::HighVolume];
        if writes > 0 {
            event.flags.push(SecurityFlag::Write);
        }
        if deletes > 0 {
            event.flags.push(SecurityFlag::Delete);
        }
        if renames > 0 {
            event.flags.push(SecurityFlag::Rename);
        }
        if extensions > 0 {
            event.flags.push(SecurityFlag::ExtensionChanged);
        }
        if directories.len() > 1 {
            event.flags.push(SecurityFlag::MultipleDirectories);
        }
        self.emitted = Some(now);
        Some(event)
    }
}

struct DirectoryWatch {
    root: PathBuf,
    directory: OwnedHandle,
    event: OwnedHandle,
    overlapped: Box<OVERLAPPED>,
    buffer: Box<[u32]>,
    pending: bool,
    burst: Burst,
}

fn completed_notification_size(transferred: u32) -> Result<usize, String> {
    match transferred as usize {
        0 => Err("security.watch_overflow".into()),
        length if length > BUFFER_BYTES => Err("file_activity.invalid_transfer_size".into()),
        length => Ok(length),
    }
}

impl std::fmt::Debug for DirectoryWatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DirectoryWatch")
            .field("root", &self.root)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl DirectoryWatch {
    fn open(root: PathBuf) -> Result<Self, String> {
        let text = root.to_string_lossy();
        if expand_path(&text, &BTreeMap::new()).is_none() {
            return Err("file_activity.nonlocal_directory".into());
        }
        let drive = wide(&text.chars().take(3).collect::<String>());
        // SAFETY: drive is a terminated drive-root path; no contents are read.
        if !matches!(unsafe { GetDriveTypeW(drive.as_ptr()) }, 2 | 3 | 6) {
            return Err("file_activity.nonlocal_directory".into());
        }
        // Pin and reject reparse ancestors only while opening the subscription.
        // The resulting directory handle retains its object without locking
        // users' parent folders against later renames for the watch lifetime.
        let _parents = super::native::local_guard(&root).map_err(|reason| format!("file_activity.parent_{reason}"))?;
        let metadata = std::fs::symlink_metadata(&root)
            .map_err(|error| os_error("directory_metadata", error.raw_os_error().unwrap_or(0) as u32))?;
        if metadata.file_attributes() & (REPARSE_POINT | DIRECTORY) != DIRECTORY {
            return Err("file_activity.reparse_or_non_directory".into());
        }
        let name = wide(&root.to_string_lossy());
        // SAFETY: name is terminated, no security or template pointers are used;
        // FILE_LIST_DIRECTORY, shared read/write/delete and async reparse-safe flags.
        let handle = unsafe { CreateFileW(name.as_ptr(), 1, 7, std::ptr::null(), 3, 0x42200000, HANDLE::default()) };
        // SAFETY: a successful CreateFileW handle is fresh and owned by this watch.
        let directory = unsafe { OwnedHandle::from_raw(handle) }.ok_or_else(|| {
            // SAFETY: immediately reads the calling thread's last error.
            os_error("open", unsafe { GetLastError() }.0)
        })?;
        let mut information = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: this fresh handle pins the opened object; verify the actual
        // object's attributes as well as the pre-open path metadata.
        unsafe { GetFileInformationByHandle(directory.as_raw(), &mut information) }
            .map_err(|error| os_error("directory_identity", error.code().0 as u32))?;
        if information.dwFileAttributes & (REPARSE_POINT | DIRECTORY) != DIRECTORY {
            return Err("file_activity.reparse_or_non_directory".into());
        }
        // SAFETY: unnamed manual-reset event with no borrowed security attributes.
        let handle = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|error| os_error("event", error.code().0 as u32))?;
        // SAFETY: CreateEventW succeeded and returned a fresh owned handle.
        let event = unsafe { OwnedHandle::from_raw(handle) }.ok_or("file_activity.invalid_event")?;
        let mut watch = Self {
            root,
            directory,
            event,
            overlapped: Box::default(),
            buffer: vec![0u32; BUFFER_BYTES / 4].into_boxed_slice(),
            pending: false,
            burst: Burst::default(),
        };
        watch.queue()?;
        Ok(watch)
    }

    fn queue(&mut self) -> Result<(), String> {
        // SAFETY: event is a live manual-reset event owned by this watch.
        unsafe { ResetEvent(self.event.as_raw()) }.map_err(|error| os_error("reset", error.code().0 as u32))?;
        *self.overlapped = OVERLAPPED { hEvent: self.event.as_raw(), ..Default::default() };
        // SAFETY: both boxed allocations are stable until completion is collected,
        // including during Drop. 64 KiB is DWORD-aligned and within the API cap.
        let result = unsafe {
            ReadDirectoryChangesW(
                self.directory.as_raw(),
                self.buffer.as_mut_ptr().cast(),
                BUFFER_BYTES as u32,
                1,
                0x00000001 | 0x00000002 | 0x00000008 | 0x00000010,
                std::ptr::null_mut(),
                &mut *self.overlapped,
                std::ptr::null(),
            )
        };
        if result == 0 {
            // SAFETY: immediately reads this failed API call's error.
            return Err(os_error("subscribe", unsafe { GetLastError() }.0));
        }
        self.pending = true;
        Ok(())
    }

    fn read(&mut self) -> Result<Vec<Notification>, String> {
        let mut transferred = 0;
        // SAFETY: pending I/O owns the stable overlapped and buffer; this nonblocking
        // result query does not move or release either allocation.
        let result =
            unsafe { GetOverlappedResult(self.directory.as_raw(), &*self.overlapped, &mut transferred, false) };
        match result {
            Err(error) if error.code() == ERROR_IO_INCOMPLETE.to_hresult() => return Ok(Vec::new()),
            Err(error) => {
                self.pending = false;
                return Err(os_error("read", error.code().0 as u32));
            }
            Ok(()) => self.pending = false,
        }
        let length = completed_notification_size(transferred)?;
        // SAFETY: completed I/O initialized at most transferred bytes inside this
        // allocation. Copy before rearming, as the next request can complete at once.
        let bytes = unsafe { std::slice::from_raw_parts(self.buffer.as_ptr().cast::<u8>(), length) }.to_vec();
        self.queue()?;
        notifications(&bytes)
    }
}

impl Drop for DirectoryWatch {
    fn drop(&mut self) {
        if self.pending {
            // SAFETY: cancel exactly our operation, then collect its terminal
            // result before either boxed buffer can be freed (also on unwind).
            let _ = unsafe { CancelIoEx(self.directory.as_raw(), Some(&*self.overlapped)) };
            let mut transferred = 0;
            // SAFETY: overlapped remains alive and belongs to this directory handle.
            let _ = unsafe { GetOverlappedResult(self.directory.as_raw(), &*self.overlapped, &mut transferred, true) };
        }
    }
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    // SAFETY: known-folder GUID is valid; no user token is borrowed.
    let text = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None) }.ok()?;
    let mut length = 0;
    // SAFETY: a successful shell call returns a terminated CoTaskMem string.
    while length < 32_768 && unsafe { *text.0.add(length) } != 0 {
        length += 1;
    }
    let path = if length < 32_768 {
        // SAFETY: the range up to the found terminator is readable until freed below.
        Some(PathBuf::from(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text.0, length) })))
    } else {
        None
    };
    // SAFETY: the shell allocated text with CoTaskMemAlloc and it is freed once here.
    unsafe { CoTaskMemFree(Some(text.0.cast())) };
    path
}

fn user_sid(key: &str) -> bool {
    (key.starts_with("S-1-5-21-") || key.starts_with("S-1-12-1-"))
        && !key.ends_with("_Classes")
        && key.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-' || byte == b'S')
}

fn expand_path(raw: &str, variables: &BTreeMap<String, String>) -> Option<PathBuf> {
    let mut result = String::new();
    let mut rest = raw;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let end = tail.find('%')?;
        result.push_str(variables.get(&tail[..end].to_ascii_lowercase())?);
        rest = &tail[end + 1..];
        if result.len() > 4096 {
            return None;
        }
    }
    result.push_str(rest);
    let bytes = result.as_bytes();
    // Local absolute folders only: unsupported remote redirectors must not
    // turn a periodic read into an unbounded network operation.
    (bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && !result.contains('\0'))
    .then(|| PathBuf::from(result))
}

#[derive(Debug)]
struct Discovery {
    roots: Vec<PathBuf>,
    omitted: usize,
}

fn discover() -> Result<Discovery, String> {
    let mut roots = Vec::new();
    let mut omitted = 0;
    for id in [&FOLDERID_PublicDocuments, &FOLDERID_PublicDesktop] {
        if let Some(path) = known_folder(id) {
            roots.push(path);
        } else {
            omitted += 1;
        }
    }
    let mut windows = [0u16; 32_768];
    // SAFETY: windows is writable for the advertised length.
    let n = unsafe { GetWindowsDirectoryW(windows.as_mut_ptr(), windows.len() as u32) } as usize;
    if n < 2 || n >= windows.len() {
        return Err("file_activity.windows_directory_unavailable".into());
    }
    let drive = String::from_utf16_lossy(&windows[..2]);
    let mut complete = false;
    for index in 0..MAX_PROFILE_KEYS {
        let mut name = [0u16; 256];
        let mut length = name.len() as u32;
        // SAFETY: predefined HKU handle is valid; name and length are writable.
        let code = unsafe {
            RegEnumKeyExW(HKEY_USERS, index, Some(PWSTR(name.as_mut_ptr())), &mut length, None, None, None, None)
        };
        if code == ERROR_NO_MORE_ITEMS {
            complete = true;
            break;
        }
        if code != ERROR_SUCCESS {
            return Err(os_error("profile_enumeration", code.0));
        }
        let sid = String::from_utf16_lossy(&name[..length as usize]);
        if !user_sid(&sid) {
            continue;
        }
        let profile = super::native::reg_values(
            HKEY_LOCAL_MACHINE,
            &format!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\{sid}"),
            KEY_WOW64_64KEY,
        )
        .map_err(|error| format!("file_activity.profile_read:{error}"))?;
        let mut variables = BTreeMap::from([("systemdrive".into(), drive.clone())]);
        let Some(profile) = profile.get("ProfileImagePath").and_then(|raw| expand_path(raw, &variables)) else {
            omitted += 1;
            continue;
        };
        variables.insert("userprofile".into(), profile.to_string_lossy().into_owned());
        variables.insert("homedrive".into(), profile.to_string_lossy().chars().take(2).collect());
        variables.insert("homepath".into(), profile.to_string_lossy().chars().skip(2).collect());
        for branch in ["Environment", "Volatile Environment"] {
            let environment = super::native::reg_values(HKEY_USERS, &format!("{sid}\\{branch}"), KEY_WOW64_64KEY)
                .map_err(|error| format!("file_activity.user_environment:{error}"))?;
            for (key, value) in environment {
                if ["onedrive", "onedriveconsumer", "onedrivecommercial"].contains(&key.to_ascii_lowercase().as_str())
                    && let Some(path) = expand_path(&value, &variables)
                {
                    variables.insert(key.to_ascii_lowercase(), path.to_string_lossy().into_owned());
                }
            }
        }
        let shell = super::native::reg_values(
            HKEY_USERS,
            &format!("{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"),
            KEY_WOW64_64KEY,
        )
        .map_err(|error| format!("file_activity.shell_folders:{error}"))?;
        for (value, default) in [("Personal", "Documents"), ("Desktop", "Desktop")] {
            let path =
                shell.get(value).map(|raw| expand_path(raw, &variables)).unwrap_or_else(|| Some(profile.join(default)));
            if let Some(path) = path {
                roots.push(path);
            } else {
                omitted += 1;
            }
        }
    }
    if !complete {
        return Err("file_activity.profile_capacity".into());
    }
    let mut seen = BTreeSet::new();
    roots.retain(|path| seen.insert(path.to_string_lossy().to_lowercase()));
    if roots.len() > MAX_WATCHES {
        omitted += roots.len() - MAX_WATCHES;
        roots.truncate(MAX_WATCHES);
    }
    Ok(Discovery { roots, omitted })
}

/// Watches loaded user profiles and Public folders without creating documents.
#[derive(Debug)]
pub struct Watcher {
    watches: Vec<DirectoryWatch>,
    started: Instant,
    refreshed: Instant,
    omitted: usize,
}

impl Watcher {
    /// Opens existing user directories and queues nonblocking metadata reads.
    pub fn new() -> Result<Self, String> {
        let mut watcher = Self { watches: Vec::new(), started: Instant::now(), refreshed: Instant::now(), omitted: 0 };
        watcher.refresh()?;
        Ok(watcher)
    }

    /// Exact coverage counts, without pretending inaccessible folders are watched.
    pub fn detail(&self) -> String {
        format!("ReadDirectoryChangesW; watched={}; omitted={}; actor=unknown", self.watches.len(), self.omitted)
    }

    fn refresh(&mut self) -> Result<(), String> {
        let discovery = discover()?;
        let mut next = Vec::new();
        self.omitted = discovery.omitted;
        let mut first_error = None;
        for root in discovery.roots {
            if let Some(index) = self.watches.iter().position(|watch| watch.root == root) {
                next.push(self.watches.swap_remove(index));
                continue;
            }
            match DirectoryWatch::open(root) {
                Ok(watch) => next.push(watch),
                Err(error) => {
                    self.omitted += 1;
                    first_error.get_or_insert(error);
                }
            }
        }
        self.watches = next;
        self.refreshed = Instant::now();
        if self.watches.is_empty() {
            return Err(first_error.unwrap_or_else(|| "file_activity.no_accessible_directories".into()));
        }
        Ok(())
    }

    /// Drains available notifications once; pending I/O is never waited on here.
    pub fn poll(&mut self) -> Result<Vec<SecurityEvent>, String> {
        if self.refreshed.elapsed() >= Duration::from_secs(60) {
            self.refresh()?;
        }
        let now = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let mut events = Vec::new();
        for watch in &mut self.watches {
            for notification in watch.read()? {
                watch.burst.observe(now, notification)?;
            }
            if let Some(event) = watch.burst.event(now, &watch.root) {
                events.push(event);
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn notice(action: u32, path: impl Into<String>) -> Notification {
        Notification { action, path: path.into() }
    }

    #[test]
    fn repeated_edits_to_one_file_are_not_a_distinct_file_burst() {
        let mut burst = Burst::default();
        for at in 0..1000 {
            burst.observe(at, notice(MODIFIED, "a\\report.docx")).unwrap();
        }
        assert!(burst.event(1000, Path::new("C:\\Documents")).is_none());
        assert_eq!(burst.paths.len(), 1);
    }

    #[test]
    fn mass_deletes_remain_unattributed_and_expire_without_old_evidence() {
        let mut burst = Burst::default();
        for i in 0..32 {
            burst.observe(100, notice(REMOVED, format!("d{}\\file{i}.docx", i % 2))).unwrap();
        }
        let event = burst.event(100, Path::new("C:\\Documents")).unwrap();
        assert_eq!(event.process, None);
        assert_eq!(event.count, 32);
        assert!(event.has(SecurityFlag::Delete) && event.has(SecurityFlag::MultipleDirectories));
        assert!(burst.event(101, Path::new("C:\\Documents")).is_none(), "cooldown");
        assert!(burst.event(40_000, Path::new("C:\\Documents")).is_none(), "expired mutations");
    }

    #[test]
    fn rename_pairs_record_extension_changes_but_unpaired_names_do_not_invent_them() {
        let mut burst = Burst::default();
        for i in 0..32 {
            burst.observe(10, notice(RENAMED_OLD, format!("file{i}.docx"))).unwrap();
            burst.observe(11, notice(RENAMED_NEW, format!("file{i}.locked"))).unwrap();
        }
        let event = burst.event(11, Path::new("C:\\Documents")).unwrap();
        assert_eq!(event.count, 32);
        assert!(event.has(SecurityFlag::ExtensionChanged) && event.has(SecurityFlag::Rename));
        let mut unpaired = Burst::default();
        for i in 0..32 {
            unpaired.observe(0, notice(RENAMED_NEW, format!("file{i}.locked"))).unwrap();
        }
        assert!(unpaired.event(0, Path::new("C:\\Documents")).is_none());
    }

    #[test]
    fn bulk_writes_and_same_extension_renames_are_facts_without_encryption_claims() {
        let mut writes = Burst::default();
        for i in 0..127 {
            writes.observe(0, notice(MODIFIED, format!("file{i}.docx"))).unwrap();
        }
        assert!(writes.event(0, Path::new("C:\\Documents")).is_none());
        writes.observe(0, notice(MODIFIED, "file127.docx")).unwrap();
        let event = writes.event(0, Path::new("C:\\Documents")).unwrap();
        assert!(event.has(SecurityFlag::Write));
        assert!(!event.has(SecurityFlag::ExtensionChanged));
        let mut renamed = Burst::default();
        for i in 0..64 {
            renamed.observe(0, notice(RENAMED_OLD, format!("file{i}.docx"))).unwrap();
            renamed.observe(0, notice(RENAMED_NEW, format!("changed{i}.docx"))).unwrap();
        }
        let event = renamed.event(0, Path::new("C:\\Documents")).unwrap();
        assert!(event.has(SecurityFlag::Rename));
        assert!(!event.has(SecurityFlag::ExtensionChanged));
    }

    #[test]
    fn parser_accepts_real_layout_and_window_capacity_fails_explicitly() {
        let mut bytes = vec![0u8; 12];
        bytes[4..8].copy_from_slice(&MODIFIED.to_le_bytes());
        bytes[8..12].copy_from_slice(&12u32.to_le_bytes());
        for unit in "a.docx".encode_utf16() {
            bytes.extend(unit.to_le_bytes());
        }
        assert_eq!(notifications(&bytes).unwrap(), [notice(MODIFIED, "a.docx")]);
        let mut burst = Burst::default();
        for i in 0..MAX_PATHS {
            burst.observe(0, notice(MODIFIED, format!("file{i}"))).unwrap();
        }
        assert_eq!(burst.observe(0, notice(MODIFIED, "overflow")), Err("file_activity.aggregation_capacity".into()));
        burst.observe(WINDOW_MS + 1, notice(MODIFIED, "later")).unwrap();
        assert_eq!(burst.paths.len(), 1, "expired names release bounded storage");
    }

    #[test]
    fn notification_parser_rejects_truncation_traversal_and_odd_utf16() {
        assert!(notifications(&[0; 11]).is_err());
        for path in ["..\\outside.docx", "C:\\outside.docx", "\\outside.docx"] {
            let units: Vec<u16> = path.encode_utf16().collect();
            let mut bytes = vec![0u8; 12];
            bytes[4..8].copy_from_slice(&MODIFIED.to_le_bytes());
            bytes[8..12].copy_from_slice(&((units.len() * 2) as u32).to_le_bytes());
            for unit in units {
                bytes.extend(unit.to_le_bytes());
            }
            assert!(notifications(&bytes).is_err());
        }
        let mut bytes = vec![0; 13];
        bytes[4..8].copy_from_slice(&MODIFIED.to_le_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(notifications(&bytes).is_err());
    }

    #[test]
    fn loaded_profiles_and_redirected_paths_are_expanded_for_that_user() {
        let variables = BTreeMap::from([
            ("userprofile".into(), "D:\\Users\\Alice".into()),
            ("onedrive".into(), "D:\\Cloud\\Alice".into()),
        ]);
        assert_eq!(
            expand_path("%USERPROFILE%\\Documents", &variables),
            Some(PathBuf::from("D:\\Users\\Alice\\Documents"))
        );
        assert_eq!(expand_path("%OneDrive%\\Desktop", &variables), Some(PathBuf::from("D:\\Cloud\\Alice\\Desktop")));
        assert_eq!(expand_path("%UNKNOWN%\\Documents", &variables), None);
        assert_eq!(expand_path("\\\\remote\\share", &variables), None);
        assert!(user_sid("S-1-5-21-1-2-3-1001"));
        assert!(!user_sid("S-1-5-21-1-2-3-1001_Classes"));
        assert!(!user_sid("S-1-5-18"));
    }

    #[test]
    fn read_only_windows_watch_opens_and_cancels_without_creating_files() {
        match Watcher::new() {
            Ok(mut watcher) => {
                assert!(!watcher.watches.is_empty());
                eprintln!("file_activity read-only smoke: {}", watcher.detail());
                let events = watcher.poll().expect("new metadata subscriptions");
                assert!(
                    events.iter().all(|event| event.process.is_none() && event.origin == SecurityOrigin::FileWatch)
                );
            }
            Err(reason) => {
                eprintln!("file_activity read-only smoke unavailable: {reason}");
                assert!(reason.starts_with("file_activity."));
            }
        }
    }

    #[test]
    fn directory_subscription_rejects_a_junction_in_its_parent_chain() {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::System::IO::DeviceIoControl;

        struct TempTree(PathBuf);
        impl Drop for TempTree {
            fn drop(&mut self) {
                let allowed = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("target")
                    .join("defense");
                let (Ok(resolved), Ok(allowed)) = (self.0.canonicalize(), allowed.canonicalize()) else { return };
                if resolved.parent() != Some(allowed.as_path()) {
                    return;
                }
                // Remove the mount point itself before recursing over our own
                // private tree; its target is never traversed for cleanup.
                let _ = std::fs::remove_dir(self.0.join("redirect"));
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("target")
            .join("defense")
            .join(format!("watch-junction-{}", r13_winsec::random::nonce_hex(8).unwrap()));
        std::fs::create_dir_all(root.join("real").join("Documents")).unwrap();
        let tree = TempTree(root);
        let link = tree.0.join("redirect");
        let target = tree.0.join("real");
        std::fs::create_dir(&link).unwrap();
        let substitute: Vec<u16> = format!(r"\??\{}", target.display()).encode_utf16().collect();
        let print: Vec<u16> = target.to_string_lossy().encode_utf16().collect();
        let data_len = 8 + (substitute.len() + 1 + print.len() + 1) * 2;
        let mut bytes = vec![0u8; data_len + 8];
        bytes[..4].copy_from_slice(&0xa0000003u32.to_le_bytes()); // IO_REPARSE_TAG_MOUNT_POINT
        bytes[4..6].copy_from_slice(&(data_len as u16).to_le_bytes());
        bytes[10..12].copy_from_slice(&((substitute.len() * 2) as u16).to_le_bytes());
        bytes[12..14].copy_from_slice(&(((substitute.len() + 1) * 2) as u16).to_le_bytes());
        bytes[14..16].copy_from_slice(&((print.len() * 2) as u16).to_le_bytes());
        let mut at = 16;
        for unit in substitute.into_iter().chain(Some(0)).chain(print).chain(Some(0)) {
            bytes[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            at += 2;
        }
        let file = OpenOptions::new().write(true).share_mode(7).custom_flags(0x02200000).open(&link).unwrap();
        let mut returned = 0;
        // SAFETY: the handle addresses only our newly created temporary
        // directory. The buffer is a bounded mount-point REPARSE_DATA_BUFFER,
        // alive for this synchronous FSCTL_SET_REPARSE_POINT call.
        unsafe {
            DeviceIoControl(
                HANDLE(file.as_raw_handle()),
                0x000900a4,
                Some(bytes.as_ptr().cast()),
                bytes.len() as u32,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .expect("create the temporary directory junction");
        drop(file);
        let path = link.join("Documents");
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().file_attributes() & REPARSE_POINT,
            0,
            "the leaf itself is an ordinary directory"
        );
        assert_eq!(DirectoryWatch::open(path).unwrap_err(), "file_activity.parent_security.nonlocal_path");
        let mut direct = DirectoryWatch::open(target.join("Documents")).expect("direct local folder is watchable");
        assert!(direct.read().unwrap().is_empty(), "opening a new root invents no mutations");
        drop(direct);
        drop(tree);
    }

    #[test]
    fn zero_byte_completion_is_a_translated_loss_not_an_empty_success() {
        assert_eq!(completed_notification_size(0), Err(r13_model::reason::SECURITY_WATCH_OVERFLOW.into()));
        assert_eq!(completed_notification_size(BUFFER_BYTES as u32), Ok(BUFFER_BYTES));
        assert_eq!(
            completed_notification_size(BUFFER_BYTES as u32 + 1),
            Err("file_activity.invalid_transfer_size".into())
        );
        assert_eq!(completed_notification_size(u32::MAX), Err("file_activity.invalid_transfer_size".into()));
    }
}
