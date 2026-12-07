//! Process identity: instance keys, image paths, the initial process table.
//!
//! # Why a PID is not enough
//!
//! Windows reuses process ids. Everything here therefore works on a process
//! *handle* opened with `PROCESS_QUERY_LIMITED_INFORMATION`: while a handle is
//! open the kernel keeps the process object, so the PID cannot be given to
//! another process and every fact read through the handle describes the same
//! instance. The instance key is `(pid, creation FILETIME)`
//! ([`r13_model::ProcessKey`]).
//!
//! The one unavoidable race is the step *from a bare PID to a handle*: between
//! the moment something reported a PID and the moment `OpenProcess` runs, the
//! original process may have exited and the PID may have been reused.
//! [`upgrade_not_after`] narrows this: a process created after the event that
//! mentioned the PID cannot be the process the event was about.
//!
//! # PIDs with a low bit set
//!
//! Windows hands out PIDs that are multiples of 4, and when it looks a PID
//! up it ignores the two low bits ([`PID_ALIAS_BITS`]): `OpenProcess(4105)`
//! opens the process with PID 4104. Observed on Windows 11 build 26200 for
//! `OpenProcess` and `ProcessIdToSessionId`, with `pid | 1`, `pid | 2` and
//! `pid | 3` of the test process (test
//! `windows_looks_a_pid_with_a_low_bit_up_as_the_pid_without_it`). An answer
//! for such a number would therefore describe the process of another PID
//! while carrying the number the caller gave, and a key built from it would
//! never match the key of any event. So every lookup here that takes a PID
//! from the caller checks it first, before any system call:
//!
//! 1. PID 0 (the idle pseudo-process): [`WinError::InvalidArgument`];
//! 2. `pid & PID_ALIAS_BITS != 0`: [`WinError::AliasedPid`] from [`query`];
//!    `None` from [`upgrade`], [`upgrade_not_after`] and [`parent_key`]
//!    (whose answers are `Option`s); [`VisibilityUnknown::AliasedPid`] from
//!    [`window_visibility`] and `None` from [`has_visible_window`].
//!
//! PIDs the system hands out (a Toolhelp snapshot, a pipe's client PID, the
//! process ids in ETW events) are multiples of 4 and pass. A PID with a low
//! bit set comes from a caller's mistake or from input that did not come
//! from the system.
//!
//! # Algorithms
//!
//! * [`query`]: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, then through
//!   that one handle: creation time (`GetProcessTimes`), exit code
//!   (`GetExitCodeProcess`), image path (`QueryFullProcessImageNameW`, Win32
//!   format), parent PID (`NtQueryInformationProcess(ProcessBasicInformation)`),
//!   session and user SID (the process token, when it can be opened;
//!   `ProcessIdToSessionId` otherwise).
//! * [`snapshot_all`]: one Toolhelp snapshot of all processes; for each entry
//!   a best-effort [`query`]. Entries that cannot be opened keep a *weak* key
//!   (creation time 0) and the bare executable name from the snapshot.
//! * [`window_visibility`]: whether each process of a set shows a window on
//!   the caller's desktop, from one desktop scan; see the function.
//!   [`has_visible_window`] is the single-PID form.
//!
//! # Limits
//!
//! * `parent_pid` is the PID the creator had when the process was created.
//!   The creator may have exited since and the PID may now belong to an
//!   unrelated process; use [`parent_key`] which refuses a "parent" that is
//!   younger than its child.
//! * A process can be opened only if its security descriptor admits the
//!   caller. From an unelevated process most services cannot be opened; from
//!   LocalSystem practically everything can, except that the token of a
//!   protected process may still refuse.
//! * The image path is the path the image was mapped from, as the kernel
//!   reports it now; it says nothing about what code runs inside the process.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;

use r13_model::ProcessKey;
use serde::{Deserialize, Serialize};
use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, FILETIME, HWND, LPARAM, SetLastError,
    WIN32_ERROR,
};
use windows::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD,
    THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, FindWindowExW, GUITHREADINFO, GetGUIThreadInfo, GetWindowThreadProcessId,
    IsWindowVisible,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::error::WinError;
use crate::handle::OwnedHandle;
use crate::token::{TokenInfo, process_token};
use crate::util::{filetime_to_u64, from_wide_until_nul};

/// Most processes [`snapshot_all`] returns. Beyond this the table is cut and
/// [`ProcessTable::truncated`] is set.
pub const MAX_SNAPSHOT_PROCESSES: usize = 65_536;

/// Most distinct PIDs one [`window_visibility`] call examines. Equal to
/// [`MAX_SNAPSHOT_PROCESSES`], so a whole process table fits into one call.
/// Further distinct PIDs are answered [`VisibilityUnknown::NotExamined`] and
/// set [`VisibilityScan::truncated`].
pub const MAX_VISIBILITY_PIDS: usize = MAX_SNAPSHOT_PROCESSES;

/// Most top-level windows one walk of [`window_visibility`] collects per
/// pass. A desktop has a few hundred; one with more is answered "scan
/// incomplete" rather than walked without end.
pub const MAX_TOP_LEVEL_WINDOWS: usize = 100_000;

/// Most window scans one [`window_visibility`] call attempts. A walk is
/// repeated only when a window vanished under it; three attempts make a
/// desktop that changes continuously cost a bounded time.
pub const SCAN_ATTEMPTS: usize = 3;

/// Most entries of the system-wide thread list [`window_visibility`] reads
/// (a busy machine has a few thousand threads).
pub const MAX_THREADS_SCANNED: usize = 1_000_000;

/// The two low bits of a PID: `0b11`. Windows hands out PIDs that are
/// multiples of 4 and ignores these bits when it looks a PID up, so a PID
/// with either of them set is refused by every lookup of this module (module
/// documentation, *PIDs with a low bit set*).
pub const PID_ALIAS_BITS: u32 = 0b11;

/// Exit code Windows reports for a process that has not exited (`STILL_ACTIVE`).
const STILL_ACTIVE: u32 = 259;

/// Longest image path in UTF-16 units (the NT limit).
const MAX_IMAGE_PATH_CHARS: usize = 32_768;

/// What could be learned about one process instance at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    /// Instance key. *Weak* (`created == 0`) when the process could not be
    /// opened; a weak key must not be used to attribute anything.
    pub key: ProcessKey,
    /// PID of the creator at creation time. See the module limits.
    pub parent_pid: Option<u32>,
    /// Full Win32 path of the image (`C:\…\x.exe`), when it could be read.
    pub image: Option<String>,
    /// File name of the image: the last component of `image`, or the bare
    /// name from the process list when the path is unknown.
    pub name: Option<String>,
    /// Terminal Services session of the process.
    pub session: u32,
    /// String SID of the user of the process token, when the token could be opened.
    pub user_sid: Option<String>,
    /// Exit code when the process had already exited at query time (its
    /// object was still alive because somebody holds a handle); `None` while
    /// it is running. A process that exits with code 259 is indistinguishable
    /// from a running one through this field.
    pub exit_code: Option<u32>,
}

/// Result of [`snapshot_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessTable {
    /// One entry per process, in the order the system listed them.
    pub processes: Vec<ProcessSnapshot>,
    /// The list was cut at [`MAX_SNAPSHOT_PROCESSES`]; more processes exist.
    pub truncated: bool,
}

/// Steps 1 and 2 of *PIDs with a low bit set*: refuses PID 0 and a PID with
/// a bit of [`PID_ALIAS_BITS`] set, without a system call.
pub(crate) fn check_pid(pid: u32) -> Result<(), WinError> {
    if pid == 0 {
        return Err(WinError::InvalidArgument { what: "PID 0 is the idle pseudo-process" });
    }
    if pid & PID_ALIAS_BITS != 0 {
        return Err(WinError::AliasedPid { pid });
    }
    Ok(())
}

/// Opens a process for limited queries. The handle pins the PID for as long as it lives.
/// The PID is checked first ([`check_pid`]).
pub(crate) fn open_limited(pid: u32) -> Result<OwnedHandle, WinError> {
    check_pid(pid)?;
    open_unchecked(pid)
}

/// `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` without the PID check;
/// only [`open_limited`] and the test that measures the aliasing call it.
fn open_unchecked(pid: u32) -> Result<OwnedHandle, WinError> {
    // SAFETY: plain call; no pointers are passed.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|error| WinError::from_win("OpenProcess", &error))?;
    // SAFETY: OpenProcess succeeded, so `raw` is a fresh handle we own.
    unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "OpenProcess", what: "null handle on success" })
}

/// Creation time of the process behind `process`, as FILETIME ticks.
pub(crate) fn creation_time(process: &OwnedHandle) -> Result<u64, WinError> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the handle is valid for the call and all four out pointers are valid for writes.
    unsafe { GetProcessTimes(process.as_raw(), &mut created, &mut exited, &mut kernel, &mut user) }
        .map_err(|error| WinError::from_win("GetProcessTimes", &error))?;
    let ticks = filetime_to_u64(created);
    if ticks == 0 {
        // 0 is reserved by the model for "unknown"; the kernel never reports it for a real process.
        return Err(WinError::Unexpected { api: "GetProcessTimes", what: "zero creation time" });
    }
    Ok(ticks)
}

/// Full Win32 image path of the process behind `process`.
pub(crate) fn image_path(process: &OwnedHandle) -> Result<String, WinError> {
    let mut capacity = 1024usize;
    loop {
        let mut buffer = vec![0u16; capacity];
        let mut length = u32::try_from(capacity).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is writable for `length` UTF-16 units and outlives the call.
        let result = unsafe {
            QueryFullProcessImageNameW(process.as_raw(), PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut length)
        };
        match result {
            Ok(()) => {
                let written = buffer.get(..length as usize).ok_or(WinError::Unexpected {
                    api: "QueryFullProcessImageNameW",
                    what: "reported more characters than the buffer holds",
                })?;
                let path = from_wide_until_nul(written);
                if path.is_empty() {
                    return Err(WinError::Unexpected { api: "QueryFullProcessImageNameW", what: "empty path" });
                }
                return Ok(path);
            }
            Err(error) => {
                let error = WinError::from_win("QueryFullProcessImageNameW", &error);
                if error.is_win32(ERROR_INSUFFICIENT_BUFFER) && capacity < MAX_IMAGE_PATH_CHARS {
                    capacity = MAX_IMAGE_PATH_CHARS;
                } else {
                    return Err(error);
                }
            }
        }
    }
}

fn exit_code(process: &OwnedHandle) -> Option<u32> {
    let mut code = 0u32;
    // SAFETY: the handle is valid for the call and `code` is valid for writes.
    unsafe { GetExitCodeProcess(process.as_raw(), &mut code) }.ok()?;
    if code == STILL_ACTIVE { None } else { Some(code) }
}

fn parent_pid_of(process: &OwnedHandle) -> Option<u32> {
    let mut basic = PROCESS_BASIC_INFORMATION::default();
    let mut returned = 0u32;
    // SAFETY: `basic` is writable for its own size, which is the size passed.
    let status = unsafe {
        NtQueryInformationProcess(
            process.as_raw(),
            ProcessBasicInformation,
            std::ptr::addr_of_mut!(basic).cast::<c_void>(),
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut returned,
        )
    };
    if status.is_err() || returned as usize != std::mem::size_of::<PROCESS_BASIC_INFORMATION>() {
        return None;
    }
    u32::try_from(basic.InheritedFromUniqueProcessId).ok()
}

/// Terminal Services session of a PID, looked up by number (not through a
/// handle). The PID is checked first ([`check_pid`]).
pub(crate) fn session_of_pid(pid: u32) -> Result<u32, WinError> {
    check_pid(pid)?;
    session_of_pid_unchecked(pid)
}

/// `ProcessIdToSessionId` without the PID check; only [`session_of_pid`] and
/// the test that measures the aliasing call it.
fn session_of_pid_unchecked(pid: u32) -> Result<u32, WinError> {
    let mut session = 0u32;
    // SAFETY: `session` is valid for writes.
    unsafe { ProcessIdToSessionId(pid, &mut session) }
        .map_err(|error| WinError::from_win("ProcessIdToSessionId", &error))?;
    Ok(session)
}

fn file_name_of(path: &str) -> Option<String> {
    path.rsplit(['\\', '/']).next().filter(|name| !name.is_empty()).map(str::to_string)
}

/// Reads everything [`ProcessSnapshot`] holds through one already-open handle.
fn snapshot_through(pid: u32, process: &OwnedHandle) -> Result<ProcessSnapshot, WinError> {
    let created = creation_time(process)?;
    let image = image_path(process).ok();
    let token = process_token(process).ok().and_then(|token| TokenInfo::from_token(&token).ok());
    let session = match &token {
        Some(token) => token.session,
        None => session_of_pid(pid)?,
    };
    Ok(ProcessSnapshot {
        key: ProcessKey::new(pid, created),
        parent_pid: parent_pid_of(process),
        name: image.as_deref().and_then(file_name_of),
        image,
        session,
        user_sid: token.map(|token| token.user_sid),
        exit_code: exit_code(process),
    })
}

/// Describes the process that has `pid` right now.
///
/// All facts are read through a single handle, so they describe one and the
/// same instance. Fails when the process does not exist or cannot be opened
/// (`ERROR_INVALID_PARAMETER`, `ERROR_ACCESS_DENIED`). Fields that are
/// individually unreadable stay `None`; nothing is guessed.
///
/// Refused before any system call: PID 0 ([`WinError::InvalidArgument`])
/// and a PID with either of its two low bits set ([`WinError::AliasedPid`]),
/// which Windows would answer for `pid & !3` (module documentation).
pub fn query(pid: u32) -> Result<ProcessSnapshot, WinError> {
    let process = open_limited(pid)?;
    snapshot_through(pid, &process)
}

/// Lists all processes for the initial process table. Best effort.
///
/// The Toolhelp snapshot is taken at one instant; the per-process details are
/// read afterwards, one process at a time, so the table is not a consistent
/// cut: a process may exit in between (it is then omitted if not even its
/// session can be read) and a process started after the snapshot is absent.
/// The idle pseudo-process (PID 0) is omitted. An entry whose process cannot
/// be opened carries a weak key, the parent PID and bare name from the
/// snapshot, and the session from `ProcessIdToSessionId`.
///
/// If the PID of a listed process was reused between the snapshot and the
/// open, the entry describes the new process (exact key, its own image); the
/// snapshot's parent PID and name are not mixed into it.
pub fn snapshot_all() -> Result<ProcessTable, WinError> {
    // SAFETY: plain call; the returned handle is owned by us.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|error| WinError::from_win("CreateToolhelp32Snapshot", &error))?;
    // SAFETY: the call succeeded, so `raw` is a fresh handle we own.
    let snapshot = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "CreateToolhelp32Snapshot", what: "invalid handle on success" })?;

    let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    // SAFETY: `entry` has dwSize set and is valid for writes.
    let mut step = unsafe { Process32FirstW(snapshot.as_raw(), &mut entry) };
    let mut processes = Vec::new();
    let mut truncated = false;
    loop {
        match step {
            Ok(()) => {}
            Err(error) => {
                let error = WinError::from_win("Process32NextW", &error);
                if error.is_win32(ERROR_NO_MORE_FILES) {
                    break;
                }
                return Err(error);
            }
        }
        if processes.len() >= MAX_SNAPSHOT_PROCESSES {
            truncated = true;
            break;
        }
        if let Some(described) = describe_entry(&entry) {
            processes.push(described);
        }
        // SAFETY: `entry` keeps its dwSize and is valid for writes.
        step = unsafe { Process32NextW(snapshot.as_raw(), &mut entry) };
    }
    Ok(ProcessTable { processes, truncated })
}

fn describe_entry(entry: &PROCESSENTRY32W) -> Option<ProcessSnapshot> {
    let pid = entry.th32ProcessID;
    if pid == 0 {
        return None;
    }
    if let Ok(process) = open_limited(pid)
        && let Ok(snapshot) = snapshot_through(pid, &process)
    {
        return Some(snapshot);
    }
    let session = session_of_pid(pid).ok()?;
    let name = from_wide_until_nul(&entry.szExeFile);
    Some(ProcessSnapshot {
        key: ProcessKey::weak(pid),
        parent_pid: Some(entry.th32ParentProcessID),
        image: None,
        name: if name.is_empty() { None } else { Some(name) },
        session,
        user_sid: None,
        exit_code: None,
    })
}

/// Completes or confirms a process key against the process that has that PID now.
///
/// * weak key in: returns the exact key of the live process with that PID;
/// * exact key in: returns it unchanged if the process with that PID still
///   has that creation time, `None` if the PID now belongs to another instance.
///
/// `None` also when the process cannot be opened (gone or access denied),
/// and for PID 0 or a PID with a bit of [`PID_ALIAS_BITS`] set, which are
/// refused before any system call.
///
/// For a weak key this answers "who has this PID *now*", which is not
/// necessarily who had it when the key was produced; prefer
/// [`upgrade_not_after`] whenever the time of the originating event is known.
pub fn upgrade(key: ProcessKey) -> Option<ProcessKey> {
    let process = open_limited(key.pid).ok()?;
    let created = creation_time(&process).ok()?;
    reconcile(key, created, None)
}

/// As [`upgrade`] (including the refusal of PID 0 and of a PID with a low
/// bit set), and additionally refuses a process created after
/// `event_filetime` (FILETIME ticks, UTC): such a process cannot be the one an
/// event at that time referred to, so the PID has been reused.
///
/// The comparison uses wall-clock time on both sides; a clock step between
/// the event and the process creation can defeat it in either direction.
pub fn upgrade_not_after(key: ProcessKey, event_filetime: u64) -> Option<ProcessKey> {
    let process = open_limited(key.pid).ok()?;
    let created = creation_time(&process).ok()?;
    reconcile(key, created, Some(event_filetime))
}

/// Pure decision behind [`upgrade`] / [`upgrade_not_after`].
fn reconcile(key: ProcessKey, live_created: u64, not_after: Option<u64>) -> Option<ProcessKey> {
    if live_created == 0 {
        return None;
    }
    if key.is_exact() && key.created != live_created {
        return None;
    }
    if let Some(limit) = not_after
        && live_created > limit
    {
        return None;
    }
    Some(ProcessKey::new(key.pid, live_created))
}

/// Resolves the parent of `child` to an exact key, or `None` when it cannot be trusted.
///
/// The process that currently has `child.parent_pid` is accepted only if it
/// was created no later than the child: a younger process took over a
/// recycled PID and is not the parent. Returns `None` for a weak child key.
pub fn parent_key(child: &ProcessSnapshot) -> Option<ProcessKey> {
    if !child.key.is_exact() {
        return None;
    }
    let parent_pid = child.parent_pid.filter(|&pid| pid != 0)?;
    upgrade_not_after(ProcessKey::weak(parent_pid), child.key.created)
}

/// Answer of [`window_visibility`] for one PID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WindowVisibility {
    /// A shown window of the process was found (see the limits of
    /// [`window_visibility`] for what "shown" does not mean).
    Shown,
    /// The scan could see every window the process can have on the caller's
    /// desktop, and none of them is shown.
    NotShown,
    /// No answer could be established; the reason says why.
    Unknown(VisibilityUnknown),
}

impl WindowVisibility {
    /// The tri-state as `Option<bool>`: `Some(true)` for [`Self::Shown`],
    /// `Some(false)` for [`Self::NotShown`], `None` for every unknown.
    pub const fn as_option(self) -> Option<bool> {
        match self {
            Self::Shown => Some(true),
            Self::NotShown => Some(false),
            Self::Unknown(_) => None,
        }
    }
}

/// Why [`window_visibility`] has no answer for a PID. Listed in the order
/// the algorithm decides them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VisibilityUnknown {
    /// The PID was not examined: it is 0 (the idle pseudo-process), it was
    /// not asked, or it came after [`MAX_VISIBILITY_PIDS`] other distinct PIDs.
    NotExamined,
    /// The PID has a bit of [`PID_ALIAS_BITS`] set. Windows would look it up
    /// as another PID, so it was refused without a system call.
    AliasedPid,
    /// The session of the process, or of the caller, could not be read
    /// (`ProcessIdToSessionId` failed); usually the process has exited.
    SessionUnreadable,
    /// The process is in another Terminal Services session; windows cannot
    /// be enumerated across sessions.
    OtherSession,
    /// No window scan was completed (the desktop changed under every attempt,
    /// or it has more than [`MAX_TOP_LEVEL_WINDOWS`] top-level windows), and
    /// no shown window of the process was found in the partial scans.
    ScanIncomplete,
    /// The system thread list could not be read to its end.
    ThreadListIncomplete,
    /// The thread list holds no thread of the process: it exited during the call.
    NoThreads,
    /// A GUI thread of the process lives on a desktop the caller cannot look at.
    OtherDesktop,
}

/// Result of [`window_visibility`]: one answer per examined PID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VisibilityScan {
    answers: BTreeMap<u32, WindowVisibility>,
    truncated: bool,
}

impl VisibilityScan {
    /// The answer for `pid`; [`VisibilityUnknown::NotExamined`] for a PID
    /// that was not examined.
    pub fn get(&self, pid: u32) -> WindowVisibility {
        self.answers.get(&pid).copied().unwrap_or(WindowVisibility::Unknown(VisibilityUnknown::NotExamined))
    }

    /// The examined PIDs and their answers, in ascending PID order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, WindowVisibility)> + '_ {
        self.answers.iter().map(|(&pid, &answer)| (pid, answer))
    }

    /// Number of examined PIDs (at most [`MAX_VISIBILITY_PIDS`]).
    pub fn len(&self) -> usize {
        self.answers.len()
    }

    /// No PID was examined.
    pub fn is_empty(&self) -> bool {
        self.answers.is_empty()
    }

    /// More than [`MAX_VISIBILITY_PIDS`] distinct PIDs were asked; the excess
    /// was not examined.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

/// Whether each process of a set shows a window on the caller's desktop,
/// from one scan of the desktop.
///
/// # Algorithm
///
/// 1. **Selection.** The distinct non-zero PIDs of `pids` are taken in the
///    order they first appear, at most [`MAX_VISIBILITY_PIDS`]. Duplicates
///    share one answer. PID 0 and every distinct PID after the cap are not
///    examined ([`VisibilityUnknown::NotExamined`]; the cap also sets
///    [`VisibilityScan::truncated`]).
/// 2. **Sessions.** A selected PID with a bit of [`PID_ALIAS_BITS`] set is
///    answered [`VisibilityUnknown::AliasedPid`] without a system call (it
///    still counts towards the cap). The Terminal Services session of the
///    caller and of every other selected PID is read with
///    `ProcessIdToSessionId`. A PID whose session
///    cannot be read is [`VisibilityUnknown::SessionUnreadable`], one in
///    another session [`VisibilityUnknown::OtherSession`]: windows cannot be
///    enumerated across sessions. The rest are the *candidates*; without
///    candidates the function returns here.
/// 3. **Window scan.** All top-level windows of the calling thread's desktop
///    are collected: one `EnumWindows` pass (an atomic snapshot, but limited
///    to ordinary desktop windows) plus a `FindWindowExW(NULL, previous, …)`
///    walk, which also returns the shell's "immersive" windows that
///    `EnumWindows` leaves out. A top-level window is *shown* when
///    `IsWindowVisible` is true and DWM does not report it cloaked
///    (`DwmGetWindowAttribute(DWMWA_CLOAKED) == 0`; if the attribute cannot
///    be read the window counts as not cloaked).
///    * the owner of a shown top-level window (`GetWindowThreadProcessId`),
///      if it is a candidate, is *shown*;
///    * while some candidate is still not shown, the descendants of every
///      shown top-level window are enumerated (`EnumChildWindows`); a
///      descendant with `IsWindowVisible` makes its owner, if a candidate,
///      *shown*. This is how packaged apps show their content inside
///      `ApplicationFrameHost`.
///
///    The scan stops early once every candidate is shown. A walk cut short
///    because a window disappeared under it is repeated, three attempts at
///    most ([`SCAN_ATTEMPTS`]); what earlier attempts found shown stays
///    shown. If no attempt completes, or the desktop has more than
///    [`MAX_TOP_LEVEL_WINDOWS`] top-level windows, every candidate not found
///    shown is [`VisibilityUnknown::ScanIncomplete`].
/// 4. **Desktop check.** A candidate with nothing shown after a complete scan
///    is "not shown" only if the scan could have seen every window it has,
///    i.e. if none of its threads lives on another desktop. One Toolhelp
///    thread snapshot of the system is read (at most [`MAX_THREADS_SCANNED`]
///    entries) and every thread of every remaining candidate is probed with
///    `GetGUIThreadInfo`. Only success or the error code is used; the
///    structure the call fills in is discarded unread:
///    * success: a GUI thread on the caller's desktop;
///    * `ERROR_INVALID_PARAMETER`: not a GUI thread, or already gone;
///    * any other error (observed: `ERROR_ACCESS_DENIED` for the threads of
///      `winlogon.exe` on the secure desktop): a GUI thread somewhere else.
///
///    Per candidate: the thread list could not be read to its end ⇒
///    [`VisibilityUnknown::ThreadListIncomplete`]; no thread listed (the
///    process is gone) ⇒ [`VisibilityUnknown::NoThreads`]; a thread of the
///    third kind ⇒ [`VisibilityUnknown::OtherDesktop`]; otherwise
///    [`WindowVisibility::NotShown`].
///
/// # What the result does not prove
///
/// * "Shown" is the window style (`WS_VISIBLE` on the window and its
///   ancestors) plus the cloak state. A minimised window counts as shown. A
///   window on another virtual desktop and the window of a suspended packaged
///   app are cloaked and count as not shown. A window that is moved
///   off-screen, zero-sized or fully transparent still counts as shown:
///   [`WindowVisibility::Shown`] is not proof that the user can see anything.
/// * **PIDs, not instances.** The answer is about whichever process had the
///   PID during the call. If a process of the caller's list exited and its
///   PID was reused before or during the call, the answer describes the new
///   process. A caller holding [`ProcessKey`]s should confirm them with
///   [`upgrade`] after the call: a key that still matches had its PID for
///   the whole call, because a PID is not reused while its process lives.
///
/// # Limits
///
/// * Step 4 rests on undocumented behaviour: the error `GetGUIThreadInfo`
///   gives for a thread on another desktop. It was observed on Windows 11
///   build 26200 only. Should a release report such threads as "not a GUI
///   thread", a process whose windows are all on another desktop would be
///   answered [`WindowVisibility::NotShown`] instead of unknown.
/// * Called from the service (session 0) every program of the interactive
///   user is [`VisibilityUnknown::OtherSession`]. Only a process inside the
///   user's session can answer.
/// * The z-order walk is not atomic: an immersive window that changes its
///   z-position during the walk can be missed.
/// * The answer is a snapshot. The cost is one walk over the desktop's
///   windows plus their descendants, and one system thread snapshot,
///   whatever the number of PIDs: ask for all PIDs of interest in one call
///   rather than calling [`has_visible_window`] in a loop. Measured on
///   build 26200 (unoptimised build, a desktop with about 530 top-level
///   windows, 421 processes of which 277 in the caller's session): one call
///   for all 421 PIDs took 63 ms; one call for a single PID about 55 ms.
pub fn window_visibility(pids: &[u32]) -> VisibilityScan {
    let (selected, truncated) = select_pids(pids, MAX_VISIBILITY_PIDS);
    let mut answers = BTreeMap::new();
    let own_session = session_of_pid(std::process::id()).ok();
    let mut candidates = BTreeSet::new();
    for pid in selected {
        if pid & PID_ALIAS_BITS != 0 {
            answers.insert(pid, WindowVisibility::Unknown(VisibilityUnknown::AliasedPid));
            continue;
        }
        let unknown = match (own_session, session_of_pid(pid).ok()) {
            (Some(own), Some(theirs)) if own == theirs => {
                candidates.insert(pid);
                continue;
            }
            (Some(_), Some(_)) => VisibilityUnknown::OtherSession,
            _ => VisibilityUnknown::SessionUnreadable,
        };
        answers.insert(pid, WindowVisibility::Unknown(unknown));
    }
    if candidates.is_empty() {
        return VisibilityScan { answers, truncated };
    }

    let scan = scan_windows(&candidates);
    let rest: BTreeSet<u32> = candidates.difference(&scan.shown).copied().collect();
    let threads = if scan.complete && !rest.is_empty() { thread_summaries(&rest) } else { None };
    for pid in candidates {
        let summary = threads.as_ref().map(|all| all.get(&pid).copied().unwrap_or_default());
        answers.insert(pid, verdict(scan.shown.contains(&pid), scan.complete, summary));
    }
    VisibilityScan { answers, truncated }
}

/// Whether one process shows a window on the caller's desktop:
/// [`window_visibility`] for a single PID, as `Option<bool>`.
///
/// Every algorithm step, limit and caveat of [`window_visibility`] applies,
/// and one call costs about as much as a call for a whole process table:
/// for more than one process use [`window_visibility`] once.
pub fn has_visible_window(pid: u32) -> Option<bool> {
    window_visibility(&[pid]).get(pid).as_option()
}

/// Step 1: the distinct non-zero PIDs to examine, chosen in the order they
/// first appear, at most `cap`; `true` when a further distinct PID was left out.
fn select_pids(pids: &[u32], cap: usize) -> (BTreeSet<u32>, bool) {
    let mut chosen = BTreeSet::new();
    for &pid in pids {
        if pid == 0 || chosen.contains(&pid) {
            continue;
        }
        if chosen.len() >= cap {
            return (chosen, true);
        }
        chosen.insert(pid);
    }
    (chosen, false)
}

/// How one thread relates to the caller's desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ThreadGui {
    /// Not a GUI thread: it cannot own a window.
    NotGui,
    /// A GUI thread on the caller's desktop.
    Here,
    /// A GUI thread whose desktop the caller cannot look at.
    Elsewhere,
}

/// Pure classification of a `GetGUIThreadInfo` result. `Err` carries the
/// Win32 error code, when the failure had one.
fn classify_thread_probe(result: Result<(), Option<u32>>) -> ThreadGui {
    match result {
        Ok(()) => ThreadGui::Here,
        Err(Some(code)) if code == ERROR_INVALID_PARAMETER.0 => ThreadGui::NotGui,
        Err(_) => ThreadGui::Elsewhere,
    }
}

/// The threads of one process, counted by [`ThreadGui`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ThreadSummary {
    total: u32,
    here: u32,
    elsewhere: u32,
}

impl ThreadSummary {
    fn record(&mut self, thread: ThreadGui) {
        self.total = self.total.saturating_add(1);
        match thread {
            ThreadGui::NotGui => {}
            ThreadGui::Here => self.here = self.here.saturating_add(1),
            ThreadGui::Elsewhere => self.elsewhere = self.elsewhere.saturating_add(1),
        }
    }
}

/// Pure decision of steps 3 and 4 for one candidate. `threads` is `None`
/// when the thread list was not read to its end.
fn verdict(shown: bool, scan_complete: bool, threads: Option<ThreadSummary>) -> WindowVisibility {
    if shown {
        return WindowVisibility::Shown;
    }
    if !scan_complete {
        return WindowVisibility::Unknown(VisibilityUnknown::ScanIncomplete);
    }
    match threads {
        None => WindowVisibility::Unknown(VisibilityUnknown::ThreadListIncomplete),
        Some(summary) if summary.total == 0 => WindowVisibility::Unknown(VisibilityUnknown::NoThreads),
        Some(summary) if summary.elsewhere > 0 => WindowVisibility::Unknown(VisibilityUnknown::OtherDesktop),
        Some(_) => WindowVisibility::NotShown,
    }
}

/// How one walk over the top-level windows ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WalkEnd {
    /// The end of the window list was reached.
    Complete,
    /// The walk lost its place (the window it stood on disappeared).
    Interrupted,
    /// The cap on windows was reached first.
    TooMany,
}

unsafe extern "system" fn collect_window(window: HWND, parameter: LPARAM) -> BOOL {
    // SAFETY: `parameter` is the pointer to the vector that
    // `top_level_windows` passed to EnumWindows and keeps alive for the
    // whole synchronous enumeration; nothing else touches it meanwhile.
    let windows = unsafe { &mut *(parameter.0 as *mut Vec<isize>) };
    if windows.len() >= MAX_TOP_LEVEL_WINDOWS {
        return BOOL::from(false);
    }
    windows.push(window.0 as isize);
    BOOL::from(true)
}

/// Step 3, collection: the top-level windows of the calling thread's
/// desktop, without duplicates, and how the z-order walk ended.
fn top_level_windows() -> (Vec<isize>, WalkEnd) {
    let mut windows: Vec<isize> = Vec::new();
    // SAFETY: the callback only dereferences the LPARAM as the vector passed
    // here, which outlives the synchronous enumeration.
    // The result is ignored on purpose: this pass only adds an atomic
    // snapshot to the walk below, and the walk decides completeness.
    let _ = unsafe { EnumWindows(Some(collect_window), LPARAM(std::ptr::addr_of_mut!(windows) as isize)) };

    let mut previous: Option<HWND> = None;
    let mut end = WalkEnd::TooMany;
    for _ in 0..MAX_TOP_LEVEL_WINDOWS {
        // SAFETY: SetLastError only touches thread-local state. Null class
        // and title match every window; `previous` is absent or a handle the
        // system returned a moment ago (a stale handle makes the call fail).
        let next = unsafe {
            SetLastError(WIN32_ERROR(0));
            FindWindowExW(None, previous, PCWSTR::null(), PCWSTR::null())
        };
        match next {
            Ok(window) if !window.0.is_null() => {
                windows.push(window.0 as isize);
                previous = Some(window);
            }
            Ok(_) => {
                end = WalkEnd::Complete;
                break;
            }
            Err(error) => {
                // The end of the list leaves the last error at zero; a
                // window that vanished under the walk does not.
                end = if error.code().0 == 0 { WalkEnd::Complete } else { WalkEnd::Interrupted };
                break;
            }
        }
    }
    windows.sort_unstable();
    windows.dedup();
    (windows, end)
}

fn window_pid(window: HWND) -> u32 {
    let mut pid = 0u32;
    // SAFETY: `pid` is valid for writes; an invalid window handle makes the call return 0.
    unsafe { GetWindowThreadProcessId(window, Some(&mut pid)) };
    pid
}

fn is_cloaked(window: HWND) -> bool {
    let mut cloaked = 0u32;
    // SAFETY: `cloaked` is writable for the four bytes announced.
    let read = unsafe {
        DwmGetWindowAttribute(
            window,
            DWMWA_CLOAKED,
            std::ptr::addr_of_mut!(cloaked).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    read.is_ok() && cloaked != 0
}

/// Whether a top-level window is shown: visible style and not cloaked.
fn top_level_shown(window: HWND) -> bool {
    // SAFETY: plain query on a window handle; a stale handle gives `false`.
    let visible = unsafe { IsWindowVisible(window) }.as_bool();
    visible && !is_cloaked(window)
}

/// The candidates of one scan and those already found shown.
struct ShownSet<'a> {
    candidates: &'a BTreeSet<u32>,
    shown: BTreeSet<u32>,
}

impl ShownSet<'_> {
    fn complete(&self) -> bool {
        self.shown.len() >= self.candidates.len()
    }

    fn wanted(&self, pid: u32) -> bool {
        self.candidates.contains(&pid) && !self.shown.contains(&pid)
    }
}

unsafe extern "system" fn enum_child(window: HWND, parameter: LPARAM) -> BOOL {
    // SAFETY: `parameter` is the pointer to the `ShownSet` that
    // `mark_shown` passed to EnumChildWindows and keeps alive, and does not
    // touch otherwise, for the whole synchronous enumeration.
    let set = unsafe { &mut *(parameter.0 as *mut ShownSet<'_>) };
    let pid = window_pid(window);
    // SAFETY: plain query on a window handle supplied by the system.
    if set.wanted(pid) && unsafe { IsWindowVisible(window) }.as_bool() {
        set.shown.insert(pid);
    }
    BOOL::from(!set.complete())
}

/// Step 3, examination of one collected window list.
fn mark_shown(windows: &[isize], set: &mut ShownSet<'_>) {
    let mut hosts: Vec<HWND> = Vec::new();
    for &raw in windows {
        if set.complete() {
            return;
        }
        let window = HWND(raw as *mut c_void);
        if !top_level_shown(window) {
            continue;
        }
        let owner = window_pid(window);
        if set.wanted(owner) {
            set.shown.insert(owner);
        }
        hosts.push(window);
    }
    for window in hosts {
        if set.complete() {
            return;
        }
        // SAFETY: the callback only dereferences the LPARAM as the
        // `ShownSet` passed here, which outlives the synchronous
        // enumeration. The result only says whether the callback stopped early.
        let _ =
            unsafe { EnumChildWindows(Some(window), Some(enum_child), LPARAM(std::ptr::addr_of_mut!(*set) as isize)) };
    }
}

/// Result of step 3.
struct WindowScan {
    /// Candidates found shown.
    shown: BTreeSet<u32>,
    /// A walk reached the end of the window list, or every candidate was found shown.
    complete: bool,
}

/// Step 3: up to [`SCAN_ATTEMPTS`] walks over the desktop's windows.
fn scan_windows(candidates: &BTreeSet<u32>) -> WindowScan {
    let mut set = ShownSet { candidates, shown: BTreeSet::new() };
    for _ in 0..SCAN_ATTEMPTS {
        let (windows, end) = top_level_windows();
        mark_shown(&windows, &mut set);
        if set.complete() || end == WalkEnd::Complete {
            return WindowScan { shown: set.shown, complete: true };
        }
        if end == WalkEnd::TooMany {
            break;
        }
    }
    WindowScan { shown: set.shown, complete: false }
}

fn probe_thread(thread_id: u32) -> ThreadGui {
    if thread_id == 0 {
        // Thread id 0 would ask about the foreground thread, not about a
        // thread of the process in question.
        return ThreadGui::Elsewhere;
    }
    let mut info = GUITHREADINFO { cbSize: std::mem::size_of::<GUITHREADINFO>() as u32, ..Default::default() };
    // SAFETY: `info` has cbSize set and is valid for writes.
    let result = unsafe { GetGUIThreadInfo(thread_id, &mut info) };
    // Only success or failure matters. `info` (window handles of the thread
    // and its caret rectangle) is dropped here without being looked at.
    classify_thread_probe(result.map_err(|error| WinError::from_win("GetGUIThreadInfo", &error).win32_code()))
}

/// Step 4: probes every thread of the given processes. The map holds an
/// entry only for a process with at least one thread listed. `None` when the
/// thread list could not be read to its end.
fn thread_summaries(pids: &BTreeSet<u32>) -> Option<BTreeMap<u32, ThreadSummary>> {
    // SAFETY: plain call; the returned handle is owned by us.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.ok()?;
    // SAFETY: the call succeeded, so `raw` is a fresh handle we own.
    let snapshot = unsafe { OwnedHandle::from_raw(raw) }?;
    let mut entry = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
    // SAFETY: `entry` has dwSize set and is valid for writes.
    unsafe { Thread32First(snapshot.as_raw(), &mut entry) }.ok()?;
    let mut summaries: BTreeMap<u32, ThreadSummary> = BTreeMap::new();
    for _ in 0..MAX_THREADS_SCANNED {
        let owner = entry.th32OwnerProcessID;
        if pids.contains(&owner) {
            summaries.entry(owner).or_default().record(probe_thread(entry.th32ThreadID));
        }
        // SAFETY: `entry` keeps its dwSize and is valid for writes.
        if let Err(error) = unsafe { Thread32Next(snapshot.as_raw(), &mut entry) } {
            let finished = WinError::from_win("Thread32Next", &error).is_win32(ERROR_NO_MORE_FILES);
            return finished.then_some(summaries);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::unix_ms_to_filetime;

    fn own_pid() -> u32 {
        std::process::id()
    }

    #[test]
    fn query_self() {
        let me = query(own_pid()).unwrap();
        assert_eq!(me.key.pid, own_pid());
        assert!(me.key.is_exact());
        let image = me.image.clone().unwrap();
        let expected = std::env::current_exe().unwrap();
        assert_eq!(
            r13_model::AppKey::from_path(&image),
            r13_model::AppKey::from_path(&expected.to_string_lossy()),
            "{image}"
        );
        assert_eq!(me.name.as_deref(), expected.file_name().and_then(|name| name.to_str()));
        assert_eq!(me.session, session_of_pid(own_pid()).unwrap());
        assert_eq!(me.user_sid.as_deref(), Some(TokenInfo::current_process().unwrap().user_sid.as_str()));
        assert_eq!(me.exit_code, None);
        assert!(me.parent_pid.is_some());
        // Creation time is in the past and not absurdly old (after 2020-01-01).
        let now = filetime_to_u64(
            // SAFETY: plain query without arguments.
            unsafe { windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime() },
        );
        assert!(me.key.created <= now);
        assert!(me.key.created > unix_ms_to_filetime(1_577_836_800_000));
    }

    #[test]
    fn query_is_stable_for_one_instance() {
        assert_eq!(query(own_pid()).unwrap().key, query(own_pid()).unwrap().key);
    }

    #[test]
    fn query_rejects_pid_zero_and_missing_pids() {
        assert!(matches!(query(0), Err(WinError::InvalidArgument { .. })));
        // A multiple of 4 this large is a well-formed PID that no process has.
        assert!(matches!(query(0xFFFF_FFF0), Err(WinError::Api { .. })));
        assert_eq!(upgrade(ProcessKey::weak(0xFFFF_FFF0)), None);
        assert_eq!(upgrade(ProcessKey::weak(0)), None);
    }

    #[test]
    fn the_pid_check_refuses_zero_and_every_low_bit() {
        assert!(matches!(check_pid(0), Err(WinError::InvalidArgument { .. })));
        for pid in [1, 2, 3, 5, 4097, 4098, 4099, u32::MAX, 0xFFFF_FFF1] {
            assert_eq!(check_pid(pid), Err(WinError::AliasedPid { pid }), "{pid}");
        }
        for pid in [4, 8, 4096, 0xFFFF_FFFC] {
            assert_eq!(check_pid(pid), Ok(()), "{pid}");
        }
    }

    #[test]
    fn windows_looks_a_pid_with_a_low_bit_up_as_the_pid_without_it() {
        // The measurement behind the refusal, made with the unchecked calls:
        // each alias of this process's PID opens this very process.
        let own = open_unchecked(own_pid()).unwrap();
        let own_created = creation_time(&own).unwrap();
        let own_session = session_of_pid_unchecked(own_pid()).unwrap();
        for alias in [own_pid() | 1, own_pid() | 2, own_pid() | 3] {
            let opened = open_unchecked(alias).unwrap();
            assert_eq!(creation_time(&opened).unwrap(), own_created, "{alias}");
            // SAFETY: the handle is valid for the call.
            let real = unsafe { windows::Win32::System::Threading::GetProcessId(opened.as_raw()) };
            assert_eq!(real, own_pid(), "{alias}");
            assert_eq!(session_of_pid_unchecked(alias).unwrap(), own_session, "{alias}");
        }
    }

    #[test]
    fn every_lookup_by_pid_refuses_an_aliased_pid() {
        let exact = query(own_pid()).unwrap().key;
        for alias in [own_pid() | 1, own_pid() | 2, own_pid() | 3] {
            assert_eq!(query(alias), Err(WinError::AliasedPid { pid: alias }));
            assert_eq!(open_limited(alias).map(|_| ()), Err(WinError::AliasedPid { pid: alias }));
            assert_eq!(session_of_pid(alias), Err(WinError::AliasedPid { pid: alias }));
            assert_eq!(upgrade(ProcessKey::weak(alias)), None);
            assert_eq!(upgrade(ProcessKey::new(alias, exact.created)), None);
            assert_eq!(upgrade_not_after(ProcessKey::weak(alias), u64::MAX), None);
            let child = ProcessSnapshot {
                key: exact,
                parent_pid: Some(alias),
                image: None,
                name: None,
                session: 0,
                user_sid: None,
                exit_code: None,
            };
            assert_eq!(parent_key(&child), None);
            assert_eq!(has_visible_window(alias), None);
        }
    }

    #[test]
    fn reconcile_rules() {
        // weak -> exact
        assert_eq!(reconcile(ProcessKey::weak(8), 100, None), Some(ProcessKey::new(8, 100)));
        // exact and unchanged
        assert_eq!(reconcile(ProcessKey::new(8, 100), 100, None), Some(ProcessKey::new(8, 100)));
        // exact but the PID now belongs to another instance
        assert_eq!(reconcile(ProcessKey::new(8, 100), 101, None), None);
        // event-time bound: created at or before the event is accepted
        assert_eq!(reconcile(ProcessKey::weak(8), 100, Some(100)), Some(ProcessKey::new(8, 100)));
        assert_eq!(reconcile(ProcessKey::weak(8), 100, Some(u64::MAX)), Some(ProcessKey::new(8, 100)));
        // created after the event: PID reuse
        assert_eq!(reconcile(ProcessKey::weak(8), 101, Some(100)), None);
        // a zero creation time is never turned into an exact key
        assert_eq!(reconcile(ProcessKey::weak(8), 0, None), None);
    }

    #[test]
    fn upgrade_self() {
        let exact = query(own_pid()).unwrap().key;
        assert_eq!(upgrade(ProcessKey::weak(own_pid())), Some(exact));
        assert_eq!(upgrade(exact), Some(exact));
        assert_eq!(upgrade(ProcessKey::new(own_pid(), exact.created + 1)), None);
        assert_eq!(upgrade_not_after(ProcessKey::weak(own_pid()), exact.created), Some(exact));
        assert_eq!(upgrade_not_after(ProcessKey::weak(own_pid()), exact.created - 1), None);
    }

    #[test]
    fn parent_of_self_is_older() {
        let me = query(own_pid()).unwrap();
        // The test harness is started by cargo (or by a debugger), which is
        // still running while the test runs.
        let parent = parent_key(&me).expect("the parent of the test process is alive");
        assert_eq!(Some(parent.pid), me.parent_pid);
        assert!(parent.created <= me.key.created);
        let weak_child = ProcessSnapshot { key: ProcessKey::weak(own_pid()), ..me };
        assert_eq!(parent_key(&weak_child), None);
    }

    #[test]
    fn snapshot_contains_self_with_exact_key() {
        let table = snapshot_all().unwrap();
        assert!(!table.truncated);
        assert!(table.processes.len() > 4);
        assert!(table.processes.iter().all(|process| process.key.pid != 0));
        let me = table.processes.iter().find(|process| process.key.pid == own_pid()).expect("own process listed");
        assert_eq!(me.key, query(own_pid()).unwrap().key);
        // Every weak entry still has a session and no invented image.
        for process in table.processes.iter().filter(|process| !process.key.is_exact()) {
            assert_eq!(process.image, None);
            assert_eq!(process.user_sid, None);
        }
        // PIDs are unique within one snapshot.
        let mut pids: Vec<u32> = table.processes.iter().map(|process| process.key.pid).collect();
        pids.sort_unstable();
        let before = pids.len();
        pids.dedup();
        assert_eq!(pids.len(), before);
    }

    #[test]
    fn file_name_extraction() {
        assert_eq!(file_name_of(r"C:\Windows\notepad.exe").as_deref(), Some("notepad.exe"));
        assert_eq!(file_name_of("C:/Windows/notepad.exe").as_deref(), Some("notepad.exe"));
        assert_eq!(file_name_of("notepad.exe").as_deref(), Some("notepad.exe"));
        assert_eq!(file_name_of(r"C:\Windows\"), None);
        assert_eq!(file_name_of(""), None);
    }

    #[test]
    fn thread_probe_classification() {
        assert_eq!(classify_thread_probe(Ok(())), ThreadGui::Here);
        assert_eq!(classify_thread_probe(Err(Some(ERROR_INVALID_PARAMETER.0))), ThreadGui::NotGui);
        // Access denied is what a thread on another desktop gives; every
        // other failure is treated the same, cautious way.
        assert_eq!(classify_thread_probe(Err(Some(5))), ThreadGui::Elsewhere);
        assert_eq!(classify_thread_probe(Err(Some(1400))), ThreadGui::Elsewhere);
        assert_eq!(classify_thread_probe(Err(Some(0))), ThreadGui::Elsewhere);
        assert_eq!(classify_thread_probe(Err(None)), ThreadGui::Elsewhere);
    }

    #[test]
    fn thread_summary_counts() {
        let mut summary = ThreadSummary::default();
        for thread in [ThreadGui::NotGui, ThreadGui::Here, ThreadGui::NotGui, ThreadGui::Elsewhere, ThreadGui::Here] {
            summary.record(thread);
        }
        assert_eq!(summary, ThreadSummary { total: 5, here: 2, elsewhere: 1 });
        let mut full = ThreadSummary { total: u32::MAX, here: u32::MAX, elsewhere: u32::MAX };
        full.record(ThreadGui::Here);
        full.record(ThreadGui::Elsewhere);
        assert_eq!(full, ThreadSummary { total: u32::MAX, here: u32::MAX, elsewhere: u32::MAX });
    }

    fn threads(total: u32, here: u32, elsewhere: u32) -> Option<ThreadSummary> {
        Some(ThreadSummary { total, here, elsewhere })
    }

    const ALL_UNKNOWN: [VisibilityUnknown; 8] = [
        VisibilityUnknown::NotExamined,
        VisibilityUnknown::AliasedPid,
        VisibilityUnknown::SessionUnreadable,
        VisibilityUnknown::OtherSession,
        VisibilityUnknown::ScanIncomplete,
        VisibilityUnknown::ThreadListIncomplete,
        VisibilityUnknown::NoThreads,
        VisibilityUnknown::OtherDesktop,
    ];

    #[test]
    fn visibility_decision_table() {
        use VisibilityUnknown as U;
        use WindowVisibility as V;

        // Something shown: yes, whatever else is known.
        assert_eq!(verdict(true, true, threads(1, 0, 1)), V::Shown);
        assert_eq!(verdict(true, true, None), V::Shown);
        // A positive finding of an incomplete scan still counts.
        assert_eq!(verdict(true, false, None), V::Shown);
        // Nothing shown and the scan never completed: the threads do not help.
        assert_eq!(verdict(false, false, threads(4, 0, 0)), V::Unknown(U::ScanIncomplete));
        assert_eq!(verdict(false, false, None), V::Unknown(U::ScanIncomplete));
        // Complete scan, nothing shown, no thread that could own a window: certain no.
        assert_eq!(verdict(false, true, threads(4, 0, 0)), V::NotShown);
        // Complete scan, nothing shown, all GUI threads on this desktop: the scan saw everything.
        assert_eq!(verdict(false, true, threads(4, 2, 0)), V::NotShown);
        assert_eq!(verdict(false, true, threads(1, 1, 0)), V::NotShown);
        // A GUI thread on another desktop: its windows cannot be seen from here.
        assert_eq!(verdict(false, true, threads(4, 2, 1)), V::Unknown(U::OtherDesktop));
        assert_eq!(verdict(false, true, threads(1, 0, 1)), V::Unknown(U::OtherDesktop));
        // No thread listed (the process is gone), or the list could not be read.
        assert_eq!(verdict(false, true, threads(0, 0, 0)), V::Unknown(U::NoThreads));
        assert_eq!(verdict(false, true, None), V::Unknown(U::ThreadListIncomplete));
    }

    #[test]
    fn tri_state_as_option() {
        assert_eq!(WindowVisibility::Shown.as_option(), Some(true));
        assert_eq!(WindowVisibility::NotShown.as_option(), Some(false));
        for reason in ALL_UNKNOWN {
            assert_eq!(WindowVisibility::Unknown(reason).as_option(), None, "{reason:?}");
        }
    }

    #[test]
    fn pid_selection_dedups_skips_zero_and_stops_at_the_cap() {
        let listed = |set: BTreeSet<u32>| set.into_iter().collect::<Vec<_>>();
        let (chosen, truncated) = select_pids(&[8, 0, 4, 8, 12, 4], 10);
        assert_eq!(listed(chosen), vec![4, 8, 12]);
        assert!(!truncated);
        // Exactly at the cap: repeats of chosen PIDs and PID 0 are not "more".
        let (chosen, truncated) = select_pids(&[8, 4, 8, 4, 0], 2);
        assert_eq!(listed(chosen), vec![4, 8]);
        assert!(!truncated);
        // The first `cap` distinct PIDs in input order are kept, not the smallest.
        let (chosen, truncated) = select_pids(&[40, 8, 40, 4, 12], 2);
        assert_eq!(listed(chosen), vec![8, 40]);
        assert!(truncated);
        assert_eq!(select_pids(&[], 2), (BTreeSet::new(), false));
        assert_eq!(select_pids(&[0, 0], 2), (BTreeSet::new(), false));
        assert_eq!(select_pids(&[4], 0), (BTreeSet::new(), true));
    }

    #[test]
    fn visibility_scan_stops_at_the_cap() {
        // One PID more than the cap, all distinct and far above any PID the
        // system hands out, so no session is readable and no window scan runs.
        let count = u32::try_from(MAX_VISIBILITY_PIDS).unwrap() + 1;
        let pids: Vec<u32> = (0..count).map(|index| 0xC000_0000 + index * 4).collect();
        let scan = window_visibility(&pids);
        assert!(scan.truncated());
        assert_eq!(scan.len(), MAX_VISIBILITY_PIDS);
        let unreadable = WindowVisibility::Unknown(VisibilityUnknown::SessionUnreadable);
        assert!(scan.iter().all(|(_, answer)| answer == unreadable));
        assert_eq!(scan.get(pids[0]), unreadable);
        assert_eq!(scan.get(pids[MAX_VISIBILITY_PIDS - 1]), unreadable);
        // The PID after the cap was not examined.
        assert_eq!(scan.get(pids[MAX_VISIBILITY_PIDS]), WindowVisibility::Unknown(VisibilityUnknown::NotExamined));
    }

    #[test]
    fn visibility_of_impossible_pids_is_unknown() {
        assert_eq!(has_visible_window(0), None);
        assert_eq!(has_visible_window(0xFFFF_FFF0), None);
        assert_eq!(has_visible_window(0xFFFF_FFF1), None);
        let scan = window_visibility(&[0, 0xFFFF_FFF0, 0xFFFF_FFF0, 0xFFFF_FFF1]);
        assert_eq!(scan.len(), 2);
        assert!(!scan.truncated());
        assert_eq!(scan.get(0), WindowVisibility::Unknown(VisibilityUnknown::NotExamined));
        assert_eq!(scan.get(0xFFFF_FFF0), WindowVisibility::Unknown(VisibilityUnknown::SessionUnreadable));
        assert_eq!(scan.get(0xFFFF_FFF1), WindowVisibility::Unknown(VisibilityUnknown::AliasedPid));
        // A PID that was not asked is not examined.
        assert_eq!(scan.get(0xFFFF_FFF4), WindowVisibility::Unknown(VisibilityUnknown::NotExamined));
        let empty = window_visibility(&[]);
        assert!(empty.is_empty());
        assert!(!empty.truncated());
    }

    #[test]
    fn a_pid_with_a_low_bit_set_is_answered_aliased_and_counts_towards_the_cap() {
        let aliases = [own_pid() | 1, own_pid() | 2, own_pid() | 3];
        let scan = window_visibility(&aliases);
        assert_eq!(scan.len(), 3);
        for alias in aliases {
            assert_eq!(scan.get(alias), WindowVisibility::Unknown(VisibilityUnknown::AliasedPid), "{alias}");
        }
        // The cap counts distinct PIDs as asked, aliased ones included.
        let (chosen, truncated) = select_pids(&[own_pid() | 1, own_pid(), own_pid() | 1], 1);
        assert_eq!(chosen.into_iter().collect::<Vec<_>>(), vec![own_pid() | 1]);
        assert!(truncated);
    }

    #[test]
    fn a_windowless_test_process_never_claims_a_window() {
        // Whatever desktop the tests run on, this process shows nothing.
        assert_ne!(has_visible_window(own_pid()), Some(true));
        let scan = window_visibility(&[own_pid(), own_pid()]);
        assert_eq!(scan.len(), 1);
        assert_ne!(scan.get(own_pid()), WindowVisibility::Shown);
        // Thread id 0 means "the foreground thread" to the system and is never probed.
        assert_eq!(probe_thread(0), ThreadGui::Elsewhere);
        // A thread id that does not exist is not a GUI thread.
        assert_eq!(probe_thread(0xFFFF_FFF1), ThreadGui::NotGui);
        // Our own threads are all found, and none is on a foreign desktop; a
        // process that does not exist gets no entry.
        let summaries = thread_summaries(&BTreeSet::from([own_pid(), 0xFFFF_FFF1])).expect("thread list");
        let own = summaries.get(&own_pid()).copied().expect("own threads listed");
        assert!(own.total >= 1, "{own:?}");
        assert_eq!(own.elsewhere, 0, "{own:?}");
        assert!(!summaries.contains_key(&0xFFFF_FFF1));
        assert_eq!(thread_summaries(&BTreeSet::new()), Some(BTreeMap::new()));
    }

    #[test]
    #[ignore = "needs an interactive desktop session; prints what it finds"]
    fn visibility_live() {
        use std::time::Instant;
        let own_session = session_of_pid(own_pid()).unwrap();
        let (windows, end) = top_level_windows();
        println!("top-level windows: {} walk={end:?}", windows.len());
        assert_eq!(end, WalkEnd::Complete);

        // The test binary is a console program without windows of its own.
        assert_eq!(has_visible_window(own_pid()), Some(false));

        let table = snapshot_all().unwrap();
        let mut pids: Vec<u32> = table.processes.iter().map(|process| process.key.pid).collect();
        // Duplicates and PID 0 must not disturb the answers.
        pids.extend(pids.clone());
        pids.push(0);
        let started = Instant::now();
        let batch = window_visibility(&pids);
        let batch_time = started.elapsed();
        assert!(!batch.truncated());
        assert_eq!(batch.len(), table.processes.len());
        assert_eq!(batch.get(0), WindowVisibility::Unknown(VisibilityUnknown::NotExamined));
        assert_eq!(batch.get(own_pid()), WindowVisibility::NotShown);

        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut shell_shown = false;
        let mut in_session: Vec<u32> = Vec::new();
        for process in &table.processes {
            let answer = batch.get(process.key.pid);
            *counts.entry(format!("{answer:?}")).or_default() += 1;
            if process.session != own_session {
                // A process that exited after the table was taken has no session any more.
                assert!(
                    matches!(
                        answer,
                        WindowVisibility::Unknown(
                            VisibilityUnknown::OtherSession | VisibilityUnknown::SessionUnreadable
                        )
                    ),
                    "other session must be unknown: {answer:?}"
                );
                continue;
            }
            in_session.push(process.key.pid);
            let named = |wanted: &str| process.name.as_deref().is_some_and(|name| name.eq_ignore_ascii_case(wanted));
            if named("explorer.exe") && answer == WindowVisibility::Shown {
                shell_shown = true;
            }
            if named("winlogon.exe") {
                println!("winlogon.exe: {answer:?}");
                assert_eq!(
                    answer,
                    WindowVisibility::Unknown(VisibilityUnknown::OtherDesktop),
                    "winlogon's windows are on the secure desktop"
                );
            }
        }
        println!("batch over {} distinct PIDs took {batch_time:?}: {counts:?}", batch.len());
        assert!(shell_shown, "the shell owns the visible taskbar");

        // The single-PID form, once per process of this session. Windows and
        // processes come and go between the calls, so differences are
        // counted; only a large share would point at a defect.
        let started = Instant::now();
        let differing = in_session.iter().filter(|&&pid| has_visible_window(pid) != batch.get(pid).as_option()).count();
        let single_time = started.elapsed();
        println!(
            "{} single calls took {single_time:?} ({:?} per call); answers differing from the batch: {differing}",
            in_session.len(),
            single_time / u32::try_from(in_session.len().max(1)).unwrap_or(u32::MAX)
        );
        assert!(differing <= in_session.len() / 10 + 2, "{differing} of {} differ", in_session.len());
    }
}
