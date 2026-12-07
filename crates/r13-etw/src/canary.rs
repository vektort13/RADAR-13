//! Canaries: harmless actions a process performs on itself to prove that a
//! sensor delivers events end to end.
//!
//! A canary does something the sensor is supposed to see, and returns a
//! [`CanaryReport`] saying exactly what was done and which process the
//! resulting event must name. The caller (the service's self-test) then waits
//! for an event for which [`CanaryReport::matches`] (a finished observation)
//! or [`CanaryReport::matches_call`] (a raw clipboard call, straight from the
//! adapter) is true. No event within the deadline means the sensor is not
//! delivering.
//!
//! For the clipboard sensor prefer `matches_call` in a self-test: a raw call
//! is available as soon as the event is delivered, while the finished
//! observation leaves [`crate::clipboard::ClipboardNormalizer`] only after
//! its settle time.
//!
//! Neither canary reads anything that belongs to the user: no keystroke, no
//! key state, no content of the interactive clipboard.
//!
//! # Keyboard sensor: [`keyboard_canary`]
//!
//! Calls `RegisterRawInputDevices` once, for usage page 1 (generic desktop),
//! usage 6 (keyboard), with `RIDEV_REMOVE` and a NULL target window. This asks
//! Windows to *remove* the calling process's raw keyboard registration. The
//! process has none, so nothing changes and nothing is ever captured; the call
//! itself is what Win32k audits (event 1001, with our PID, creation time,
//! usage page/usage and the `RIDEV_REMOVE` flag).
//!
//! # Clipboard sensor: [`run_clipboard_canary`] + [`clipboard_canary_child`]
//!
//! The interactive clipboard is never touched. The clipboard belongs to a
//! *window station*; `SetProcessWindowStation` is process-wide, so the canary
//! runs in a short-lived **child process**:
//!
//! 1. the parent ([`run_clipboard_canary`]) starts the child, takes its PID
//!    and creation time, and waits for it with a timeout;
//! 2. the child ([`clipboard_canary_child`]) creates a brand-new window
//!    station named `R13Canary-<pid>` (`CWF_CREATE_ONLY`: an existing object
//!    is never opened), makes it the process window station, creates a
//!    desktop on it and attaches its thread to that desktop;
//! 3. it verifies that the process window station is the new one, and only
//!    then opens that station's clipboard, writes the constant
//!    [`CLIPBOARD_CANARY_TEXT`], reads it back and compares;
//! 4. it restores the original station/desktop, closes the new ones and
//!    exits with a code that names the first step that failed (0 = all good).
//!
//! If any step before the clipboard is reached fails, the child exits without
//! having opened any clipboard.
//!
//! # Observed live (Windows 11 build 26200.9974, elevated, interactive session)
//!
//! * Keyboard: the call succeeds although nothing is registered, and event
//!   1001 arrives naming the calling process with exactly the creation time
//!   `GetProcessTimes` reports, usage page 1, usage 6, flags `RIDEV_REMOVE`,
//!   window counts 0.
//! * Clipboard: the child causes one event 460 (its `SetClipboardData` call)
//!   and then one event 463 (its `GetClipboardData` call; no owner, because
//!   the child opened the clipboard without a window), both naming the child
//!   with its exact creation time. The normaliser turns the pair into one
//!   `ClipboardWrite` of class `write` and one `ClipboardRead` (no owner,
//!   sequence number 5: the private station's counter after one write), each
//!   with one call: the write precedes the read, so it is not mistaken for a
//!   conversion made for a reader (`etw_tail --clipboard-self-test`). Event 459 does not appear (nothing
//!   restricts the child). `GetClipboardSequenceNumber` of the interactive
//!   clipboard was the same before and after the canary.
//! * Timing, with the default one-second flush timer: the event reached the
//!   handler about 1.0 s after the action when the session was flushed right
//!   after it ([`crate::TraceSession::flush`]) and about 2.0 s without the
//!   flush. A self-test deadline must allow for that.
//!
//! # Limits
//!
//! * A canary proves delivery at the moment it runs, for the event ids it
//!   triggers (1001 for the keyboard sensor, 460 and 463 for the clipboard
//!   sensor). It says nothing about other ids: 1002, 1003 and 459 have no
//!   canary, because provoking them would mean installing a hook, polling
//!   key state, or putting the child into a job object that forbids
//!   clipboard writes.
//! * Creating a named window station requires administrator rights.
//! * Both canaries were run only from an elevated process in the interactive
//!   session. Whether they behave the same from a service in session 0 was
//!   not tested.

use std::fmt;
use std::os::windows::io::AsRawHandle;
use std::process::{Command, Stdio};
use std::time::Duration;

use r13_model::{ClipboardWriteClass, ObservationKind, ProcessKey, SourceId, raw_input};
use windows::Win32::Foundation::{FILETIME, GetLastError, HANDLE, HGLOBAL, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, DESKTOP_CONTROL_FLAGS,
    GetProcessWindowStation, GetThreadDesktop, HDESK, HWINSTA, SetProcessWindowStation, SetThreadDesktop,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetProcessTimes, WaitForSingleObject,
};
use windows::Win32::UI::Input::{RAWINPUTDEVICE, RAWINPUTDEVICE_FLAGS, RegisterRawInputDevices};
use windows::core::PCWSTR;

use crate::clipboard::ClipboardCall;
use crate::win32k;

/// The constant the clipboard canary writes to its private clipboard and reads back.
pub const CLIPBOARD_CANARY_TEXT: &str = "RADAR13-CANARY";

/// Exit code of [`clipboard_canary_child`] when every step succeeded.
pub const CLIPBOARD_CHILD_OK: i32 = 0;

/// First exit code used for "step N failed": the code is this value plus the
/// index of the step in [`CLIPBOARD_CHILD_STEPS`].
pub const CLIPBOARD_CHILD_STEP_BASE: i32 = 40;

/// The event ids the clipboard canary was observed to cause: 460 for the
/// `SetClipboardData` call and 463 for the `GetClipboardData` call.
pub const CLIPBOARD_CANARY_EVENT_IDS: [u16; 2] = [win32k::EVENT_WRITE_CLIPBOARD, win32k::EVENT_READ_CLIPBOARD];

/// The steps of the clipboard canary child, in order. A failing step `i`
/// makes the child exit with `CLIPBOARD_CHILD_STEP_BASE + i`.
pub const CLIPBOARD_CHILD_STEPS: [&str; 10] = [
    "CreateWindowStationW",
    "SetProcessWindowStation",
    "CreateDesktopW",
    "SetThreadDesktop",
    "verify private window station",
    "OpenClipboard (write)",
    "SetClipboardData",
    "OpenClipboard (read)",
    "GetClipboardData",
    "compare with the canary constant",
];

/// `CF_UNICODETEXT`.
const CF_UNICODETEXT: u32 = 13;
/// `CWF_CREATE_ONLY`: fail instead of opening an existing window station.
const CWF_CREATE_ONLY: u32 = 1;
/// `WINSTA_ALL_ACCESS`.
const WINSTA_ALL_ACCESS: u32 = 0x37F;
/// All desktop-specific access rights plus the standard rights (`GENERIC_ALL` for a desktop).
const DESKTOP_ALL_ACCESS: u32 = 0x000F_01FF;

/// A failed canary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanaryError {
    /// A Win32 call the canary depends on failed.
    Os {
        /// The API that failed.
        operation: &'static str,
        /// The Win32 error code.
        code: u32,
    },
    /// The child process could not be started.
    ChildSpawn {
        /// The operating system's explanation.
        message: String,
    },
    /// The child did not finish within the timeout and was killed.
    ChildTimeout,
    /// The child finished with a failure code.
    ChildFailed {
        /// The exit code (`None` if Windows did not report one).
        exit_code: Option<i32>,
        /// The step the code stands for, when it is one of [`CLIPBOARD_CHILD_STEPS`].
        step: Option<&'static str>,
    },
}

impl fmt::Display for CanaryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanaryError::Os { operation, code } => write!(f, "{operation} failed with Win32 error {code}"),
            CanaryError::ChildSpawn { message } => write!(f, "could not start the canary child process: {message}"),
            CanaryError::ChildTimeout => f.write_str("the canary child process did not finish in time and was killed"),
            CanaryError::ChildFailed { exit_code, step: Some(step) } => {
                write!(f, "the canary child failed at step \"{step}\" (exit code {exit_code:?})")
            }
            CanaryError::ChildFailed { exit_code, step: None } => {
                write!(f, "the canary child ended with unexpected exit code {exit_code:?}")
            }
        }
    }
}

impl std::error::Error for CanaryError {}

/// What a canary did and what to expect from the sensor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanaryReport {
    /// The sensor the canary exercises.
    pub source: SourceId,
    /// The process instance the resulting event(s) must name.
    pub process: ProcessKey,
    /// Provider event ids the action was observed to produce (informational;
    /// [`CanaryReport::matches`] is what decides).
    pub expected_event_ids: &'static [u16],
    /// Human-readable account of the action, for logs.
    pub action: String,
}

impl CanaryReport {
    /// Whether `observation` is the event this canary was meant to cause.
    ///
    /// * keyboard: a `RawInputRegistration` by [`CanaryReport::process`] (exact
    ///   key match) for usage page 1 / usage 6 with the `RIDEV_REMOVE` flag;
    /// * clipboard: a `ClipboardRead` whose caller is [`CanaryReport::process`],
    ///   or a `ClipboardWrite` of class `write` whose writer is that process
    ///   (exact key match). A write of any other class is not what the canary
    ///   does: `denied` would mean the child was refused, and the remaining
    ///   classes are statements about other programs' calls.
    ///
    /// Anything else, including the same kind of event from another process
    /// or from a recycled PID with another creation time, is not a match.
    pub fn matches(&self, observation: &ObservationKind) -> bool {
        match (self.source, observation) {
            (
                SourceId::Win32kKeyboard,
                ObservationKind::RawInputRegistration { process, usage_page, usage, flags, .. },
            ) => {
                *process == self.process
                    && *usage_page == raw_input::USAGE_PAGE_GENERIC
                    && *usage == raw_input::USAGE_KEYBOARD
                    && flags & raw_input::RIDEV_REMOVE != 0
            }
            (SourceId::Win32kClipboard, ObservationKind::ClipboardRead { caller, .. }) => *caller == self.process,
            (
                SourceId::Win32kClipboard,
                ObservationKind::ClipboardWrite { writer, class: ClipboardWriteClass::Write, .. },
            ) => *writer == self.process,
            _ => false,
        }
    }

    /// Whether a raw clipboard call, as [`crate::Win32kAdapter`] returns it,
    /// was made by the clipboard canary: a `Read` or a `Set` by
    /// [`CanaryReport::process`] (exact key match). A `SetDenied` is not a
    /// match, and nothing matches the report of another sensor's canary.
    pub fn matches_call(&self, call: &ClipboardCall) -> bool {
        self.source == SourceId::Win32kClipboard
            && match call {
                ClipboardCall::Read { caller, .. } => *caller == self.process,
                ClipboardCall::Set { process, .. } => *process == self.process,
                ClipboardCall::SetDenied { .. } => false,
            }
    }
}

fn last_error(operation: &'static str) -> CanaryError {
    // SAFETY: reads the calling thread's last-error value; no preconditions.
    CanaryError::Os { operation, code: unsafe { GetLastError() }.0 }
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Creation time of the process behind `process`, as a FILETIME value.
fn process_creation_time(process: HANDLE) -> Result<u64, CanaryError> {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `process` is a process handle with query access that is open
    // for the duration of the call; the four out-pointers are valid.
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }
        .map_err(|_| last_error("GetProcessTimes"))?;
    Ok(filetime_to_u64(created))
}

/// The exact [`ProcessKey`] of a child process started with `std::process`:
/// its PID and creation time. Works while the `Child` value exists, also after
/// the child has exited (the handle keeps the process object alive).
pub fn child_process_key(child: &std::process::Child) -> Result<ProcessKey, CanaryError> {
    Ok(ProcessKey::new(child.id(), process_creation_time(HANDLE(child.as_raw_handle()))?))
}

/// The sequence number of the clipboard of the calling process's window
/// station (`GetClipboardSequenceNumber`). This is a change counter: reading
/// it does not open the clipboard and reveals nothing about its content. Two
/// equal readings prove that clipboard was not modified in between.
pub fn clipboard_sequence_number() -> u32 {
    // SAFETY: no preconditions; the function only returns a counter.
    unsafe { GetClipboardSequenceNumber() }
}

/// The exact [`ProcessKey`] of the calling process: its PID and creation time.
pub fn current_process_key() -> Result<ProcessKey, CanaryError> {
    // SAFETY: both functions have no preconditions; the pseudo-handle
    // returned by GetCurrentProcess is always valid for the calling process.
    let (pid, handle) = unsafe { (GetCurrentProcessId(), GetCurrentProcess()) };
    Ok(ProcessKey::new(pid, process_creation_time(handle)?))
}

/// Runs the keyboard-sensor canary in the calling process (see the module
/// documentation). Expect Win32k event 1001 naming the returned process.
///
/// The call changes nothing: it removes a Raw Input registration that does
/// not exist. If the calling process *does* have a raw keyboard registration
/// (RADAR-13 never creates one), this removes it.
pub fn keyboard_canary() -> Result<CanaryReport, CanaryError> {
    let process = current_process_key()?;
    let device = RAWINPUTDEVICE {
        usUsagePage: raw_input::USAGE_PAGE_GENERIC,
        usUsage: raw_input::USAGE_KEYBOARD,
        dwFlags: RAWINPUTDEVICE_FLAGS(raw_input::RIDEV_REMOVE),
        hwndTarget: HWND(std::ptr::null_mut()),
    };
    // SAFETY: the slice holds one fully initialised RAWINPUTDEVICE and the
    // size argument is the size of that structure, as the API requires.
    let result = unsafe { RegisterRawInputDevices(&[device], size_of::<RAWINPUTDEVICE>() as u32) };
    let outcome = match result {
        Ok(()) => "succeeded".to_string(),
        // The event is logged whether or not the call succeeds; a failure is
        // reported in the text but does not make the canary fail.
        // SAFETY: reads the calling thread's last-error value; no preconditions.
        Err(_) => format!("failed with Win32 error {}", unsafe { GetLastError() }.0),
    };
    Ok(CanaryReport {
        source: SourceId::Win32kKeyboard,
        process,
        expected_event_ids: &[win32k::EVENT_REGISTER_RAW_INPUT],
        action: format!("RegisterRawInputDevices(usage page 1, usage 6, RIDEV_REMOVE, no target window) {outcome}"),
    })
}

/// Maps an exit code of the clipboard canary child to the step it stands for.
pub fn clipboard_child_step(exit_code: i32) -> Option<&'static str> {
    let index = usize::try_from(exit_code.checked_sub(CLIPBOARD_CHILD_STEP_BASE)?).ok()?;
    CLIPBOARD_CHILD_STEPS.get(index).copied()
}

/// The exit code for a failure at step `index` of [`CLIPBOARD_CHILD_STEPS`].
const fn step_code(index: usize) -> i32 {
    CLIPBOARD_CHILD_STEP_BASE + index as i32
}

/// Starts `child` (a command that ends up calling [`clipboard_canary_child`]
/// and exiting with its return value), waits up to `timeout` for it and
/// reports what to expect from the clipboard sensor.
///
/// The command's standard streams are redirected to null. On timeout the
/// child is killed. The returned report names the *child* process: the
/// clipboard events carry its PID and creation time.
pub fn run_clipboard_canary(child: &mut Command, timeout: Duration) -> Result<CanaryReport, CanaryError> {
    let mut running = child
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| CanaryError::ChildSpawn { message: error.to_string() })?;
    let handle = HANDLE(running.as_raw_handle());
    let key = child_process_key(&running);
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1).min(u32::MAX - 1);
    // SAFETY: `handle` is the child's process handle, owned by `running`,
    // which is alive for the whole call.
    let wait = unsafe { WaitForSingleObject(handle, millis) };
    if wait != WAIT_OBJECT_0 {
        let _ = running.kill();
        let _ = running.wait();
        return Err(if wait == WAIT_TIMEOUT { CanaryError::ChildTimeout } else { last_error("WaitForSingleObject") });
    }
    let status = running.wait().map_err(|error| CanaryError::ChildSpawn { message: error.to_string() })?;
    let process = key?;
    match status.code() {
        Some(CLIPBOARD_CHILD_OK) => Ok(CanaryReport {
            source: SourceId::Win32kClipboard,
            process,
            expected_event_ids: &CLIPBOARD_CANARY_EVENT_IDS,
            action: format!(
                "child process {} wrote \"{CLIPBOARD_CANARY_TEXT}\" to the clipboard of a private window station and read it back",
                process.pid
            ),
        }),
        exit_code => Err(CanaryError::ChildFailed { exit_code, step: exit_code.and_then(clipboard_child_step) }),
    }
}

/// A window station handle, closed on drop.
struct Station(HWINSTA);

impl Drop for Station {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateWindowStationW and is closed once.
        let _ = unsafe { CloseWindowStation(self.0) };
    }
}

/// A desktop handle, closed on drop.
struct Desktop(HDESK);

impl Drop for Desktop {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateDesktopW and is closed once.
        let _ = unsafe { CloseDesktop(self.0) };
    }
}

/// Restores the process window station and the thread desktop on drop.
struct Restore {
    station: Option<HWINSTA>,
    desktop: Option<HDESK>,
}

impl Drop for Restore {
    fn drop(&mut self) {
        // Order matters: SetThreadDesktop requires the desktop to belong to
        // the current process window station, so the station goes back first.
        if let Some(station) = self.station {
            // SAFETY: `station` is the window station the process was
            // attached to before the switch; that handle is still open.
            let _ = unsafe { SetProcessWindowStation(station) };
        }
        if let Some(desktop) = self.desktop {
            // SAFETY: `desktop` is the desktop the thread was attached to
            // before the switch; the thread owns no windows or hooks.
            let _ = unsafe { SetThreadDesktop(desktop) };
        }
    }
}

/// The clipboard of the calling thread's window station, closed on drop.
struct OpenedClipboard;

impl OpenedClipboard {
    fn open() -> Option<Self> {
        // SAFETY: opening the clipboard with no owner window has no preconditions.
        unsafe { OpenClipboard(None) }.ok().map(|()| Self)
    }
}

impl Drop for OpenedClipboard {
    fn drop(&mut self) {
        // SAFETY: this thread opened the clipboard (the value exists only after a successful open).
        let _ = unsafe { CloseClipboard() };
    }
}

fn wide_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Body of the clipboard canary **child process**; returns the process exit
/// code ([`CLIPBOARD_CHILD_OK`] or a step code, see [`CLIPBOARD_CHILD_STEPS`]).
///
/// Call it only from a process started for this purpose, on a thread that
/// owns no windows, and exit with the returned value. It switches the whole
/// process to a private window station for the duration of the call (see the
/// module documentation for the exact steps). It never opens the clipboard of
/// the window station the process started on.
pub fn clipboard_canary_child() -> i32 {
    match clipboard_canary_steps() {
        Ok(()) => CLIPBOARD_CHILD_OK,
        Err(step) => step_code(step),
    }
}

/// Runs the steps; the error is the index of the failed step.
fn clipboard_canary_steps() -> Result<(), usize> {
    on_private_station(|| {
        let text = wide_z(CLIPBOARD_CANARY_TEXT);

        // Steps 5 and 6: write the constant.
        {
            let _clipboard = OpenedClipboard::open().ok_or(5usize)?;
            // SAFETY: the clipboard is open on this thread.
            unsafe { EmptyClipboard() }.map_err(|_| 6usize)?;
            let memory = copy_to_global(&text).ok_or(6usize)?;
            // SAFETY: the clipboard is open and `memory` is a movable global
            // block holding NUL-terminated UTF-16 text. On success the system
            // owns the block; on failure it is leaked, which is harmless in a
            // process that is about to exit.
            unsafe { SetClipboardData(CF_UNICODETEXT, Some(HANDLE(memory.0))) }.map_err(|_| 6usize)?;
        }

        // Steps 7, 8 and 9: read it back and compare.
        {
            let _clipboard = OpenedClipboard::open().ok_or(7usize)?;
            // SAFETY: the clipboard is open on this thread.
            let data = unsafe { GetClipboardData(CF_UNICODETEXT) }.map_err(|_| 8usize)?;
            let read = read_global_wide(HGLOBAL(data.0), text.len()).ok_or(8usize)?;
            if read != text {
                return Err(9);
            }
        }

        Ok(())
    })
}

/// Steps 0 to 4 of [`CLIPBOARD_CHILD_STEPS`]: moves the process to a
/// brand-new private window station and the calling thread to a new desktop
/// on it, verifies that, runs `body` there and moves both back on every
/// return path. The error is the index of the failed step; `body` is not
/// called unless the verification (step 4) passed, so it can never act on
/// the clipboard of the window station the process started on.
///
/// `body` must leave the thread without windows or hooks: otherwise the
/// thread cannot be moved back to its original desktop.
fn on_private_station<T>(body: impl FnOnce() -> Result<T, usize>) -> Result<T, usize> {
    // SAFETY: no preconditions; reads the process's current window station handle.
    let original_station = unsafe { GetProcessWindowStation() }.ok();
    // SAFETY: no preconditions; reads the calling thread's current desktop handle.
    let original_desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.ok();
    // SAFETY: no preconditions.
    let pid = unsafe { GetCurrentProcessId() };

    // Step 0: a brand-new window station. CWF_CREATE_ONLY makes the call fail
    // if an object with this name already exists, so an existing station
    // (in particular the interactive WinSta0) can never be returned.
    let station_name = wide_z(&format!("R13Canary-{pid}"));
    // SAFETY: the name is a NUL-terminated UTF-16 string that outlives the call.
    let station =
        unsafe { CreateWindowStationW(PCWSTR(station_name.as_ptr()), CWF_CREATE_ONLY, WINSTA_ALL_ACCESS, None) }
            .map(Station)
            .map_err(|_| 0usize)?;

    // Locals are dropped in reverse order of declaration, on every return
    // path: first `restore` (back to the original station and desktop), then
    // the private desktop, then the private station.
    let mut desktop_slot: Option<Desktop> = None;
    let mut restore = Restore { station: None, desktop: None };

    // Step 1.
    // SAFETY: `station.0` is a valid window station handle with full access.
    unsafe { SetProcessWindowStation(station.0) }.map_err(|_| 1usize)?;
    restore.station = original_station;

    // Step 2: a desktop on the new station (CreateDesktopW creates on the
    // process window station, which is now the private one).
    let desktop_name = wide_z("R13CanaryDesktop");
    // SAFETY: the name is a NUL-terminated UTF-16 string that outlives the call; no device or devmode is given.
    let created = unsafe {
        CreateDesktopW(
            PCWSTR(desktop_name.as_ptr()),
            PCWSTR::null(),
            None,
            DESKTOP_CONTROL_FLAGS(0),
            DESKTOP_ALL_ACCESS,
            None,
        )
    }
    .map_err(|_| 2usize)?;
    let desktop = desktop_slot.insert(Desktop(created));

    // Step 3.
    // SAFETY: `desktop.0` is a valid desktop handle; the documented
    // requirement (the thread owns no windows or hooks) is this function's contract.
    unsafe { SetThreadDesktop(desktop.0) }.map_err(|_| 3usize)?;
    restore.desktop = original_desktop;

    // Step 4: refuse to go on unless the process really is on the private
    // station and the thread on the private desktop.
    // SAFETY: no preconditions; reads the process's current window station handle.
    let now_station = unsafe { GetProcessWindowStation() }.ok();
    // SAFETY: no preconditions; reads the calling thread's current desktop handle.
    let now_desktop = unsafe { GetThreadDesktop(GetCurrentThreadId()) }.ok();
    if now_station != Some(station.0) || now_desktop != Some(desktop.0) || now_station == original_station {
        return Err(4);
    }

    body()
}

/// Copies UTF-16 units into a new movable global memory block.
fn copy_to_global(units: &[u16]) -> Option<HGLOBAL> {
    let bytes = size_of_val(units);
    // SAFETY: plain allocation; the result is checked.
    let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) }.ok()?;
    // SAFETY: `memory` is a valid movable block; the lock result is checked.
    let target = unsafe { GlobalLock(memory) }.cast::<u16>();
    if target.is_null() {
        return None;
    }
    // SAFETY: the locked block is at least `bytes` long (it was allocated
    // with that size), global memory is aligned for u16, and the source and
    // destination do not overlap.
    unsafe { std::ptr::copy_nonoverlapping(units.as_ptr(), target, units.len()) };
    // SAFETY: the block was locked above. GlobalUnlock reports "no longer
    // locked" as an error value, which is the expected outcome here.
    let _ = unsafe { GlobalUnlock(memory) };
    Some(memory)
}

/// Reads at most `max_units` UTF-16 units from a global memory block.
fn read_global_wide(memory: HGLOBAL, max_units: usize) -> Option<Vec<u16>> {
    // SAFETY: `memory` is a clipboard data handle returned by GetClipboardData; the results are checked.
    let (size, source) = unsafe { (GlobalSize(memory), GlobalLock(memory).cast::<u16>()) };
    if source.is_null() {
        return None;
    }
    let units = (size / 2).min(max_units);
    // SAFETY: the locked block is `size` bytes long, so `units` (<= size / 2)
    // u16 values are readable; global memory is aligned for u16; the data is
    // copied out before the block is unlocked.
    let copy = unsafe { std::slice::from_raw_parts(source, units) }.to_vec();
    // SAFETY: the block was locked above.
    let _ = unsafe { GlobalUnlock(memory) };
    Some(copy)
}

#[cfg(test)]
mod sequence_probe;

#[cfg(test)]
mod tests {
    use super::*;

    const T1: u64 = 134_000_000_000_000_000;

    fn keyboard_report(process: ProcessKey) -> CanaryReport {
        CanaryReport { source: SourceId::Win32kKeyboard, process, expected_event_ids: &[1001], action: String::new() }
    }

    fn registration(process: ProcessKey, usage_page: u16, usage: u16, flags: u32) -> ObservationKind {
        ObservationKind::RawInputRegistration {
            process,
            usage_page,
            usage,
            flags,
            windows: 0,
            visible_windows: 0,
            succeeded: true,
        }
    }

    #[test]
    fn keyboard_report_matches_only_its_own_removal() {
        let me = ProcessKey::new(100, T1);
        let report = keyboard_report(me);
        assert!(report.matches(&registration(me, 1, 6, 1)));
        // Extra flag bits do not matter as long as RIDEV_REMOVE is set.
        assert!(report.matches(&registration(me, 1, 6, 0x101)));
        // A failed call is still the canary's call.
        let failed = ObservationKind::RawInputRegistration {
            process: me,
            usage_page: 1,
            usage: 6,
            flags: 1,
            windows: 0,
            visible_windows: 0,
            succeeded: false,
        };
        assert!(report.matches(&failed));

        assert!(!report.matches(&registration(me, 1, 6, 0)), "a registration is not the canary");
        assert!(!report.matches(&registration(me, 1, 2, 1)), "mouse usage");
        assert!(!report.matches(&registration(me, 12, 6, 1)), "other usage page");
        assert!(!report.matches(&registration(ProcessKey::new(101, T1), 1, 6, 1)), "other PID");
        assert!(!report.matches(&registration(ProcessKey::new(100, T1 + 1), 1, 6, 1)), "same PID, other instance");
        assert!(!report.matches(&registration(ProcessKey::weak(100), 1, 6, 1)), "a weak key is not a match");
        assert!(!report.matches(&ObservationKind::ClipboardWrite {
            writer: me,
            class: ClipboardWriteClass::Write,
            calls: 1,
            rewrite: None
        }));
        // A keyboard canary never matches a raw clipboard call, whoever made it.
        assert!(!report.matches_call(&ClipboardCall::Set { process: me, at: T1 }));
        assert!(!report.matches_call(&ClipboardCall::Read { caller: me, owner: None, sequence: 1, at: T1 }));
    }

    fn clipboard_report(process: ProcessKey) -> CanaryReport {
        CanaryReport { source: SourceId::Win32kClipboard, process, expected_event_ids: &[463], action: String::new() }
    }

    #[test]
    fn clipboard_report_matches_reads_and_writes_of_its_process_only() {
        let child = ProcessKey::new(200, T1);
        let report = clipboard_report(child);
        let write = |writer, class| ObservationKind::ClipboardWrite { writer, class, calls: 1, rewrite: None };
        assert!(report.matches(&ObservationKind::ClipboardRead { caller: child, owner: None, sequence: 1, calls: 1 }));
        assert!(report.matches(&ObservationKind::ClipboardRead { caller: child, owner: None, sequence: 1, calls: 3 }));
        assert!(report.matches(&write(child, ClipboardWriteClass::Write)));
        let other = ProcessKey::new(201, T1);
        assert!(!report.matches(&ObservationKind::ClipboardRead {
            caller: other,
            owner: Some(child),
            sequence: 1,
            calls: 1
        }));
        assert!(!report.matches(&write(ProcessKey::weak(200), ClipboardWriteClass::Write)));
        assert!(!report.matches(&write(other, ClipboardWriteClass::Write)));
        // The canary writes on its own initiative and is not restricted: no other class is its doing.
        for class in [
            ClipboardWriteClass::Render,
            ClipboardWriteClass::SynthesizedByRead,
            ClipboardWriteClass::SuspectedRewrite,
            ClipboardWriteClass::Denied,
        ] {
            assert!(!report.matches(&write(child, class)), "{class:?}");
        }
        assert!(!report.matches(&registration(child, 1, 6, 1)));
    }

    #[test]
    fn clipboard_report_matches_raw_calls_of_its_process_only() {
        let child = ProcessKey::new(200, T1);
        let report = clipboard_report(child);
        assert!(report.matches_call(&ClipboardCall::Set { process: child, at: T1 + 1 }));
        assert!(report.matches_call(&ClipboardCall::Read { caller: child, owner: None, sequence: 1, at: T1 + 2 }));
        assert!(
            !report.matches_call(&ClipboardCall::SetDenied { process: child, at: T1 + 1 }),
            "a refused write is a failed canary"
        );
        let other = ProcessKey::new(201, T1);
        assert!(!report.matches_call(&ClipboardCall::Set { process: other, at: T1 + 1 }));
        assert!(!report.matches_call(&ClipboardCall::Read {
            caller: other,
            owner: Some(child),
            sequence: 1,
            at: T1 + 2
        }));
        assert!(
            !report.matches_call(&ClipboardCall::Set { process: ProcessKey::new(200, T1 + 1), at: T1 + 1 }),
            "same PID, other instance"
        );
        assert!(
            !report.matches_call(&ClipboardCall::Set { process: ProcessKey::weak(200), at: T1 + 1 }),
            "a weak key is not a match"
        );
    }

    #[test]
    fn child_exit_codes_map_to_steps() {
        assert_eq!(clipboard_child_step(CLIPBOARD_CHILD_OK), None);
        assert_eq!(clipboard_child_step(CLIPBOARD_CHILD_STEP_BASE), Some("CreateWindowStationW"));
        assert_eq!(clipboard_child_step(step_code(4)), Some("verify private window station"));
        let last = CLIPBOARD_CHILD_STEPS.len() - 1;
        assert_eq!(clipboard_child_step(step_code(last)), Some("compare with the canary constant"));
        assert_eq!(clipboard_child_step(step_code(last + 1)), None);
        assert_eq!(clipboard_child_step(CLIPBOARD_CHILD_STEP_BASE - 1), None);
        assert_eq!(clipboard_child_step(1), None);
        assert_eq!(clipboard_child_step(-1), None);
        assert_eq!(clipboard_child_step(i32::MIN), None);
        assert_eq!(clipboard_child_step(i32::MAX), None);
    }

    #[test]
    fn error_text() {
        assert_eq!(
            CanaryError::ChildFailed { exit_code: Some(42), step: clipboard_child_step(42) }.to_string(),
            "the canary child failed at step \"CreateDesktopW\" (exit code Some(42))"
        );
        assert_eq!(
            CanaryError::ChildFailed { exit_code: Some(3), step: None }.to_string(),
            "the canary child ended with unexpected exit code Some(3)"
        );
        assert_eq!(
            CanaryError::Os { operation: "GetProcessTimes", code: 5 }.to_string(),
            "GetProcessTimes failed with Win32 error 5"
        );
    }

    #[test]
    fn filetime_halves_are_combined() {
        assert_eq!(
            filetime_to_u64(FILETIME { dwLowDateTime: 0xDDCC_BBAA, dwHighDateTime: 0x01DC_0011 }),
            0x01DC_0011_DDCC_BBAA
        );
        assert_eq!(filetime_to_u64(FILETIME::default()), 0);
    }

    #[test]
    fn current_process_key_is_exact_and_stable() {
        let a = current_process_key().unwrap();
        let b = current_process_key().unwrap();
        assert_eq!(a, b);
        assert_eq!(a.pid, std::process::id());
        assert!(a.is_exact());
        // Created after 2020-01-01 and not in the far future: a sanity check on the FILETIME conversion.
        assert!(a.created > 132_223_104_000_000_000, "creation time {} looks wrong", a.created);
        assert!(a.created < 160_000_000_000_000_000, "creation time {} looks wrong", a.created);
    }

    #[test]
    fn missing_child_program_is_a_spawn_error() {
        let mut command = Command::new("c:/this/program/does/not/exist/r13-canary.exe");
        assert!(matches!(
            run_clipboard_canary(&mut command, Duration::from_secs(1)),
            Err(CanaryError::ChildSpawn { .. })
        ));
    }

    #[test]
    fn child_with_an_unknown_exit_code_is_reported_as_failed() {
        // `cmd /c exit 3` is not a canary child: its exit code maps to no step.
        let mut command = Command::new(std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into()));
        command.args(["/c", "exit", "3"]);
        assert_eq!(
            run_clipboard_canary(&mut command, Duration::from_secs(30)),
            Err(CanaryError::ChildFailed { exit_code: Some(3), step: None })
        );
        let mut command = Command::new(std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into()));
        command.args(["/c", "exit", "43"]);
        assert_eq!(
            run_clipboard_canary(&mut command, Duration::from_secs(30)),
            Err(CanaryError::ChildFailed { exit_code: Some(43), step: Some("SetThreadDesktop") })
        );
    }

    /// The keyboard canary itself needs no elevation: it only makes the call.
    /// (Seeing the resulting event needs a session; that is the etw_tail self-test.)
    #[test]
    fn keyboard_canary_reports_this_process() {
        let report = keyboard_canary().unwrap();
        assert_eq!(report.source, SourceId::Win32kKeyboard);
        assert_eq!(report.process, current_process_key().unwrap());
        assert_eq!(report.expected_event_ids, &[1001]);
        assert!(report.action.starts_with("RegisterRawInputDevices("));
        assert!(report.matches(&registration(report.process, 1, 6, raw_input::RIDEV_REMOVE)));
    }
}
