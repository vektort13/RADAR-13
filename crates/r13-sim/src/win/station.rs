//! The private window station: where every clipboard *content* operation of
//! this crate happens.
//!
//! # Why
//!
//! The clipboard belongs to a window station. A process that moves itself to
//! a window station of its own gets an empty clipboard that no other program
//! of the user shares, so it can write, empty and read there without
//! touching what the user copied.
//!
//! # Algorithm of [`PrivateStation::create`]
//!
//! 1. Remember the process window station and the thread desktop
//!    (`GetProcessWindowStation`, `GetThreadDesktop`) and read the station's
//!    name. If the name cannot be read, stop: isolation could not be verified.
//! 2. `CreateWindowStationW(name, CWF_CREATE_ONLY, WINSTA_ALL_ACCESS)` with
//!    the unique name `R13SIM-<hex pid>-<hex creation time>`. Windows allows
//!    a *named* station only to administrators. In mode `auto`, when it
//!    answers `ERROR_ACCESS_DENIED`, call `CreateWindowStationW(NULL, 0, ...)`
//!    instead: Windows then names the station after the caller's logon
//!    session (`Service-0x<high>-<low>$`), creating it or opening the one
//!    that exists.
//! 3. Read the new station's name back (`GetUserObjectInformationW(UOI_NAME)`)
//!    and require that it has the shape of a private station, is not
//!    `WinSta0`, and differs from the name read in step 1.
//! 4. `SetProcessWindowStation(new)`.
//! 5. `CreateDesktopW("R13SimDesk", GENERIC_ALL)` — created inside the
//!    process window station, which is now the private one.
//! 6. `SetThreadDesktop(desktop)`. The calling thread must not own windows
//!    or hooks yet; the simulator's child roles call this first thing.
//! 7. [`PrivateStation::verify`]: read the process window station name and
//!    the thread desktop name again and compare them with the expected ones.
//!
//! [`PrivateStation::join`] does the same for a station created by another
//! simulator process, with `OpenWindowStationW` / `OpenDesktopW` by name.
//! The name comes from a command line and is checked against
//! [`crate::names::is_private_station_name`] before anything is opened.
//!
//! Dropping the guard switches the thread and the process back and closes
//! both handles; Windows destroys the station when its last handle is gone.
//!
//! # What is guaranteed
//!
//! Content functions in [`super::clipboard`] take a `&PrivateStation`, so
//! code that never attached to one cannot call them, and each of them runs
//! [`verify_attached`] immediately before touching the clipboard: if the
//! process is not (or no longer) on the private station, the operation is
//! refused and nothing is written or read.
//!
//! # What is not guaranteed
//!
//! * A logon-session station is not exclusive: `CreateWindowStationW(NULL)`
//!   returns the same station to every process of that logon session, so
//!   simulators that use this mode at the same time share it and their
//!   clipboard operations can interleave, and any other program of that
//!   logon session that works on its unnamed station would see the lab text
//!   there. It is still never the interactive clipboard.
//! * The checks compare names. They rely on Windows returning the true name
//!   of the process window station.

use std::marker::PhantomData;
use std::sync::{Mutex, PoisonError};

use serde_json::json;
use windows::Win32::Foundation::{GENERIC_ALL, HANDLE};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW, DESKTOP_CONTROL_FLAGS,
    GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW, HDESK, HWINSTA, OpenDesktopW,
    OpenWindowStationW, SetProcessWindowStation, SetThreadDesktop, UOI_NAME,
};
use windows::Win32::UI::WindowsAndMessaging::{CWF_CREATE_ONLY, WINSTA_ALL_ACCESS};
use windows::core::PCWSTR;

use super::{WinResult, current_thread_id, wide, win};
use crate::cli::StationMode;
use crate::error::SimError;
use crate::names;
use crate::report::Recorder;

const ERROR_ACCESS_DENIED: u32 = 5;
const STATION_ACCESS: u32 = WINSTA_ALL_ACCESS as u32;

/// Name of the private station this process is attached to, if any.
/// Written by [`PrivateStation`] only; read by [`verify_attached`].
static ATTACHED: Mutex<Option<String>> = Mutex::new(None);

fn set_attached(name: Option<String>) {
    *ATTACHED.lock().unwrap_or_else(PoisonError::into_inner) = name;
}

/// Name of a window station or desktop object.
fn object_name(object: HANDLE) -> WinResult<String> {
    let mut buffer = [0u16; 128];
    let mut needed = 0u32;
    let bytes = u32::try_from(std::mem::size_of_val(&buffer)).unwrap_or(0);
    // SAFETY: `buffer` is writable for `bytes` bytes and `needed` is a live
    // u32; both outlive the call. An invalid handle makes the call fail.
    win(unsafe {
        GetUserObjectInformationW(object, UOI_NAME, Some(buffer.as_mut_ptr().cast()), bytes, Some(&mut needed))
    })?;
    let end = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    Ok(String::from_utf16_lossy(buffer.get(..end).unwrap_or_default()))
}

/// Name of the window station the process is attached to right now.
pub(crate) fn process_station_name() -> WinResult<String> {
    // SAFETY: no preconditions; the returned handle is borrowed from the
    // system and must not be closed, and it is not.
    let station = win(unsafe { GetProcessWindowStation() })?;
    object_name(HANDLE(station.0))
}

/// Name of the desktop the calling thread is attached to right now.
pub(crate) fn thread_desktop_name() -> WinResult<String> {
    // SAFETY: no preconditions; the returned handle is borrowed from the
    // system and must not be closed, and it is not.
    let desktop = win(unsafe { GetThreadDesktop(current_thread_id()) })?;
    object_name(HANDLE(desktop.0))
}

/// Checks that the process is on `expected` (a private station) and the
/// calling thread on the private desktop, right now.
fn verify_names(expected: &str) -> Result<(), SimError> {
    if !names::is_private_station_name(expected) {
        return Err(SimError::Isolation(format!("'{expected}' is not a private station name")));
    }
    let station = process_station_name()
        .map_err(|code| SimError::Isolation(format!("cannot read the process window station name (error {code})")))?;
    if names::is_interactive_station_name(&station) || !station.eq_ignore_ascii_case(expected) {
        return Err(SimError::Isolation(format!(
            "the process is on window station '{station}', expected '{expected}'"
        )));
    }
    let desktop = thread_desktop_name()
        .map_err(|code| SimError::Isolation(format!("cannot read the thread desktop name (error {code})")))?;
    if !names::is_private_desktop_name(&desktop) {
        return Err(SimError::Isolation(format!(
            "the thread is on desktop '{desktop}', expected '{}'",
            names::DESKTOP_NAME
        )));
    }
    Ok(())
}

/// The last line of defence of every clipboard content operation: succeeds
/// only if a [`PrivateStation`] guard is alive in this process *and* the
/// process window station and the calling thread's desktop are, right now,
/// the ones that guard attached. In a process that never created or joined
/// a private station it always fails.
pub(crate) fn verify_attached() -> Result<(), SimError> {
    let expected = ATTACHED.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match expected {
        Some(name) => verify_names(&name),
        None => Err(SimError::Isolation("this process is not attached to a private window station".to_string())),
    }
}

/// Proof that the process moved itself to a private window station and the
/// calling thread to a desktop in it. See the module documentation.
///
/// Not `Send`: the desktop attachment belongs to the thread that made it.
#[derive(Debug)]
pub(crate) struct PrivateStation {
    station: HWINSTA,
    desktop: Option<HDESK>,
    previous_station: HWINSTA,
    previous_desktop: HDESK,
    process_switched: bool,
    thread_switched: bool,
    name: String,
    _not_send: PhantomData<*const ()>,
}

impl PrivateStation {
    /// Creates a private station and attaches to it. Every Windows call is
    /// recorded as a step. See the module documentation for the algorithm.
    pub(crate) fn create(rec: &Recorder, mode: StationMode) -> Result<Self, SimError> {
        let (previous_station, previous_desktop, previous_name) = current_attachment()?;

        let unique = names::unique_station_name(rec.pid(), rec.process_created_filetime());
        let mut station: Option<HWINSTA> = None;
        if mode != StationMode::LogonSession {
            let name_w = wide(&unique);
            let created = rec.call(
                "CreateWindowStationW",
                json!({"name": unique, "flags": "CWF_CREATE_ONLY", "access": "WINSTA_ALL_ACCESS"}),
                // SAFETY: `name_w` is a NUL-terminated UTF-16 string that
                // outlives the call; no security attributes are passed.
                || win(unsafe { CreateWindowStationW(PCWSTR(name_w.as_ptr()), CWF_CREATE_ONLY, STATION_ACCESS, None) }),
            );
            match created {
                Ok(handle) => station = Some(handle),
                Err(ERROR_ACCESS_DENIED) if mode == StationMode::Auto => {
                    rec.note(
                        "a named window station needs an administrator token (ERROR_ACCESS_DENIED); \
                         falling back to the logon-session station",
                    );
                }
                Err(code) => return Err(SimError::Api { api: "CreateWindowStationW", code }),
            }
        }
        let station = match station {
            Some(handle) => handle,
            None => rec
                .call(
                    "CreateWindowStationW",
                    json!({"name": null, "flags": 0, "access": "WINSTA_ALL_ACCESS"}),
                    // SAFETY: a null name is documented: Windows forms the
                    // name from the logon session; no pointers are passed.
                    || win(unsafe { CreateWindowStationW(PCWSTR::null(), 0, STATION_ACCESS, None) }),
                )
                .map_err(|code| SimError::Api { api: "CreateWindowStationW", code })?,
        };
        Self::attach(rec, station, previous_station, previous_desktop, &previous_name, None, true)
    }

    /// Attaches to a private station created by another simulator process.
    ///
    /// `station_name` and `desktop_name` are external input: both are checked
    /// against the private-name rules before anything is opened, so this
    /// function cannot be used to attach to `WinSta0`.
    pub(crate) fn join(rec: &Recorder, station_name: &str, desktop_name: &str) -> Result<Self, SimError> {
        if !names::is_private_station_name(station_name) || !names::is_private_desktop_name(desktop_name) {
            return Err(SimError::Isolation(format!(
                "refusing to open '{station_name}\\{desktop_name}': not a private station of this simulator"
            )));
        }
        let (previous_station, previous_desktop, previous_name) = current_attachment()?;
        let name_w = wide(station_name);
        let station = rec
            .call(
                "OpenWindowStationW",
                json!({"name": station_name, "access": "WINSTA_ALL_ACCESS"}),
                // SAFETY: `name_w` is a NUL-terminated UTF-16 string that outlives the call.
                || win(unsafe { OpenWindowStationW(PCWSTR(name_w.as_ptr()), false, STATION_ACCESS) }),
            )
            .map_err(|code| SimError::Api { api: "OpenWindowStationW", code })?;
        Self::attach(rec, station, previous_station, previous_desktop, &previous_name, Some(station_name), false)
    }

    /// Steps 3-7 of the algorithm. Takes ownership of `station`.
    fn attach(
        rec: &Recorder,
        station: HWINSTA,
        previous_station: HWINSTA,
        previous_desktop: HDESK,
        previous_name: &str,
        expected_name: Option<&str>,
        create_desktop: bool,
    ) -> Result<Self, SimError> {
        // From here on `guard` owns the handle; every early return cleans up through `Drop`.
        let mut guard = Self {
            station,
            desktop: None,
            previous_station,
            previous_desktop,
            process_switched: false,
            thread_switched: false,
            name: String::new(),
            _not_send: PhantomData,
        };
        let name = object_name(HANDLE(station.0))
            .map_err(|code| SimError::Isolation(format!("cannot read the new window station's name (error {code})")))?;
        let acceptable = names::is_private_station_name(&name)
            && !name.eq_ignore_ascii_case(previous_name)
            && expected_name.is_none_or(|expected| name.eq_ignore_ascii_case(expected));
        if !acceptable {
            return Err(SimError::Isolation(format!(
                "the window station obtained is named '{name}' (was on '{previous_name}'): not a private one"
            )));
        }
        guard.name = name;

        rec.call(
            "SetProcessWindowStation",
            json!({"station": guard.name}),
            // SAFETY: `station` is a live window station handle owned by `guard`.
            || win(unsafe { SetProcessWindowStation(station) }),
        )
        .map_err(|code| SimError::Api { api: "SetProcessWindowStation", code })?;
        guard.process_switched = true;

        let desktop_w = wide(names::DESKTOP_NAME);
        let (api, desktop) = if create_desktop {
            let result =
                rec.call("CreateDesktopW", json!({"name": names::DESKTOP_NAME, "access": "GENERIC_ALL"}), || {
                    // SAFETY: `desktop_w` is a NUL-terminated UTF-16 string that
                    // outlives the call; device, devmode and security attributes are null as documented.
                    win(unsafe {
                        CreateDesktopW(
                            PCWSTR(desktop_w.as_ptr()),
                            PCWSTR::null(),
                            None,
                            DESKTOP_CONTROL_FLAGS(0),
                            GENERIC_ALL.0,
                            None,
                        )
                    })
                });
            ("CreateDesktopW", result)
        } else {
            let result =
                rec.call("OpenDesktopW", json!({"name": names::DESKTOP_NAME, "access": "GENERIC_ALL"}), || {
                    // SAFETY: `desktop_w` is a NUL-terminated UTF-16 string that outlives the call.
                    win(unsafe {
                        OpenDesktopW(PCWSTR(desktop_w.as_ptr()), DESKTOP_CONTROL_FLAGS(0), false, GENERIC_ALL.0)
                    })
                });
            ("OpenDesktopW", result)
        };
        let desktop = desktop.map_err(|code| SimError::Api { api, code })?;
        guard.desktop = Some(desktop);

        rec.call(
            "SetThreadDesktop",
            json!({"desktop": names::DESKTOP_NAME}),
            // SAFETY: `desktop` is a live desktop handle owned by `guard`.
            || win(unsafe { SetThreadDesktop(desktop) }),
        )
        .map_err(|code| SimError::Api { api: "SetThreadDesktop", code })?;
        guard.thread_switched = true;

        set_attached(Some(guard.name.clone()));
        guard.verify()?;
        Ok(guard)
    }

    /// Name of the private window station.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Re-checks, now, that the process and the calling thread are still on
    /// this private station and its desktop.
    pub(crate) fn verify(&self) -> Result<(), SimError> {
        verify_names(&self.name)
    }
}

impl Drop for PrivateStation {
    fn drop(&mut self) {
        set_attached(None);
        if self.thread_switched {
            // SAFETY: `previous_desktop` is the handle the system gave for
            // this thread's original desktop; it stays valid for the process
            // lifetime. Failure (windows still alive on the private desktop)
            // is harmless: the process is about to end.
            let _ = unsafe { SetThreadDesktop(self.previous_desktop) };
        }
        if self.process_switched {
            // SAFETY: `previous_station` is the process's original window
            // station handle, valid for the process lifetime.
            let _ = unsafe { SetProcessWindowStation(self.previous_station) };
        }
        if let Some(desktop) = self.desktop.take() {
            // SAFETY: `desktop` was returned by CreateDesktopW/OpenDesktopW,
            // is owned by this guard and is closed exactly once.
            let _ = unsafe { CloseDesktop(desktop) };
        }
        // SAFETY: `station` was returned by CreateWindowStationW/OpenWindowStationW,
        // is owned by this guard and is closed exactly once.
        let _ = unsafe { CloseWindowStation(self.station) };
    }
}

/// The process window station, the thread desktop and the station's name, as they are now.
fn current_attachment() -> Result<(HWINSTA, HDESK, String), SimError> {
    // SAFETY: no preconditions; the handle is borrowed from the system and never closed here.
    let station = win(unsafe { GetProcessWindowStation() })
        .map_err(|code| SimError::Api { api: "GetProcessWindowStation", code })?;
    // SAFETY: no preconditions; the handle is borrowed from the system and never closed here.
    let desktop = win(unsafe { GetThreadDesktop(current_thread_id()) })
        .map_err(|code| SimError::Api { api: "GetThreadDesktop", code })?;
    let name = object_name(HANDLE(station.0))
        .map_err(|code| SimError::Isolation(format!("cannot read the current window station's name (error {code})")))?;
    Ok((station, desktop, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::TickClock;

    // These tests only *read* names. Creating a station inside the test
    // process would move every test thread's process to it; the real
    // create/join/verify paths are exercised through the binary in
    // `tests/scenarios.rs`.

    #[test]
    fn current_names_are_readable() {
        let station = process_station_name().expect("station name");
        let desktop = thread_desktop_name().expect("desktop name");
        assert!(!station.is_empty());
        assert!(!desktop.is_empty());
        // The test process never attaches to a private station itself.
        assert!(!names::is_private_desktop_name(&desktop), "{desktop}");
    }

    #[test]
    fn a_process_that_never_attached_is_refused() {
        assert!(matches!(verify_attached(), Err(SimError::Isolation(_))));
    }

    #[test]
    fn verify_names_refuses_the_station_we_are_actually_on() {
        // Whatever station the tests run on, it is not accepted as private
        // under a name that is not private...
        let here = process_station_name().expect("station name");
        if !names::is_private_station_name(&here) {
            assert!(matches!(verify_names(&here), Err(SimError::Isolation(_))));
        }
        // ...and a private name we are not on is refused too.
        assert!(matches!(verify_names("R13SIM-1-1"), Err(SimError::Isolation(_))));
        assert!(matches!(verify_names("WinSta0"), Err(SimError::Isolation(_))));
    }

    #[test]
    fn join_refuses_foreign_names_before_opening_anything() {
        let rec = Recorder::new("t", 1, 1, Box::new(TickClock::starting_at(0)), false);
        for (station, desktop) in
            [("WinSta0", names::DESKTOP_NAME), ("R13SIM-1-2", "Default"), ("Service-0x0-3e7", names::DESKTOP_NAME)]
        {
            assert!(
                matches!(PrivateStation::join(&rec, station, desktop), Err(SimError::Isolation(_))),
                "{station}\\{desktop}"
            );
        }
        assert!(rec.snapshot().steps.is_empty(), "no Windows call may be made for a refused name");
    }

    #[test]
    fn invalid_handle_has_no_name() {
        assert!(object_name(HANDLE(std::ptr::null_mut())).is_err());
    }
}
