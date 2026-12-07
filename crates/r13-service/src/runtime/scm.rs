//! Running under the service control manager: `radar13-service run --service`.
//!
//! # Algorithm
//!
//! 1. [`run_service`] calls `StartServiceCtrlDispatcherW` with one entry
//!    (name [`SERVICE_NAME`] = `RADAR13`, the installer's service name; the
//!    function `service_main`). The call connects the process to the
//!    service control manager and returns only after the service has
//!    reported `SERVICE_STOPPED`; meanwhile the calling (main) thread
//!    delivers the controls to `control_handler`. A process that the manager
//!    did not start cannot connect: the call fails at once with
//!    `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` (1063). The command then
//!    prints [`NOT_A_SERVICE_MESSAGE`] on standard error and a `refused`
//!    event (`not_a_service`) on standard output, and exits with
//!    `EXIT_NOT_A_SERVICE` = 4, having touched nothing.
//! 2. `service_main` runs on a thread of the dispatcher. It registers
//!    `control_handler` (`RegisterServiceCtrlHandlerExW`) and reports
//!    `SERVICE_START_PENDING`, checkpoint 1. If the registration fails the
//!    thread ends at once: without the status handle nothing can be
//!    reported, and the manager sees a service that never left
//!    `START_PENDING`. Arguments given to `sc start` are ignored.
//! 3. It starts the pulse thread (below) and runs
//!    `coordinator::run_installed` with [`ScmLifecycle`], which reports the
//!    start steps, `SERVICE_RUNNING` and `SERVICE_STOP_PENDING` as they
//!    happen. A panic that escapes it is caught here and becomes exit code
//!    `EXIT_PANIC` = 3.
//! 4. When `run_installed` returns, the pulse thread is stopped and joined,
//!    and `SERVICE_STOPPED` is reported with the exit code ([`exit_status`])
//!    as the very last action: after it the manager may end the process.
//!
//! # Status ([`StatusMachine`], pure)
//!
//! | event | allowed in | new state | checkpoint | wait hint | controls accepted |
//! |---|---|---|---|---|---|
//! | start | (none) | `START_PENDING` | 1 | [`START_WAIT_HINT`] = 10 s | none |
//! | progress, pulse | `START_PENDING`, `STOP_PENDING` | unchanged | + 1 | unchanged | none |
//! | running | `START_PENDING` | `RUNNING` | 0 | 0 | stop, shutdown, pre-shutdown, session change |
//! | stopping | `START_PENDING`, `RUNNING` | `STOP_PENDING` | 1 | [`STOP_WAIT_HINT`] = 10 s | none |
//! | stopped | any but `STOPPED` | `STOPPED` | 0 | 0 | none |
//!
//! Any other event changes nothing and reports nothing (a second
//! `stopping`, a `running` after a stop, anything after `STOPPED`). No
//! control is accepted while a state is pending: the manager then refuses a
//! stop during the start itself, and a system shutdown during the start ends
//! the process without an orderly stop (as for a killed process: the next
//! start reports the gap).
//!
//! The pulse thread advances the checkpoint every [`PULSE`] = 1 s while a
//! state is pending, but only for [`START_PENDING_LIMIT`] = 120 s of
//! `START_PENDING` and [`STOP_PENDING_LIMIT`] = 60 s of `STOP_PENDING`
//! ([`StatusMachine::pulse`]). The wait hint is ten pulses long, so the
//! manager never takes a live start for hung; a start or stop that exceeds
//! its limit stops advancing, and the manager's own rule (no new checkpoint
//! within the wait hint: the service is hung) applies. What a checkpoint
//! does NOT prove: that a step finished. It says the process is alive and
//! within its time budget. 120 s covers opening and verifying a large
//! journal; a clean stop takes a few seconds (journal close, threads, pipes).
//!
//! # Controls ([`control_action`], pure)
//!
//! | control | action | journaled `ServiceStop.reason` | answer |
//! |---|---|---|---|
//! | `SERVICE_CONTROL_STOP` (1) | stop request `Scm`, report `STOP_PENDING` | `service.stop_scm` | `NO_ERROR` |
//! | `SERVICE_CONTROL_PRESHUTDOWN` (15) | stop request `SystemShutdown`, report `STOP_PENDING` | `service.stop_system_shutdown` | `NO_ERROR` |
//! | `SERVICE_CONTROL_SHUTDOWN` (5) | as pre-shutdown (normally already stopped by then) | `service.stop_system_shutdown` | `NO_ERROR` |
//! | `SERVICE_CONTROL_SESSIONCHANGE` (14) | WTS snapshot now (`supervise::nudge_wts`) | none | `NO_ERROR` |
//! | `SERVICE_CONTROL_INTERROGATE` (4) | nothing (the manager keeps the last status) | none | `NO_ERROR` |
//! | anything else | nothing | none | `ERROR_CALL_NOT_IMPLEMENTED` (120) |
//!
//! The first stop request wins (`console::request_stop`); the coordinator
//! reads it within 200 ms and journals `ServiceStop` with its reason.
//!
//! Why pre-shutdown: a service that accepts only `SHUTDOWN` gets a short,
//! fixed time while the system is already shutting down and cannot extend
//! it with checkpoints. A service that accepts `PRESHUTDOWN` is told first,
//! and the system waits for it while it reports `STOP_PENDING` with
//! advancing checkpoints, up to the pre-shutdown timeout configured for the
//! service; that is what lets the journal be closed with its final
//! checkpoint (and that checkpoint's Event Log witness) before the system
//! goes down. `SHUTDOWN` stays accepted as a second chance.
//!
//! # Exit status ([`exit_status`], pure)
//!
//! Exit code 0 reports `dwWin32ExitCode` = 0. Any other code reports
//! `ERROR_SERVICE_SPECIFIC_ERROR` (1066) with the code as
//! `dwServiceSpecificExitCode`; the manager writes it to the System log, and
//! the installer's failure actions (which also apply to an error exit)
//! restart the service.
//!
//! # Limits
//!
//! Not exercised live: nothing in this module ran under the service control
//! manager on this computer (installing a service was out of bounds). The
//! pure parts are unit-tested; the failure of a hand-started `run --service`
//! was observed.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::json;
use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SESSIONCHANGE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::core::{PCWSTR, PWSTR};

use super::console::{StopCause, request_stop};
use super::coordinator::{EXIT_NOT_A_SERVICE, EXIT_PANIC, EXIT_START_FAILED, Lifecycle, run_installed};
use super::emit;
use super::supervise::nudge_wts;

/// The service's name, as the installer creates it (`r13_setup::layout::SERVICE_NAME`).
pub const SERVICE_NAME: &str = "RADAR13";
/// Wait hint of `START_PENDING`.
pub const START_WAIT_HINT: Duration = Duration::from_secs(10);
/// Wait hint of `STOP_PENDING`.
pub const STOP_WAIT_HINT: Duration = Duration::from_secs(10);
/// Interval of the pulse thread.
pub const PULSE: Duration = Duration::from_secs(1);
/// How long the pulse advances the checkpoint of `START_PENDING`.
pub const START_PENDING_LIMIT: Duration = Duration::from_secs(120);
/// How long the pulse advances the checkpoint of `STOP_PENDING`.
pub const STOP_PENDING_LIMIT: Duration = Duration::from_secs(60);
/// What a hand-started `run --service` prints.
pub const NOT_A_SERVICE_MESSAGE: &str = "radar13-service: run --service is started only by the Windows service \
                                         control manager, as the installed service RADAR13. Started by hand it does \
                                         nothing.\nTo run RADAR-13 in a console, use run --dev from an elevated \
                                         prompt; to start the installed service, use Services or `sc start RADAR13`.";

const _: () = assert!(START_WAIT_HINT.as_millis() >= 5 * PULSE.as_millis());
const _: () = assert!(STOP_WAIT_HINT.as_millis() >= 5 * PULSE.as_millis());

/// Controls accepted while running.
pub const ACCEPTED_WHILE_RUNNING: u32 =
    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;

/// The state reported to the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// `SERVICE_START_PENDING`.
    StartPending,
    /// `SERVICE_RUNNING`.
    Running,
    /// `SERVICE_STOP_PENDING`.
    StopPending,
    /// `SERVICE_STOPPED`.
    Stopped,
}

impl Phase {
    /// The manager's value.
    pub const fn current_state(self) -> SERVICE_STATUS_CURRENT_STATE {
        match self {
            Phase::StartPending => SERVICE_START_PENDING,
            Phase::Running => SERVICE_RUNNING,
            Phase::StopPending => SERVICE_STOP_PENDING,
            Phase::Stopped => SERVICE_STOPPED,
        }
    }

    const fn is_pending(self) -> bool {
        matches!(self, Phase::StartPending | Phase::StopPending)
    }
}

/// One status report (the fields of `SERVICE_STATUS` that change).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// The state.
    pub phase: Phase,
    /// `dwControlsAccepted`.
    pub controls_accepted: u32,
    /// `dwWin32ExitCode`.
    pub win32_exit_code: u32,
    /// `dwServiceSpecificExitCode`.
    pub service_exit_code: u32,
    /// `dwCheckPoint`.
    pub checkpoint: u32,
    /// `dwWaitHint`, milliseconds.
    pub wait_hint_ms: u32,
}

impl Status {
    /// The `SERVICE_STATUS` of this report (own process).
    pub fn to_raw(self) -> SERVICE_STATUS {
        SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: self.phase.current_state(),
            dwControlsAccepted: self.controls_accepted,
            dwWin32ExitCode: self.win32_exit_code,
            dwServiceSpecificExitCode: self.service_exit_code,
            dwCheckPoint: self.checkpoint,
            dwWaitHint: self.wait_hint_ms,
        }
    }
}

fn millis(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

/// The manager's exit fields of an exit code (module documentation, *Exit
/// status*): `(dwWin32ExitCode, dwServiceSpecificExitCode)`. Pure.
pub fn exit_status(code: i32) -> (u32, u32) {
    if code == 0 { (NO_ERROR.0, 0) } else { (ERROR_SERVICE_SPECIFIC_ERROR.0, u32::try_from(code).unwrap_or(u32::MAX)) }
}

/// The status transitions of one service run (module documentation,
/// *Status*). Pure: time comes in as arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusMachine {
    phase: Phase,
    checkpoint: u32,
    entered: Instant,
}

impl StatusMachine {
    /// `START_PENDING`, checkpoint 1, entered at `now`; and its report.
    pub fn start(now: Instant) -> (Self, Status) {
        let machine = Self { phase: Phase::StartPending, checkpoint: 1, entered: now };
        let status = machine.status(0, 0);
        (machine, status)
    }

    /// The current state.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    fn status(&self, win32_exit_code: u32, service_exit_code: u32) -> Status {
        let (controls_accepted, wait_hint) = match self.phase {
            Phase::StartPending => (0, START_WAIT_HINT),
            Phase::Running => (ACCEPTED_WHILE_RUNNING, Duration::ZERO),
            Phase::StopPending => (0, STOP_WAIT_HINT),
            Phase::Stopped => (0, Duration::ZERO),
        };
        Status {
            phase: self.phase,
            controls_accepted,
            win32_exit_code,
            service_exit_code,
            checkpoint: if self.phase.is_pending() { self.checkpoint } else { 0 },
            wait_hint_ms: millis(wait_hint),
        }
    }

    fn enter(&mut self, phase: Phase, now: Instant) {
        self.phase = phase;
        self.checkpoint = 1;
        self.entered = now;
    }

    /// A start or stop step completed: the next checkpoint, while pending.
    pub fn progress(&mut self) -> Option<Status> {
        if !self.phase.is_pending() {
            return None;
        }
        self.checkpoint = self.checkpoint.saturating_add(1);
        Some(self.status(0, 0))
    }

    /// The pulse at `now`: the next checkpoint while pending and within the
    /// state's limit.
    pub fn pulse(&mut self, now: Instant) -> Option<Status> {
        let limit = match self.phase {
            Phase::StartPending => START_PENDING_LIMIT,
            Phase::StopPending => STOP_PENDING_LIMIT,
            Phase::Running | Phase::Stopped => return None,
        };
        if now.saturating_duration_since(self.entered) >= limit {
            return None;
        }
        self.progress()
    }

    /// `START_PENDING` → `RUNNING`.
    pub fn running(&mut self, now: Instant) -> Option<Status> {
        if self.phase != Phase::StartPending {
            return None;
        }
        self.enter(Phase::Running, now);
        Some(self.status(0, 0))
    }

    /// `START_PENDING` or `RUNNING` → `STOP_PENDING`.
    pub fn stopping(&mut self, now: Instant) -> Option<Status> {
        if !matches!(self.phase, Phase::StartPending | Phase::Running) {
            return None;
        }
        self.enter(Phase::StopPending, now);
        Some(self.status(0, 0))
    }

    /// Any state but `STOPPED` → `STOPPED` with the exit code.
    pub fn stopped(&mut self, code: i32, now: Instant) -> Option<Status> {
        if self.phase == Phase::Stopped {
            return None;
        }
        self.enter(Phase::Stopped, now);
        let (win32, specific) = exit_status(code);
        Some(self.status(win32, specific))
    }
}

/// What the control handler does with a control (module documentation,
/// *Controls*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlAction {
    /// Request a stop with this cause and report `STOP_PENDING`.
    Stop(StopCause),
    /// Take a WTS snapshot now.
    SessionChange,
    /// Nothing; answered `NO_ERROR`.
    Interrogate,
    /// Not handled; answered `ERROR_CALL_NOT_IMPLEMENTED`.
    NotImplemented,
}

/// The action of a control code. Pure.
pub const fn control_action(control: u32) -> ControlAction {
    match control {
        SERVICE_CONTROL_STOP => ControlAction::Stop(StopCause::Scm),
        SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => ControlAction::Stop(StopCause::SystemShutdown),
        SERVICE_CONTROL_SESSIONCHANGE => ControlAction::SessionChange,
        SERVICE_CONTROL_INTERROGATE => ControlAction::Interrogate,
        _ => ControlAction::NotImplemented,
    }
}

/// The handler's answer to an action. Pure.
pub const fn handler_result(action: ControlAction) -> u32 {
    match action {
        ControlAction::NotImplemented => ERROR_CALL_NOT_IMPLEMENTED.0,
        ControlAction::Stop(_) | ControlAction::SessionChange | ControlAction::Interrogate => NO_ERROR.0,
    }
}

/// The status handle and the machine, shared by the service thread, the
/// pulse thread and the control handler.
struct Shared {
    /// The `SERVICE_STATUS_HANDLE` as an address (the handle type is not `Send`).
    handle: usize,
    machine: StatusMachine,
}

static SHARED: Mutex<Option<Shared>> = Mutex::new(None);
/// The exit code of the run, for [`run_service`] to return.
static EXIT_CODE: OnceLock<i32> = OnceLock::new();

/// Applies one transition and reports its status, if any.
fn report(transition: impl FnOnce(&mut StatusMachine) -> Option<Status>) {
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(shared) = shared.as_mut() else { return };
    let Some(status) = transition(&mut shared.machine) else { return };
    let raw = status.to_raw();
    // SAFETY: `handle` came from a successful RegisterServiceCtrlHandlerExW
    // and stays valid for the life of the process (it is never closed);
    // `raw` lives across the call.
    let result = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(shared.handle as *mut _), &raw) };
    if let Err(error) = result {
        diag!("radar13-service: SetServiceStatus({:?}) failed: {error}", status.phase);
    }
}

/// The [`Lifecycle`] of the installed service: every hook becomes a status
/// report (module documentation, *Status*).
#[derive(Clone, Copy, Debug, Default)]
pub struct ScmLifecycle;

impl Lifecycle for ScmLifecycle {
    fn progress(&self) {
        report(StatusMachine::progress);
    }

    fn running(&self) {
        report(|machine| machine.running(Instant::now()));
    }

    fn stopping(&self) {
        report(|machine| machine.stopping(Instant::now()));
    }
}

/// The control handler (module documentation, *Controls*). Never panics:
/// it touches atomics, one mutex and `SetServiceStatus` only.
unsafe extern "system" fn control_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    let action = control_action(control);
    match action {
        ControlAction::Stop(cause) => {
            request_stop(cause);
            report(|machine| machine.stopping(Instant::now()));
        }
        ControlAction::SessionChange => nudge_wts(),
        ControlAction::Interrogate | ControlAction::NotImplemented => {}
    }
    handler_result(action)
}

/// Starts the pulse thread; dropping the returned sender stops it.
fn start_pulse() -> Option<(Sender<()>, JoinHandle<()>)> {
    let (tx, rx) = channel::<()>();
    let handle = std::thread::Builder::new()
        .name("r13-scm-pulse".into())
        .spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(PULSE) {
                report(|machine| machine.pulse(Instant::now()));
            }
        })
        .ok()?;
    Some((tx, handle))
}

/// The body of `service_main` (module documentation, steps 2 to 4).
fn serve() {
    let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `name` is NUL-terminated and outlives the call; the handler is
    // an `extern "system"` function with the required signature that stays
    // valid for the life of the process; no context pointer is passed.
    let registered = unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(control_handler), None) };
    let handle = match registered {
        Ok(handle) => handle,
        Err(error) => {
            diag!("radar13-service: RegisterServiceCtrlHandlerExW failed: {error}");
            let _ = EXIT_CODE.set(EXIT_START_FAILED);
            return;
        }
    };
    let (machine, first) = StatusMachine::start(Instant::now());
    *SHARED.lock().unwrap_or_else(PoisonError::into_inner) = Some(Shared { handle: handle.0 as usize, machine });
    // The first report goes through `report` like every other: the machine
    // reports nothing for `start` itself, so send it by a no-op transition.
    report(|_| Some(first));
    let pulse = start_pulse();
    let code = catch_unwind(AssertUnwindSafe(|| run_installed(&ScmLifecycle))).unwrap_or(EXIT_PANIC);
    if let Some((tx, thread)) = pulse {
        drop(tx);
        let _ = thread.join();
    }
    let _ = EXIT_CODE.set(code);
    report(|machine| machine.stopped(code, Instant::now()));
}

/// `ServiceMain` of the dispatcher table.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // A panic must not unwind into the dispatcher.
    if catch_unwind(serve).is_err() {
        let _ = EXIT_CODE.set(EXIT_PANIC);
        report(|machine| machine.stopped(EXIT_PANIC, Instant::now()));
    }
}

/// `run --service` (module documentation, step 1); the exit code.
pub fn run_service() -> i32 {
    let mut name: Vec<u16> = SERVICE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR::null(), lpServiceProc: None },
    ];
    // SAFETY: the table ends with the required all-null entry; `name` and
    // `table` outlive the call, which returns only after the service stopped.
    match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        Ok(()) => EXIT_CODE.get().copied().unwrap_or(EXIT_START_FAILED),
        Err(error) if error.code() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT.to_hresult() => {
            diag!("{NOT_A_SERVICE_MESSAGE}");
            emit("refused", json!({ "reason": "not_a_service" }));
            EXIT_NOT_A_SERVICE
        }
        Err(error) => {
            diag!("radar13-service: StartServiceCtrlDispatcherW failed: {error}");
            emit("refused", json!({ "reason": "dispatcher_failed" }));
            EXIT_START_FAILED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::StopReason;

    #[test]
    fn controls_map_to_actions_and_answers() {
        assert_eq!(control_action(1), ControlAction::Stop(StopCause::Scm));
        assert_eq!(control_action(15), ControlAction::Stop(StopCause::SystemShutdown));
        assert_eq!(control_action(5), ControlAction::Stop(StopCause::SystemShutdown));
        assert_eq!(control_action(14), ControlAction::SessionChange);
        assert_eq!(control_action(4), ControlAction::Interrogate);
        for other in [2, 3, 6, 7, 11, 16, 0x40, 0x80, u32::MAX] {
            assert_eq!(control_action(other), ControlAction::NotImplemented, "{other}");
            assert_eq!(handler_result(control_action(other)), 120);
        }
        assert_eq!(handler_result(ControlAction::Stop(StopCause::Scm)), 0);
        assert_eq!(handler_result(ControlAction::SessionChange), 0);
        assert_eq!(handler_result(ControlAction::Interrogate), 0);
        // The journaled reasons of the two stop causes.
        assert_eq!(StopCause::Scm.stop_reason(), StopReason::Scm);
        assert_eq!(StopCause::Scm.stop_reason().code(), "service.stop_scm");
        assert_eq!(StopCause::SystemShutdown.stop_reason().code(), "service.stop_system_shutdown");
    }

    #[test]
    fn only_running_accepts_controls_and_those_are_the_four() {
        assert_eq!(ACCEPTED_WHILE_RUNNING, 1 | 4 | 256 | 128);
        let t0 = Instant::now();
        let (mut machine, first) = StatusMachine::start(t0);
        assert_eq!(first.controls_accepted, 0);
        assert_eq!(machine.running(t0).map(|s| s.controls_accepted), Some(ACCEPTED_WHILE_RUNNING));
        assert_eq!(machine.stopping(t0).map(|s| s.controls_accepted), Some(0));
        assert_eq!(machine.stopped(0, t0).map(|s| s.controls_accepted), Some(0));
    }

    #[test]
    fn a_normal_run_walks_through_the_states_with_checkpoints() {
        let t0 = Instant::now();
        let (mut machine, first) = StatusMachine::start(t0);
        assert_eq!((first.phase, first.checkpoint, first.wait_hint_ms), (Phase::StartPending, 1, 10_000));
        assert_eq!(first.to_raw().dwCurrentState, SERVICE_START_PENDING);
        assert_eq!(first.to_raw().dwServiceType, SERVICE_WIN32_OWN_PROCESS);
        assert_eq!(machine.progress().map(|s| s.checkpoint), Some(2));
        assert_eq!(machine.pulse(t0 + PULSE).map(|s| s.checkpoint), Some(3));
        let running = machine.running(t0 + PULSE).expect("starts");
        assert_eq!((running.phase, running.checkpoint, running.wait_hint_ms), (Phase::Running, 0, 0));
        assert_eq!(machine.progress(), None, "no checkpoints while running");
        assert_eq!(machine.pulse(t0 + 2 * PULSE), None);
        let stopping = machine.stopping(t0 + 3 * PULSE).expect("stops");
        assert_eq!((stopping.phase, stopping.checkpoint, stopping.wait_hint_ms), (Phase::StopPending, 1, 10_000));
        assert_eq!(machine.pulse(t0 + 4 * PULSE).map(|s| s.checkpoint), Some(2));
        let stopped = machine.stopped(0, t0 + 5 * PULSE).expect("stopped");
        assert_eq!((stopped.phase, stopped.checkpoint, stopped.win32_exit_code), (Phase::Stopped, 0, 0));
        assert_eq!(stopped.to_raw().dwCurrentState, SERVICE_STOPPED);
    }

    #[test]
    fn transitions_out_of_order_report_nothing() {
        let t0 = Instant::now();
        let (mut machine, _) = StatusMachine::start(t0);
        assert!(machine.stopping(t0).is_some(), "a stop during the start is allowed");
        assert_eq!(machine.running(t0), None, "no running after a stop");
        assert_eq!(machine.stopping(t0), None, "a second stopping is silent");
        assert!(machine.stopped(1, t0).is_some());
        assert_eq!(machine.stopped(1, t0), None, "stopped once");
        assert_eq!(machine.progress(), None);
        assert_eq!(machine.pulse(t0), None);
        assert_eq!(machine.phase(), Phase::Stopped);
        // A start that fails goes straight to stopped.
        let (mut failed, _) = StatusMachine::start(t0);
        assert_eq!(failed.stopped(5, t0).map(|s| s.phase), Some(Phase::Stopped));
    }

    #[test]
    fn the_pulse_stops_at_the_limit_of_each_pending_state() {
        let t0 = Instant::now();
        let (mut machine, _) = StatusMachine::start(t0);
        let before = START_PENDING_LIMIT - Duration::from_millis(1);
        assert!(machine.pulse(t0 + before).is_some(), "just before the limit");
        assert_eq!(machine.pulse(t0 + START_PENDING_LIMIT), None, "at the limit the checkpoint stays");
        assert!(machine.progress().is_some(), "a real step still advances it");
        let t1 = t0 + START_PENDING_LIMIT;
        machine.running(t1);
        machine.stopping(t1);
        assert!(machine.pulse(t1 + STOP_PENDING_LIMIT - Duration::from_millis(1)).is_some());
        assert_eq!(machine.pulse(t1 + STOP_PENDING_LIMIT), None);
    }

    #[test]
    fn exit_codes_map_to_service_specific_errors() {
        assert_eq!(exit_status(0), (0, 0));
        assert_eq!(exit_status(1), (1066, 1));
        assert_eq!(exit_status(EXIT_PANIC), (1066, 3));
        assert_eq!(exit_status(5), (1066, 5));
        assert_eq!(exit_status(-1), (1066, u32::MAX));
        let t0 = Instant::now();
        let (mut machine, _) = StatusMachine::start(t0);
        let stopped = machine.stopped(EXIT_PANIC, t0).expect("stopped");
        assert_eq!((stopped.win32_exit_code, stopped.service_exit_code), (1066, 3));
    }

    #[test]
    fn the_service_name_is_the_installers() {
        assert_eq!(SERVICE_NAME, "RADAR13");
        assert!(NOT_A_SERVICE_MESSAGE.contains("run --dev") && NOT_A_SERVICE_MESSAGE.contains(SERVICE_NAME));
    }
}
