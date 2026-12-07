//! Console control: Ctrl+C, Ctrl+Break, closing the window and the end of
//! the Windows session ask the service to stop; the control pipe does the
//! same.
//!
//! # Algorithm
//!
//! 1. [`install_ctrl_handler`] registers `console_handler` with
//!    `SetConsoleCtrlHandler`.
//! 2. The handler runs on a thread Windows creates. For `CTRL_C_EVENT`,
//!    `CTRL_BREAK_EVENT`, `CTRL_CLOSE_EVENT` and `CTRL_SHUTDOWN_EVENT` it
//!    records the cause in a process-wide atomic ([`request_stop`]) and
//!    returns `TRUE` (handled). The coordinator reads the cause at least
//!    every [`super::coordinator::LOOP_WAIT`] and feeds `Shutdown` with the
//!    cause's [`StopReason`] ([`StopCause::stop_reason`]) into the core, which
//!    journals `ServiceStop` with that reason code.
//! 3. For `CTRL_CLOSE_EVENT` and `CTRL_SHUTDOWN_EVENT` Windows ends the
//!    process when the handler returns (at the latest after about 5 s), so
//!    the handler waits up to [`CLOSE_WAIT`] for the coordinator to report
//!    that the journal is closed ([`mark_finished`]).
//! 4. `CTRL_LOGOFF_EVENT` is not handled: the user logging off is no reason
//!    for the service to stop.
//!
//! The first cause wins; later requests change nothing.
//!
//! # Stop causes and the journaled reason
//!
//! | cause | `ServiceStop.reason` |
//! |---|---|
//! | `ctl shutdown` on the control pipe | `service.stop_requested` |
//! | Ctrl+C, Ctrl+Break, console window closed | `service.stop_console` |
//! | `CTRL_SHUTDOWN_EVENT`; `SERVICE_CONTROL_PRESHUTDOWN` or `SHUTDOWN` (system shutdown) | `service.stop_system_shutdown` |
//! | service control manager stop (`SERVICE_CONTROL_STOP`) | `service.stop_scm` |
//!
//! A contained panic of the coordinator is journaled as
//! `service.stop_fatal` by the coordinator itself; it is not a request.
//!
//! # Limits
//!
//! Windows delivers `CTRL_SHUTDOWN_EVENT` to a console process only when it
//! has not loaded `user32.dll` or `gdi32.dll`; the service's identity
//! workers use window functions, so in practice a system shutdown usually
//! arrives as `CTRL_CLOSE_EVENT` (journaled as `service.stop_console`) or
//! not at all. Neither the system-shutdown path nor [`StopCause::Scm`] was
//! exercised live. The installed service installs no console handler: its
//! stop causes come from the service control manager's handler
//! ([`super::scm`]: stop → [`StopCause::Scm`], pre-shutdown and shutdown →
//! [`StopCause::SystemShutdown`]) and from `ctl shutdown`, through the same
//! [`request_stop`].

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use windows::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
};
use windows::core::BOOL;

use crate::core::StopReason;

/// Longest wait of the close handler for an orderly stop.
pub const CLOSE_WAIT: Duration = Duration::from_millis(4_500);

/// Why the service was asked to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopCause {
    /// Ctrl+C in the console.
    CtrlC,
    /// Ctrl+Break in the console.
    CtrlBreak,
    /// The console window is being closed.
    ConsoleClosed,
    /// `ctl shutdown` on the control pipe.
    ControlPipe,
    /// The system is shutting down (`CTRL_SHUTDOWN_EVENT`).
    SystemShutdown,
    /// The service control manager asked the service to stop
    /// (`SERVICE_CONTROL_STOP`, installed service).
    Scm,
}

impl StopCause {
    /// Every cause.
    pub const ALL: [StopCause; 6] = [
        StopCause::CtrlC,
        StopCause::CtrlBreak,
        StopCause::ConsoleClosed,
        StopCause::ControlPipe,
        StopCause::SystemShutdown,
        StopCause::Scm,
    ];

    /// The reason journaled in `ServiceStop` (module documentation table).
    pub const fn stop_reason(self) -> StopReason {
        match self {
            StopCause::CtrlC | StopCause::CtrlBreak | StopCause::ConsoleClosed => StopReason::Console,
            StopCause::ControlPipe => StopReason::Requested,
            StopCause::SystemShutdown => StopReason::SystemShutdown,
            StopCause::Scm => StopReason::Scm,
        }
    }

    /// A short name of the cause for the `stopping` output line.
    pub const fn name(self) -> &'static str {
        match self {
            StopCause::CtrlC => "ctrl_c",
            StopCause::CtrlBreak => "ctrl_break",
            StopCause::ConsoleClosed => "console_closed",
            StopCause::ControlPipe => "control_pipe",
            StopCause::SystemShutdown => "system_shutdown",
            StopCause::Scm => "scm",
        }
    }

    const fn code(self) -> u8 {
        match self {
            StopCause::CtrlC => 1,
            StopCause::CtrlBreak => 2,
            StopCause::ConsoleClosed => 3,
            StopCause::ControlPipe => 4,
            StopCause::SystemShutdown => 5,
            StopCause::Scm => 6,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(StopCause::CtrlC),
            2 => Some(StopCause::CtrlBreak),
            3 => Some(StopCause::ConsoleClosed),
            4 => Some(StopCause::ControlPipe),
            5 => Some(StopCause::SystemShutdown),
            6 => Some(StopCause::Scm),
            _ => None,
        }
    }

    /// Windows ends the process when the handler returns for this cause.
    const fn ends_on_return(self) -> bool {
        matches!(self, StopCause::ConsoleClosed | StopCause::SystemShutdown)
    }
}

static STOP: AtomicU8 = AtomicU8::new(0);
static FINISHED: AtomicBool = AtomicBool::new(false);

/// Records a stop request; the first one wins.
pub fn request_stop(cause: StopCause) {
    let _ = STOP.compare_exchange(0, cause.code(), Ordering::SeqCst, Ordering::SeqCst);
}

/// The stop request, if any.
pub fn stop_requested() -> Option<StopCause> {
    StopCause::from_code(STOP.load(Ordering::SeqCst))
}

/// Tells a waiting close handler that the orderly stop is complete.
pub fn mark_finished() {
    FINISHED.store(true, Ordering::SeqCst);
}

/// The console control handler (module documentation, steps 2 and 3).
unsafe extern "system" fn console_handler(ctrl_type: u32) -> BOOL {
    let cause = match ctrl_type {
        CTRL_C_EVENT => StopCause::CtrlC,
        CTRL_BREAK_EVENT => StopCause::CtrlBreak,
        CTRL_CLOSE_EVENT => StopCause::ConsoleClosed,
        CTRL_SHUTDOWN_EVENT => StopCause::SystemShutdown,
        _ => return BOOL(0),
    };
    request_stop(cause);
    if cause.ends_on_return() {
        let deadline = Instant::now() + CLOSE_WAIT;
        while !FINISHED.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    BOOL(1)
}

/// Registers the console control handler.
pub fn install_ctrl_handler() -> Result<(), String> {
    // SAFETY: `console_handler` is an `extern "system"` function with the
    // signature Windows expects; it never unwinds (it only touches atomics
    // and sleeps) and stays valid for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(console_handler), true) }
        .map_err(|error| format!("SetConsoleCtrlHandler failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::reason;

    #[test]
    fn causes_round_trip() {
        for cause in StopCause::ALL {
            assert_eq!(StopCause::from_code(cause.code()), Some(cause));
        }
        assert_eq!(StopCause::from_code(0), None);
        assert_eq!(StopCause::from_code(7), None);
    }

    #[test]
    fn causes_map_to_the_model_stop_reasons() {
        let code = |cause: StopCause| cause.stop_reason().code();
        assert_eq!(code(StopCause::ControlPipe), reason::SERVICE_STOP_REQUESTED);
        assert_eq!(code(StopCause::CtrlC), reason::SERVICE_STOP_CONSOLE);
        assert_eq!(code(StopCause::CtrlBreak), reason::SERVICE_STOP_CONSOLE);
        assert_eq!(code(StopCause::ConsoleClosed), reason::SERVICE_STOP_CONSOLE);
        assert_eq!(code(StopCause::SystemShutdown), reason::SERVICE_STOP_SYSTEM_SHUTDOWN);
        assert_eq!(code(StopCause::Scm), reason::SERVICE_STOP_SCM);
        // No request maps to the fatal reason: that one is the coordinator's.
        assert!(StopCause::ALL.iter().all(|cause| cause.stop_reason() != StopReason::Fatal));
    }

    #[test]
    fn only_close_and_shutdown_wait_for_the_journal() {
        let waiting: Vec<_> = StopCause::ALL.into_iter().filter(|cause| cause.ends_on_return()).collect();
        assert_eq!(waiting, vec![StopCause::ConsoleClosed, StopCause::SystemShutdown]);
    }
}
