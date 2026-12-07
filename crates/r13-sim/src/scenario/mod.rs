//! The scenarios: what each subcommand does, call by call.
//!
//! Every scenario is a function `fn(&Ctx, ...) -> Result<(), SimError>` that
//! records each Windows call it makes as a step of the report. The exact
//! call sequences are documented on the functions in the submodules and
//! summarised in the crate documentation.
//!
//! # Common rules
//!
//! * A call whose failure is *the point* (a refused hook, a read of an
//!   absent format) or simply a fact (a refused TCP connection) is recorded
//!   and the scenario goes on.
//! * A call that should have worked but did not is recorded and marked as a
//!   deviation: the run ends with exit code 1 and a `DEVIATION:` note.
//! * Everything installed is removed by a guard, and when the removal call
//!   can be made in the normal flow it is recorded as a step too.
//! * Every wait is bounded by the context's deadline.

pub(crate) mod all;
pub(crate) mod child;
pub(crate) mod clipboard;
pub(crate) mod keyboard;
pub(crate) mod misc;

use std::cell::OnceCell;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::cli::Command;
use crate::error::SimError;
use crate::pacing::Deadline;
use crate::report::Recorder;
use crate::win::WinResult;
use crate::win::process::Job;
use crate::win::window::{PumpEnd, Window, WindowKind, pump_until};

/// What a scenario needs: where to record, and until when it may run.
pub(crate) struct Ctx {
    pub(crate) rec: Arc<Recorder>,
    pub(crate) deadline: Deadline,
    job: OnceCell<WinResult<Job>>,
}

impl Ctx {
    pub(crate) fn new(rec: Arc<Recorder>, deadline: Deadline) -> Self {
        Self { rec, deadline, job: OnceCell::new() }
    }

    /// The kill-on-close job for child processes, created on first use.
    /// Without it no child is started: its absence would void the guarantee
    /// that no process outlives the simulator.
    pub(crate) fn job(&self) -> Result<&Job, SimError> {
        match self.job.get_or_init(Job::kill_on_close) {
            Ok(job) => Ok(job),
            Err(code) => Err(SimError::Api { api: "CreateJobObjectW", code: *code }),
        }
    }

    /// Sleeps for `duration`, or until the deadline if that comes first, in
    /// which case the result is `Err(SimError::TimeLimit)`.
    pub(crate) fn sleep(&self, duration: Duration) -> Result<(), SimError> {
        let (end, cut) = self.deadline.cap(Instant::now() + duration);
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
        if cut { Err(SimError::TimeLimit) } else { Ok(()) }
    }

    /// Pumps this thread's messages for `duration`, or until the deadline if
    /// that comes first, in which case the result is `Err(SimError::TimeLimit)`.
    /// The caller removes what it installed *before* propagating the error.
    pub(crate) fn pump_for(&self, duration: Duration) -> Result<(), SimError> {
        let (end, cut) = self.deadline.cap(Instant::now() + duration);
        match pump_until(end, None) {
            PumpEnd::TimeUp | PumpEnd::Signaled => {}
            PumpEnd::Quit => self.rec.note("WM_QUIT arrived while holding; the hold ended early"),
            PumpEnd::Failed(code) => {
                self.rec
                    .deviation(format!("MsgWaitForMultipleObjectsEx failed with error {code}; the hold ended early"));
            }
        }
        if cut { Err(SimError::TimeLimit) } else { Ok(()) }
    }

    /// `CreateWindowExW` for a hidden window, recorded as a step.
    pub(crate) fn create_window(&self, kind: WindowKind) -> Result<Window, SimError> {
        self.rec
            .call("CreateWindowExW", json!({"kind": kind.label(), "visible": false}), || Window::create(kind))
            .map_err(|code| SimError::Api { api: "CreateWindowExW", code })
    }

    /// `DestroyWindow`, recorded as a step.
    pub(crate) fn destroy_window(&self, window: Window) {
        if self.rec.call("DestroyWindow", json!({}), || window.destroy()).is_err() {
            self.rec.deviation("DestroyWindow failed (the window disappears with the process)");
        }
    }
}

/// Runs one scenario.
pub(crate) fn run(ctx: &Ctx, command: &Command) -> Result<(), SimError> {
    match command {
        Command::ClipReadLocale => clipboard::read_locale(ctx),
        Command::ClipReadMissing => clipboard::read_missing(ctx),
        Command::ClipProbeNoRead => clipboard::probe_noread(ctx),
        Command::ClipIsolated { ops, station } => clipboard::isolated(ctx, ops, *station),
        Command::ClipRelay { owner_exits, owner_delayed, reader_ansi, station } => clipboard::relay(
            ctx,
            clipboard::RelayOptions {
                owner_exits: *owner_exits,
                owner_delayed: *owner_delayed,
                reader_ansi: *reader_ansi,
                station: *station,
            },
        ),
        Command::KbdHook { hook, hold_ms } => keyboard::hook(ctx, *hook, *hold_ms),
        Command::KbdHookFail { mode } => keyboard::hook_fail(ctx, *mode),
        Command::KbdRaw { sink, hold_ms } => keyboard::raw(ctx, *sink, *hold_ms),
        Command::KbdPoll { api, vk, calls, interval_us, with_window } => {
            keyboard::poll(ctx, *api, *vk, *calls, *interval_us, *with_window)
        }
        Command::Hotkey => keyboard::hotkey(ctx),
        Command::ShortLived { ms } => misc::short_lived(ctx, *ms),
        Command::NetConnect { addr, port, timeout_ms } => misc::net_connect(ctx, *addr, *port, *timeout_ms),
        Command::AllKeyboard => all::run_plan(ctx, &all::keyboard_plan()),
        Command::AllClipboard => all::run_plan(ctx, &all::clipboard_plan()),
        Command::Child(role) => child::run(ctx, role),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::win::SystemClock;

    /// A context with the real clock and the given time limit.
    pub(crate) fn ctx(limit: Duration) -> Ctx {
        let rec = Arc::new(Recorder::new("test", std::process::id(), 1, Box::new(SystemClock), false));
        Ctx::new(rec, Deadline::after(Instant::now(), limit))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::ctx;
    use super::*;

    #[test]
    fn sleep_and_pump_respect_the_deadline() {
        let c = ctx(Duration::from_millis(40));
        let start = Instant::now();
        assert_eq!(c.sleep(Duration::from_secs(30)), Err(SimError::TimeLimit));
        assert_eq!(c.pump_for(Duration::from_secs(30)), Err(SimError::TimeLimit));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(40));
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }

    #[test]
    fn sleep_and_pump_take_the_requested_time_when_it_fits() {
        let c = ctx(Duration::from_secs(60));
        let start = Instant::now();
        assert_eq!(c.sleep(Duration::from_millis(20)), Ok(()));
        assert_eq!(c.pump_for(Duration::from_millis(20)), Ok(()));
        assert_eq!(c.pump_for(Duration::ZERO), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(40));
    }

    #[test]
    fn window_steps_are_recorded() {
        let c = ctx(Duration::from_secs(60));
        let window = c.create_window(WindowKind::MessageOnly).expect("window");
        c.destroy_window(window);
        let report = c.rec.snapshot();
        let apis: Vec<&str> = report.steps.iter().map(|s| s.api.as_str()).collect();
        assert_eq!(apis, ["CreateWindowExW", "DestroyWindow"]);
        assert!(report.steps.iter().all(|s| s.ok));
        assert!(!c.rec.deviated());
    }

    #[test]
    fn job_is_created_once() {
        let c = ctx(Duration::from_secs(60));
        let first: *const Job = c.job().expect("job");
        let second: *const Job = c.job().expect("job");
        assert_eq!(first, second);
    }
}
