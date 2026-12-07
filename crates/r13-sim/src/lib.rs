//! RADAR-13 laboratory behaviour simulators.
//!
//! `r13-sim` performs, on purpose and verifiably, the Windows API calls a
//! security monitor is supposed to notice — reading the clipboard, hooking
//! the keyboard, polling key state, registering Raw Input, connecting to the
//! network — and prints a JSON report of exactly what it called and when.
//! A laboratory harness compares that report ("what really happened") with
//! what the monitor recorded ("what was seen").
//!
//! It is a test instrument, not a capture tool: it never looks at clipboard
//! data of the user, never observes a key, and stores nothing.
//!
//! # Safety rules, and where each is enforced
//!
//! The modules `win`, `scenario` and `output` named below are private; their
//! algorithms are written down in the module documentation at the top of the
//! source files (`src/win/*.rs`, `src/scenario/*.rs`, `src/output.rs`), which
//! `cargo doc --document-private-items` renders.
//!
//! | Rule | Enforcement |
//! |------|-------------|
//! | The user's clipboard content is never read | On the station the simulator is started on, `GetClipboardData` is called only for `CF_LOCALE` and for a format nobody writes, and the returned handle is only tested for null (`win::clipboard`, metadata functions). |
//! | The user's clipboard is never written or emptied | Write/empty/read-text functions need a `PrivateStation` value and re-verify, immediately before the call, that the process is on that private window station (`win::station`, `win::clipboard`). The only data ever written is the constant [`limits::LAB_TEXT`]. |
//! | Hooks observe nothing | One hook procedure, one statement: `CallNextHookEx` (`win::input`). |
//! | Hooks cannot land in other processes | The set of possible `SetWindowsHookExW` calls is a closed enum: low-level hooks, or the own thread (`win::input::NoopHook`). |
//! | Hooks are short-lived | `--hold-ms` is refused above 1000 by the parser and clamped again by [`pacing::hold_duration`]; removal is a guard's `Drop`. |
//! | Key states are discarded | `win::input::poll_key_state` returns only "the call worked". At most 500 000 calls ([`pacing::poll_calls`]). |
//! | Raw Input payloads are never read | The window procedure passes `WM_INPUT` to `DefWindowProcW`; `GetRawInputData` is not linked (`win::window`). |
//! | No synthetic input | `SendInput`, `keybd_event` and `mouse_event` are not used anywhere. |
//! | No network except `net-connect` | One `connect` to a literal IP address; no name resolution, no payload (`scenario::misc`). |
//! | Nothing is left behind | Guards for every installed thing; a kill-on-close job object for child processes (`win::process`); a hard time limit with a watchdog (`output`). |
//! | No files | The crate opens no file; its only output is stdout (report) and stderr (`--verbose`). |
//!
//! # Scenarios
//!
//! The call sequence of every scenario is documented where it is
//! implemented: `scenario::clipboard` (interactive clipboard probes,
//! `clip-isolated`, `clip-relay`), `scenario::child` (what the children do
//! on the private station), `scenario::keyboard` (`kbd-hook`,
//! `kbd-hook-fail`, `kbd-raw`, `kbd-poll`, `hotkey`), `scenario::misc`
//! (`short-lived`, `net-connect`) and `scenario::all` (`all-keyboard`,
//! `all-clipboard`). The command line is in [`cli`], the report in
//! [`report`], the parent/child protocol in [`protocol`].
//!
//! # Life of one run ([`run`])
//!
//! 1. Read the process creation time, create the [`report::Recorder`].
//! 2. Compute the deadline = now + `--time-limit-ms`; arm the watchdog for
//!    deadline + [`limits::WATCHDOG_GRACE_MS`]. If the watchdog thread
//!    cannot be started the scenario is not run (exit code 4): the time
//!    limit could not be guaranteed.
//! 3. Run the scenario. Each Windows call becomes a step.
//! 4. Drop the context: closing the job object ends any child still alive.
//! 5. Decide the outcome: an error's outcome, else "deviated" if any step
//!    lacked its defining result, else "performed".
//! 6. Claim the output gate, print one line of JSON, disarm the watchdog,
//!    return the outcome; `main` turns it into the exit code.
//!
//! A child role runs the same way; its one line is the protocol's `report`
//! message instead of the report object.
//!
//! # Platform
//!
//! Windows only. Nothing depends on the pointer width: structure sizes come
//! from `size_of`, handles and message parameters keep the `windows` crate's
//! pointer-sized types, callbacks are `extern "system"`.

#![warn(missing_docs)]

pub mod cli;
pub mod error;
pub mod limits;
pub mod names;
pub mod pacing;
pub mod protocol;
pub mod report;

pub(crate) mod output;
pub(crate) mod scenario;
pub(crate) mod win;

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cli::{Command, RunConfig};
use crate::output::{OutputGate, Watchdog, write_stdout_line};
use crate::pacing::Deadline;
use crate::protocol::ChildMessage;
use crate::report::{Outcome, Recorder};

/// The single line a run prints: the report object, or for a child role the
/// protocol's `report` message.
fn render(rec: &Recorder, is_child: bool, outcome: Outcome) -> String {
    let rendered = if is_child {
        let (steps, notes) = rec.steps_and_notes();
        protocol::encode(&ChildMessage::Report { outcome: outcome.exit_code(), steps, notes })
            .map_err(|e| e.to_string())
    } else {
        serde_json::to_string(&rec.snapshot()).map_err(|e| e.to_string())
    };
    // Serialising these plain data types cannot fail; if it ever did, the
    // output must still be one well-formed JSON object that says so.
    rendered.unwrap_or_else(|e| {
        serde_json::json!({"scenario": "r13-sim", "notes": [format!("report could not be serialised: {e}")]})
            .to_string()
    })
}

/// The time limit actually enforced for a requested one: the request, kept
/// inside [`limits::MIN_TIME_LIMIT_MS`]..=[`limits::MAX_TIME_LIMIT_MS`].
fn effective_time_limit_ms(requested_ms: u32) -> u32 {
    requested_ms.clamp(limits::MIN_TIME_LIMIT_MS, limits::MAX_TIME_LIMIT_MS)
}

/// Runs one scenario (or child role) from start to finish and prints its
/// single line of output on stdout.
///
/// `config` normally comes from [`cli::parse`], which refuses values outside
/// the documented ranges. A configuration built by hand is not trusted: the
/// hard caps are applied again here and in the scenarios (time limit
/// 100..=60000 ms, hold 1000 ms, 500 000 polling calls, 1000 ms child
/// lifetime, at most 32 clipboard operations performed), and a
/// `__clip-reader` role is refused unless its names have the shape of a
/// private station. Combinations the parser would have refused (for example
/// an empty operation list, or a child lifetime that does not fit the time
/// limit) are not repaired: the child process refuses its own command line
/// and the run ends with [`Outcome::Internal`].
///
/// Guarantees:
///
/// * exactly one line is written to stdout (if stdout is writable), and it
///   is well-formed JSON;
/// * the function returns, or the process exits, no later than
///   `time_limit_ms` + 2 x [`limits::WATCHDOG_GRACE_MS`] after the call;
/// * when it *returns*, everything the scenario installed has been removed
///   and every child process has ended;
/// * it never panics on any command, system state or child output.
///
/// Not guaranteed: when the watchdog has to end the process (a Windows call
/// blocked past the limit), removal is left to the operating system's
/// process-exit rules, and the report then holds only the steps completed
/// so far. The returned [`Outcome`] is the caller's exit code.
pub fn run(config: &RunConfig) -> Outcome {
    let is_child = matches!(config.command, Command::Child(_));
    let created = win::current_process_created().unwrap_or(0);
    let rec = Arc::new(Recorder::new(
        config.command.name(),
        std::process::id(),
        created,
        Box::new(win::SystemClock),
        config.verbose,
    ));
    if created == 0 {
        rec.note("the creation time of this process could not be read; process_created_filetime is 0");
    }

    // The parser guarantees the range; a `RunConfig` built by hand gets the same hard bounds.
    let time_limit_ms = effective_time_limit_ms(config.time_limit_ms);
    let limit = Duration::from_millis(u64::from(time_limit_ms));
    let grace = Duration::from_millis(u64::from(limits::WATCHDOG_GRACE_MS));
    let deadline = Deadline::after(Instant::now(), limit);
    let gate = Arc::new(OutputGate::new());

    let watchdog = {
        let rec = Arc::clone(&rec);
        let gate = Arc::clone(&gate);
        let limit_ms = time_limit_ms;
        Watchdog::arm(limit + grace, move || {
            if gate.claim(Outcome::TimeLimit) {
                rec.note(format!(
                    "STOPPED BY WATCHDOG: the time limit of {limit_ms} ms passed and the scenario did not stop within the grace \
                     period (a Windows call is blocking). The process is being ended; hooks, registrations, windows and the \
                     private window station go away with it and the job object ends child processes. Steps still in progress \
                     are missing from this report"
                ));
                let _ = write_stdout_line(&render(&rec, is_child, Outcome::TimeLimit));
            } else {
                // The scenario thread is printing; give it one more grace period.
                std::thread::sleep(grace);
            }
            std::process::exit(i32::from(gate.exit_code()));
        })
    };
    let watchdog = match watchdog {
        Ok(watchdog) => watchdog,
        Err(e) => {
            rec.note(format!(
                "NOT RUN: the watchdog thread could not be started ({e}), so the time limit could not be guaranteed"
            ));
            let _ = write_stdout_line(&render(&rec, is_child, Outcome::Internal));
            return Outcome::Internal;
        }
    };

    let ctx = scenario::Ctx::new(Arc::clone(&rec), deadline);
    let result = scenario::run(&ctx, &config.command);
    // Closing the job object terminates any child process still alive.
    drop(ctx);

    let deviated = if rec.deviated() { Outcome::Deviated } else { Outcome::Performed };
    let mut outcome = match &result {
        Ok(()) => deviated,
        Err(error) => {
            match error {
                error::SimError::TimeLimit => rec.note(format!(
                    "STOPPED: the time limit of {time_limit_ms} ms did not allow the scenario to finish; everything installed was removed"
                )),
                other => rec.note(format!("STOPPED: {other}")),
            }
            error.outcome().worst(deviated)
        }
    };

    if !gate.claim(outcome) {
        // The watchdog won the gate and is ending the process; do not print a second report.
        loop {
            std::thread::park();
        }
    }
    if write_stdout_line(&render(&rec, is_child, outcome)).is_err() {
        outcome = Outcome::Internal;
        gate.set_exit_code(outcome);
    }
    watchdog.disarm();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::testing::TickClock;
    use serde_json::json;

    fn recorder() -> Recorder {
        Recorder::new("kbd-hook", 77, 5, Box::new(TickClock::starting_at(10)), false)
    }

    #[test]
    fn time_limit_is_bounded_whatever_the_caller_asks() {
        assert_eq!(effective_time_limit_ms(0), limits::MIN_TIME_LIMIT_MS);
        assert_eq!(effective_time_limit_ms(99), 100);
        assert_eq!(effective_time_limit_ms(100), 100);
        assert_eq!(effective_time_limit_ms(5_000), 5_000);
        assert_eq!(effective_time_limit_ms(60_000), 60_000);
        assert_eq!(effective_time_limit_ms(60_001), 60_000);
        assert_eq!(effective_time_limit_ms(u32::MAX), limits::MAX_TIME_LIMIT_MS);
    }

    #[test]
    fn parent_output_is_the_report_object() {
        let rec = recorder();
        rec.step(11, "SetWindowsHookExW", json!({"id_hook": 13}), true, None, None);
        let line = render(&rec, false, Outcome::Performed);
        assert!(!line.contains('\n'));
        let report: report::Report = serde_json::from_str(&line).expect("a report");
        assert_eq!(report.scenario, "kbd-hook");
        assert_eq!(report.pid, 77);
        assert_eq!(report.steps.len(), 1);
    }

    #[test]
    fn child_output_is_the_protocol_report() {
        let rec = recorder();
        rec.step(11, "EmptyClipboard", json!({}), false, Some(1418), None);
        rec.deviation("EmptyClipboard failed");
        let line = render(&rec, true, Outcome::Deviated);
        match protocol::decode(line.as_bytes()).expect("a protocol message") {
            ChildMessage::Report { outcome, steps, notes } => {
                assert_eq!(outcome, 1);
                assert_eq!(steps.len(), 1);
                assert_eq!(steps[0].last_error, Some(1418));
                assert_eq!(notes, ["DEVIATION: EmptyClipboard failed"]);
            }
            other => panic!("{other:?}"),
        }
    }
}
