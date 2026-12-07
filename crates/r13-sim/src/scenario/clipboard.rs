//! Clipboard scenarios, parent side.
//!
//! The parent process never leaves the window station it was started on and
//! never calls a clipboard function that writes, empties or looks at data
//! there. What it does on that station is exactly:
//!
//! * `GetClipboardSequenceNumber` before and after every clipboard scenario
//!   ([`with_sequence_check`]);
//! * `clip-read-locale`: `OpenClipboard(NULL)`,
//!   `GetClipboardData(CF_LOCALE)` — the handle is only tested for null —
//!   `CloseClipboard`;
//! * `clip-read-missing`: `RegisterClipboardFormatW` of the constant name
//!   nobody writes, `OpenClipboard(NULL)`, `GetClipboardData(that format)`
//!   (returns null), `CloseClipboard`;
//! * `clip-probe-noread`: `OpenClipboard(NULL)`, `CloseClipboard`,
//!   `IsClipboardFormatAvailable(CF_UNICODETEXT)` and
//!   `CountClipboardFormats` (answers discarded),
//!   `GetClipboardSequenceNumber`, then a message-only window with
//!   `AddClipboardFormatListener` / `RemoveClipboardFormatListener`.
//!
//! `clip-isolated` and `clip-relay` do their clipboard work in child
//! processes on a private window station (see [`super::child`]); the parent
//! only starts them, relays `go` / `exit`, and merges their reports.
//!
//! `OpenClipboard` is attempted up to [`limits::OPEN_CLIPBOARD_ATTEMPTS`]
//! times, [`limits::OPEN_CLIPBOARD_RETRY_MS`] ms apart, while it fails with
//! `ERROR_ACCESS_DENIED` (another program has the clipboard open at that
//! instant). Every attempt is a step.

use std::time::Duration;

use serde_json::{Value, json};
use windows::Win32::Foundation::HWND;

use super::Ctx;
use crate::cli::{ClipOp, StationMode};
use crate::error::SimError;
use crate::limits;
use crate::pacing::child_time_limit_ms;
use crate::protocol::{ChildMessage, ParentCommand};
use crate::report::{ChildProcess, Outcome};
use crate::win::clipboard::{self as clip, CF_LOCALE_ID, CF_UNICODETEXT_ID, OpenClipboardGuard};
use crate::win::process::SpawnedChild;
use crate::win::station;
use crate::win::window::WindowKind;

const ERROR_ACCESS_DENIED: u32 = 5;

/// `GetClipboardSequenceNumber`, recorded as a step.
pub(crate) fn sequence_step(ctx: &Ctx, when: &str) -> u32 {
    ctx.rec
        .call_with(
            "GetClipboardSequenceNumber",
            json!({"when": when}),
            || Ok(clip::sequence_number()),
            |sequence| Some(json!({"sequence": sequence})),
        )
        .unwrap_or(0)
}

/// The verdict of two sequence-number readings: `None` when either reading
/// is 0 (the station gives this process no clipboard access, so nothing can
/// be concluded), otherwise whether they are equal.
pub(crate) fn sequence_verdict(before: u32, after: u32) -> Option<bool> {
    if before == 0 || after == 0 { None } else { Some(before == after) }
}

/// Runs `body` between two readings of the clipboard sequence number of the
/// station this process is on, and merges the comparison into
/// `interactive_clipboard_unchanged`.
///
/// A change is reported in a note and never acted upon: this crate has no
/// code path that writes to that clipboard, so a change means another
/// program (or the user) changed it during the run.
pub(crate) fn with_sequence_check(
    ctx: &Ctx,
    isolated: bool,
    body: impl FnOnce() -> Result<(), SimError>,
) -> Result<(), SimError> {
    if let Ok(name) = station::process_station_name()
        && !crate::names::is_interactive_station_name(&name)
    {
        ctx.rec.note(format!(
            "this process runs on window station '{name}', not WinSta0: 'interactive_clipboard_unchanged' describes that station"
        ));
    }
    let before = sequence_step(ctx, "before");
    let result = body();
    let after = sequence_step(ctx, "after");
    let verdict = sequence_verdict(before, after);
    ctx.rec.merge_interactive_clipboard(verdict);
    match verdict {
        None => ctx.rec.note("the clipboard sequence number is unavailable (0): this window station grants no clipboard access"),
        Some(true) => {}
        Some(false) if isolated => ctx.rec.note(format!(
            "the clipboard sequence number of this station changed during the run ({before} -> {after}). Every write of this \
             scenario happened on a private window station, so another program or the user changed the clipboard; nothing was restored"
        )),
        Some(false) => ctx.rec.note(format!(
            "the clipboard sequence number of this station changed during the run ({before} -> {after}). This scenario only \
             reads, so another program or the user changed the clipboard; nothing was restored"
        )),
    }
    result
}

/// `OpenClipboard(owner)` with bounded retries while another program holds it.
pub(crate) fn open_clipboard(
    ctx: &Ctx,
    owner: Option<HWND>,
    owner_label: &str,
) -> Result<OpenClipboardGuard, SimError> {
    let mut last = 0;
    for attempt in 1..=limits::OPEN_CLIPBOARD_ATTEMPTS {
        match ctx.rec.call("OpenClipboard", json!({"hwnd": owner_label, "attempt": attempt}), || clip::open(owner)) {
            Ok(guard) => return Ok(guard),
            Err(code) => {
                last = code;
                if code != ERROR_ACCESS_DENIED {
                    break;
                }
                if attempt < limits::OPEN_CLIPBOARD_ATTEMPTS {
                    ctx.sleep(Duration::from_millis(limits::OPEN_CLIPBOARD_RETRY_MS))?;
                }
            }
        }
    }
    Err(SimError::Api { api: "OpenClipboard", code: last })
}

/// `CloseClipboard`, recorded as a step.
pub(crate) fn close_clipboard(ctx: &Ctx, guard: OpenClipboardGuard) {
    if ctx.rec.call("CloseClipboard", json!({}), || guard.close()).is_err() {
        ctx.rec.deviation("CloseClipboard failed");
    }
}

/// Arguments of a `GetClipboardData` step.
pub(crate) fn get_data_args(format: u32, format_name: &str) -> Value {
    json!({"format": format, "format_name": format_name})
}

/// `clip-read-locale`. See the module documentation.
pub(crate) fn read_locale(ctx: &Ctx) -> Result<(), SimError> {
    with_sequence_check(ctx, false, || {
        let guard = open_clipboard(ctx, None, "null")?;
        let read = ctx
            .rec
            .call("GetClipboardData", get_data_args(CF_LOCALE_ID, "CF_LOCALE"), || guard.request_handle(CF_LOCALE_ID));
        if let Err(code) = read {
            ctx.rec.deviation(format!(
                "GetClipboardData(CF_LOCALE) returned no handle (error {code}): the clipboard holds no text right now, so this \
                 run made a failed read instead of a successful one"
            ));
        }
        close_clipboard(ctx, guard);
        Ok(())
    })
}

/// `RegisterClipboardFormatW` of the never-written format, recorded as a step.
pub(crate) fn register_absent_format(ctx: &Ctx) -> Result<u32, SimError> {
    ctx.rec
        .call_with(
            "RegisterClipboardFormatW",
            json!({"name": limits::ABSENT_FORMAT_NAME}),
            || clip::register_format(limits::ABSENT_FORMAT_NAME),
            |format| Some(json!({"format": format})),
        )
        .map_err(|code| SimError::Api { api: "RegisterClipboardFormatW", code })
}

/// `GetClipboardData(absent format)` on an open clipboard: must return null.
pub(crate) fn read_absent_format(ctx: &Ctx, guard: &OpenClipboardGuard, format: u32) {
    let read = ctx
        .rec
        .call("GetClipboardData", get_data_args(format, limits::ABSENT_FORMAT_NAME), || guard.request_handle(format));
    if read.is_ok() {
        ctx.rec.deviation(
            "GetClipboardData of the never-written format returned a handle: some program put data in the lab's format, \
             so this was not the failed read the scenario is defined by",
        );
    }
}

/// `clip-read-missing`. See the module documentation.
pub(crate) fn read_missing(ctx: &Ctx) -> Result<(), SimError> {
    with_sequence_check(ctx, false, || {
        let format = register_absent_format(ctx)?;
        let guard = open_clipboard(ctx, None, "null")?;
        read_absent_format(ctx, &guard, format);
        close_clipboard(ctx, guard);
        Ok(())
    })
}

/// `clip-probe-noread`. See the module documentation.
pub(crate) fn probe_noread(ctx: &Ctx) -> Result<(), SimError> {
    with_sequence_check(ctx, false, || {
        let guard = open_clipboard(ctx, None, "null")?;
        close_clipboard(ctx, guard);
        let _ = ctx.rec.call(
            "IsClipboardFormatAvailable",
            json!({"format": CF_UNICODETEXT_ID, "format_name": "CF_UNICODETEXT", "answer": "discarded"}),
            || {
                clip::probe_format_available(CF_UNICODETEXT_ID);
                Ok(())
            },
        );
        let _ = ctx.rec.call("CountClipboardFormats", json!({"answer": "discarded"}), || {
            clip::probe_count_formats();
            Ok(())
        });
        sequence_step(ctx, "probe");
        let window = ctx.create_window(WindowKind::MessageOnly)?;
        let hwnd = window.hwnd();
        match ctx.rec.call("AddClipboardFormatListener", json!({"hwnd": "message_window"}), || clip::add_listener(hwnd))
        {
            Ok(()) => {
                if ctx
                    .rec
                    .call("RemoveClipboardFormatListener", json!({"hwnd": "message_window"}), || {
                        clip::remove_listener(hwnd)
                    })
                    .is_err()
                {
                    ctx.rec.deviation("RemoveClipboardFormatListener failed (the listener disappears with the window)");
                }
            }
            Err(code) => ctx.rec.deviation(format!("AddClipboardFormatListener failed with error {code}")),
        }
        ctx.destroy_window(window);
        Ok(())
    })
}

/// Starts a child of the given role, registers it in the report and records
/// the `CreateProcessW` step. The child gets a time limit shorter than what
/// is left for the parent.
pub(crate) fn spawn_child(ctx: &Ctx, role: &'static str, mut args: Vec<String>) -> Result<SpawnedChild, SimError> {
    let remaining = ctx.deadline.remaining();
    let Some(limit) = child_time_limit_ms(remaining) else {
        ctx.rec.note(format!(
            "child '{role}' was not started: {} ms of the time limit were left and a child needs at least {} ms",
            remaining.as_millis(),
            limits::CHILD_SCENARIO_MIN_TIME_MS
        ));
        return Err(SimError::TimeLimit);
    };
    args.push("--time-limit-ms".to_string());
    args.push(limit.to_string());
    let job = ctx.job()?;
    let step_args =
        json!({"role": role, "arguments": args, "flags": "CREATE_NO_WINDOW", "via": "std::process::Command"});
    let at = ctx.rec.now_utc_ms();
    match SpawnedChild::spawn(role, &args, job) {
        Ok(child) => {
            ctx.rec.step(
                at,
                "CreateProcessW",
                step_args,
                true,
                None,
                Some(json!({"pid": child.pid(), "process_created_filetime": child.created()})),
            );
            ctx.rec.add_child(ChildProcess {
                pid: child.pid(),
                process_created_filetime: child.created(),
                role: role.to_string(),
            });
            if child.created() == 0 {
                ctx.rec.note(format!("the creation time of child '{role}' (pid {}) could not be read", child.pid()));
            }
            if let Err(code) = child.job_assigned() {
                ctx.rec.note(format!(
                    "child '{role}' (pid {}) could not be put into the kill-on-close job (error {code}); it still ends by its \
                     own time limit and is terminated when this scenario leaves",
                    child.pid()
                ));
            }
            Ok(child)
        }
        Err(e) => {
            ctx.rec.step(at, "CreateProcessW", step_args, false, None, None);
            Err(e)
        }
    }
}

/// Waits for a child's `ready` message and returns the names it announces.
fn expect_ready(ctx: &Ctx, role: &'static str, child: &mut SpawnedChild) -> Result<(String, String), SimError> {
    match child.next_message(&ctx.deadline)? {
        ChildMessage::Ready { station, desktop } => Ok((station, desktop)),
        ChildMessage::Report { outcome, steps, notes } => {
            // The child gave up before it was ready: keep what it did, then fail.
            absorb_report(ctx, role, child.pid(), steps, notes);
            Err(match Outcome::from_exit_code(u32::from(outcome)) {
                Some(Outcome::TimeLimit) => SimError::TimeLimit,
                _ => SimError::ChildFailed {
                    role,
                    detail: format!("it stopped with outcome {outcome} before it was ready"),
                },
            })
        }
    }
}

fn absorb_report(ctx: &Ctx, role: &'static str, pid: u32, steps: Vec<crate::report::Step>, notes: Vec<String>) {
    ctx.rec.absorb_steps(pid, steps);
    for note in notes {
        ctx.rec.note(format!("[{role} {pid}] {note}"));
    }
}

/// Takes a child's final report, merges it, waits for the process to exit
/// and records that. The child's outcome becomes the parent's: a deviation
/// in the child marks the run as deviated, a time limit or failure is returned.
pub(crate) fn finish_child(ctx: &Ctx, role: &'static str, child: &mut SpawnedChild) -> Result<(), SimError> {
    let pid = child.pid();
    let outcome = match child.next_message(&ctx.deadline)? {
        ChildMessage::Report { outcome, steps, notes } => {
            absorb_report(ctx, role, pid, steps, notes);
            outcome
        }
        ChildMessage::Ready { .. } => {
            return Err(SimError::ChildProtocol { role, detail: "'ready' where the report was expected".to_string() });
        }
    };
    let at = ctx.rec.now_utc_ms();
    let wait_args = json!({"object": "child process", "role": role, "pid": pid});
    let exit = match child.wait_exit(&ctx.deadline) {
        Ok(exit) => exit,
        Err(e) => {
            ctx.rec.step(at, "WaitForSingleObject", wait_args, false, None, None);
            return Err(e);
        }
    };
    let lifetime_us = (exit.times.exited != 0).then(|| exit.times.exited.saturating_sub(exit.times.created) / 10);
    ctx.rec.step(
        at,
        "WaitForSingleObject",
        wait_args,
        true,
        None,
        Some(json!({"exit_code": exit.code, "exit_filetime": exit.times.exited, "lifetime_us": lifetime_us})),
    );
    if exit.code != u32::from(outcome) {
        ctx.rec
            .note(format!("child '{role}' (pid {pid}) reported outcome {outcome} but exited with code {}", exit.code));
    }
    match Outcome::from_exit_code(u32::from(outcome)) {
        Some(Outcome::Performed) => Ok(()),
        Some(Outcome::Deviated) => {
            ctx.rec.deviation(format!("child '{role}' (pid {pid}) reported a deviation; see its notes"));
            Ok(())
        }
        Some(Outcome::TimeLimit) => Err(SimError::TimeLimit),
        _ => Err(SimError::ChildFailed { role, detail: format!("it reported outcome {outcome}") }),
    }
}

/// The `--ops` value for a list of operations.
pub(crate) fn ops_argument(ops: &[ClipOp]) -> String {
    ops.iter().map(|op| op.as_str()).collect::<Vec<_>>().join(",")
}

/// `clip-isolated`: one child runs `ops` on a private window station.
///
/// Parent steps: `GetClipboardSequenceNumber`, `CreateProcessW`, the child's
/// steps (see [`super::child`]), `WaitForSingleObject`,
/// `GetClipboardSequenceNumber`.
pub(crate) fn isolated(ctx: &Ctx, ops: &[ClipOp], station: StationMode) -> Result<(), SimError> {
    with_sequence_check(ctx, true, || {
        let args = vec![
            "__clip-isolated".to_string(),
            "--ops".to_string(),
            ops_argument(ops),
            "--station".to_string(),
            station.as_str().to_string(),
        ];
        let mut child = spawn_child(ctx, "clip-isolated", args)?;
        finish_child(ctx, "clip-isolated", &mut child)
    })
}

/// Options of [`relay`] (see [`crate::cli::Command::ClipRelay`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayOptions {
    pub(crate) owner_exits: bool,
    pub(crate) owner_delayed: bool,
    pub(crate) reader_ansi: bool,
    pub(crate) station: StationMode,
}

/// `clip-relay`: an owner process and a reader process on one private station.
///
/// 1. Start child A (`clip-owner`). A creates the private station, writes
///    `"RADAR13-LAB"` with its message-only window as clipboard owner and
///    answers `ready` with the station and desktop names.
/// 2. Start child B (`clip-reader`) with those names. B attaches to the same
///    station and answers `ready`.
/// 3. Default: send `go` to B; B calls `GetClipboardOwner`, reads and
///    compares the text, reports and exits; then send `exit` to A, which
///    destroys its window, reports and exits.
///    With `--owner-exits`: send `exit` to A first and wait until the
///    *process* A has ended (its handle is signalled); only then send `go`
///    to B. B's attachment keeps the station, and the text on it, alive.
///
/// With `--reader-ansi`, B is started with `--ansi`: after reading the text
/// it also requests `CF_TEXT` (handle only), which Windows synthesizes from
/// the `CF_UNICODETEXT` on the private station, a read with conversion.
///
/// With `--owner-delayed`, A is started with `--delayed`: it announces the
/// text with `SetClipboardData(CF_UNICODETEXT, NULL)` and renders the
/// constant from its `WM_RENDERFORMAT` handler when B reads (A's message
/// pump runs while it waits for `exit`). Not combinable with `--owner-exits`.
///
/// The PIDs and creation times of A and B are in `children`; every step
/// carries the PID of the process that made the call.
pub(crate) fn relay(ctx: &Ctx, options: RelayOptions) -> Result<(), SimError> {
    let RelayOptions { owner_exits, owner_delayed, reader_ansi, station } = options;
    with_sequence_check(ctx, true, || {
        let mut owner_args = vec!["__clip-owner".to_string(), "--station".to_string(), station.as_str().to_string()];
        if owner_delayed {
            owner_args.push("--delayed".to_string());
        }
        let mut owner = spawn_child(ctx, "clip-owner", owner_args)?;
        let (station_name, desktop_name) = expect_ready(ctx, "clip-owner", &mut owner)?;
        let mut reader_args = vec![
            "__clip-reader".to_string(),
            "--station-name".to_string(),
            station_name,
            "--desktop-name".to_string(),
            desktop_name,
        ];
        if reader_ansi {
            reader_args.push("--ansi".to_string());
        }
        let mut reader = spawn_child(ctx, "clip-reader", reader_args)?;
        expect_ready(ctx, "clip-reader", &mut reader)?;
        if owner_exits {
            owner.send(ParentCommand::Exit)?;
            finish_child(ctx, "clip-owner", &mut owner)?;
            ctx.rec
                .note(format!("the owner process (pid {}) had exited before the reader was told to read", owner.pid()));
            reader.send(ParentCommand::Go)?;
            finish_child(ctx, "clip-reader", &mut reader)
        } else {
            reader.send(ParentCommand::Go)?;
            finish_child(ctx, "clip-reader", &mut reader)?;
            ctx.rec.note(format!("the owner process (pid {}) was alive while the reader read", owner.pid()));
            owner.send(ParentCommand::Exit)?;
            finish_child(ctx, "clip-owner", &mut owner)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_of_two_readings() {
        assert_eq!(sequence_verdict(7, 7), Some(true));
        assert_eq!(sequence_verdict(7, 8), Some(false));
        assert_eq!(sequence_verdict(u32::MAX, 1), Some(false));
        assert_eq!(sequence_verdict(0, 0), None);
        assert_eq!(sequence_verdict(0, 5), None);
        assert_eq!(sequence_verdict(5, 0), None);
    }

    #[test]
    fn ops_argument_round_trips_through_the_parser() {
        let text = ops_argument(&ClipOp::ALL);
        assert_eq!(text, "empty,write-text,write-delayed,read-text,read-missing,read-twice");
        match crate::cli::parse(&["clip-isolated", "--ops", &text]) {
            Ok(crate::cli::Invocation::Run(cfg)) => {
                assert_eq!(
                    cfg.command,
                    crate::cli::Command::ClipIsolated { ops: ClipOp::ALL.to_vec(), station: StationMode::Auto }
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_child_is_refused_when_no_time_is_left_for_it() {
        let ctx = super::super::testing::ctx(Duration::from_millis(200));
        // 200 ms minus the child margin is below the minimal time limit.
        assert!(matches!(spawn_child(&ctx, "short-lived", vec!["__sleep".to_string()]), Err(SimError::TimeLimit)));
        let report = ctx.rec.snapshot();
        assert!(report.steps.is_empty());
        assert!(report.children.is_empty());
        assert_eq!(report.notes.len(), 1);
        assert!(report.notes[0].starts_with("child 'short-lived' was not started:"), "{:?}", report.notes);
        assert!(report.notes[0].ends_with("a child needs at least 400 ms"), "{:?}", report.notes);
    }
}
