//! The child roles: what the processes spawned by `clip-isolated`,
//! `clip-relay` and `short-lived` do.
//!
//! # `__clip-isolated --ops <list>`
//!
//! 1. Create and attach to a private window station
//!    ([`PrivateStation::create`]).
//! 2. Create a message-only window and arm its `WM_RENDERFORMAT` handler.
//! 3. For each operation, in order — after re-verifying the station — run
//!    one clipboard transaction and then record
//!    `GetClipboardSequenceNumber` (of the private station):
//!
//!    | op | calls |
//!    |----|-------|
//!    | `empty` | `OpenClipboard(window)`, `EmptyClipboard`, `CloseClipboard` |
//!    | `write-text` | `OpenClipboard(window)`, `EmptyClipboard`, `SetClipboardData(CF_UNICODETEXT, "RADAR13-LAB")`, `CloseClipboard` |
//!    | `write-delayed` | `OpenClipboard(window)`, `EmptyClipboard`, `SetClipboardData(CF_UNICODETEXT, NULL)`, `CloseClipboard` |
//!    | `read-text` | `OpenClipboard(NULL)`, `GetClipboardData(CF_UNICODETEXT)`, `CloseClipboard` |
//!    | `read-twice` | `OpenClipboard(NULL)`, `GetClipboardData(CF_UNICODETEXT)` twice, `CloseClipboard` |
//!    | `read-missing` | `RegisterClipboardFormatW(absent)`, `OpenClipboard(NULL)`, `GetClipboardData(absent)`, `CloseClipboard` |
//!
//!    After `write-delayed`, the first `GetClipboardData(CF_UNICODETEXT)`
//!    makes Windows send `WM_RENDERFORMAT` to the window; the handler calls
//!    `SetClipboardData(CF_UNICODETEXT, "RADAR13-LAB")`. That call is
//!    recorded as its own step (args `"in": "WM_RENDERFORMAT handler"`)
//!    right after the `GetClipboardData` step that caused it.
//! 4. Destroy the window, leave the station.
//!
//! A read reports `result.matches_constant`: whether the text read is
//! exactly the constant. A read that returns anything else stops the run
//! with an isolation error — on a private station nobody else writes.
//! A read is expected to succeed exactly when the last write-type operation
//! of this run was `write-text` or `write-delayed`; a read that does not
//! behave so is a deviation.
//!
//! # `__clip-owner [--delayed]`
//!
//! Steps 1-2, then `write-text` (with `--delayed`: `write-delayed`, the
//! render handler armed), then the `ready` message with the station and
//! desktop names. It then pumps messages until its parent says `exit` (or
//! closes the pipe); with `--delayed` the pump answers a reader's
//! `WM_RENDERFORMAT` with the constant text, and the render is recorded as a
//! `SetClipboardData` step afterwards. Then it destroys the window and reports.
//!
//! # `__clip-reader --station-name S --desktop-name D [--ansi]`
//!
//! Attaches to the named private station ([`PrivateStation::join`]), sends
//! `ready`, waits for `go`, then: `GetClipboardOwner` (+
//! `GetWindowThreadProcessId`; `result.owner_pid` is null when the clipboard
//! has no owner), `OpenClipboard(NULL)`, `GetClipboardData(CF_UNICODETEXT)`
//! with the comparison, with `--ansi` also `GetClipboardData(CF_TEXT)`
//! (handle only; Windows synthesizes it from the text, a read with
//! conversion), `CloseClipboard`, `GetClipboardSequenceNumber`.
//!
//! # `__sleep --ms N`
//!
//! Sleeps N milliseconds and ends. It calls nothing else.
//!
//! # Waiting for the parent
//!
//! A thread reads command lines from standard input and hands each to the
//! main thread through a channel, signalling an event. The main thread
//! waits in the message pump on that event (so its window stays responsive)
//! until the deadline. End of input, a read error, an over-long line or an
//! unknown word all mean `exit`.

use std::io::BufReader;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use serde_json::json;

use super::Ctx;
use super::clipboard::{
    close_clipboard, get_data_args, open_clipboard, read_absent_format, register_absent_format, sequence_step,
};
use crate::cli::{ChildRole, ClipOp, StationMode};
use crate::error::SimError;
use crate::limits;
use crate::names;
use crate::output;
use crate::protocol::{self, ChildMessage, ParentCommand};
use crate::win::OwnedHandle;
use crate::win::clipboard::{self as clip, CF_UNICODETEXT_ID, ContentError, OpenClipboardGuard, RenderOutcome};
use crate::win::process::{new_event, signal};
use crate::win::station::PrivateStation;
use crate::win::window::{self, PumpEnd, Window, WindowKind, pump_until};

/// Runs one child role.
pub(crate) fn run(ctx: &Ctx, role: &ChildRole) -> Result<(), SimError> {
    match role {
        ChildRole::Sleep { ms } => ctx.sleep(Duration::from_millis(u64::from((*ms).min(limits::MAX_SHORT_LIVED_MS)))),
        ChildRole::ClipIsolated { ops, station } => isolated(ctx, ops, *station),
        ChildRole::ClipOwner { station, delayed } => owner(ctx, *station, *delayed),
        ChildRole::ClipReader { station_name, desktop_name, ansi } => reader(ctx, station_name, desktop_name, *ansi),
    }
}

/// Records a content call. `Refused` (the private-station check failed, no
/// API was called) ends the scenario; an API failure is a failed step and
/// yields `None`.
fn content_step<T>(
    ctx: &Ctx,
    api: &'static str,
    args: serde_json::Value,
    call: impl FnOnce() -> Result<T, ContentError>,
    describe: impl FnOnce(&T) -> Option<serde_json::Value>,
) -> Result<Option<T>, SimError> {
    let at = ctx.rec.now_utc_ms();
    match call() {
        Ok(value) => {
            ctx.rec.step(at, api, args, true, None, describe(&value));
            Ok(Some(value))
        }
        Err(ContentError::Api(code)) => {
            ctx.rec.step(at, api, args, false, Some(code), None);
            Ok(None)
        }
        Err(ContentError::Refused(error)) => {
            ctx.rec.note(format!("{api} was NOT called: {error}"));
            Err(error)
        }
    }
}

fn set_text_args(data: &str) -> serde_json::Value {
    json!({"format": CF_UNICODETEXT_ID, "format_name": "CF_UNICODETEXT", "data": data})
}

/// Turns the render requests the window procedure served since the last
/// call into steps.
fn record_render_events(ctx: &Ctx) {
    let (events, unlogged) = window::take_render_events();
    for event in events {
        let mut args = set_text_args("constant \"RADAR13-LAB\"");
        if let Some(map) = args.as_object_mut() {
            map.insert("in".to_string(), json!("WM_RENDERFORMAT handler"));
        }
        match event.outcome {
            RenderOutcome::Rendered => ctx.rec.step(event.at_utc_ms, "SetClipboardData", args, true, None, None),
            RenderOutcome::Failed(code) => {
                ctx.rec.step(event.at_utc_ms, "SetClipboardData", args, false, Some(code), None);
                ctx.rec.deviation(format!("SetClipboardData in the WM_RENDERFORMAT handler failed with error {code}"));
            }
            RenderOutcome::Refused => {
                ctx.rec.deviation(
                    "a WM_RENDERFORMAT request was refused: the private-station check failed, nothing was written",
                );
            }
        }
    }
    if unlogged > 0 {
        ctx.rec.note(format!("{unlogged} further WM_RENDERFORMAT request(s) were served but not recorded as steps"));
    }
}

/// One `GetClipboardData(CF_UNICODETEXT)` with the comparison, plus the
/// render steps it caused. `expect_text` says whether this run wrote text
/// that should still be there.
fn read_text_step(
    ctx: &Ctx,
    station: &PrivateStation,
    guard: &OpenClipboardGuard,
    expect_text: bool,
) -> Result<(), SimError> {
    let read = content_step(
        ctx,
        "GetClipboardData",
        get_data_args(CF_UNICODETEXT_ID, "CF_UNICODETEXT"),
        || guard.read_lab_text(station),
        |matches| Some(json!({"matches_constant": matches})),
    );
    record_render_events(ctx);
    match read? {
        Some(true) => {
            if !expect_text {
                ctx.rec.note(
                    "the read found the lab text although this run had not written it: the station is shared with another \
                     simulator run (logon-session station)",
                );
            }
            Ok(())
        }
        Some(false) => Err(SimError::Isolation(
            "the text on the private station's clipboard is not the constant this crate writes; the run stops here"
                .to_string(),
        )),
        None => {
            if expect_text {
                ctx.rec.deviation("GetClipboardData(CF_UNICODETEXT) failed although this run had written the text");
            }
            Ok(())
        }
    }
}

/// `OpenClipboard(window)`, `EmptyClipboard`, optionally one
/// `SetClipboardData`, `CloseClipboard`. Returns whether text is now on the clipboard.
fn write_transaction(ctx: &Ctx, station: &PrivateStation, window: &Window, op: ClipOp) -> Result<bool, SimError> {
    let guard = open_clipboard(ctx, Some(window.hwnd()), "message_window")?;
    let emptied = content_step(ctx, "EmptyClipboard", json!({}), || guard.empty(station), |()| None)?.is_some();
    if !emptied {
        ctx.rec.deviation("EmptyClipboard failed");
    }
    let mut has_text = false;
    match op {
        ClipOp::WriteText => {
            let args = set_text_args("constant \"RADAR13-LAB\" (UTF-16, 24 bytes)");
            has_text =
                content_step(ctx, "SetClipboardData", args, || guard.set_lab_text(station), |()| None)?.is_some();
            if !has_text {
                ctx.rec.deviation("SetClipboardData(CF_UNICODETEXT, text) failed");
            }
        }
        ClipOp::WriteDelayed => {
            let args = set_text_args("null (delayed rendering)");
            has_text =
                content_step(ctx, "SetClipboardData", args, || guard.set_delayed_text(station), |()| None)?.is_some();
            if !has_text {
                ctx.rec.deviation("SetClipboardData(CF_UNICODETEXT, NULL) failed");
            }
        }
        _ => {}
    }
    close_clipboard(ctx, guard);
    Ok(has_text)
}

/// Runs one operation. `has_text` tracks whether this run's last write-type
/// operation left text on the clipboard.
fn run_op(
    ctx: &Ctx,
    station: &PrivateStation,
    window: &Window,
    op: ClipOp,
    has_text: &mut bool,
) -> Result<(), SimError> {
    ctx.deadline.check()?;
    station.verify()?;
    match op {
        ClipOp::Empty | ClipOp::WriteText | ClipOp::WriteDelayed => {
            *has_text = write_transaction(ctx, station, window, op)?;
        }
        ClipOp::ReadText | ClipOp::ReadTwice => {
            let guard = open_clipboard(ctx, None, "null")?;
            let reads = if op == ClipOp::ReadTwice { 2 } else { 1 };
            let mut result = Ok(());
            for _ in 0..reads {
                result = read_text_step(ctx, station, &guard, *has_text);
                if result.is_err() {
                    break;
                }
            }
            close_clipboard(ctx, guard);
            result?;
        }
        ClipOp::ReadMissing => {
            let format = register_absent_format(ctx)?;
            let guard = open_clipboard(ctx, None, "null")?;
            read_absent_format(ctx, &guard, format);
            close_clipboard(ctx, guard);
        }
    }
    sequence_step(ctx, &format!("after {} (private station)", op.as_str()));
    Ok(())
}

fn isolated(ctx: &Ctx, ops: &[ClipOp], mode: StationMode) -> Result<(), SimError> {
    let station = PrivateStation::create(&ctx.rec, mode)?;
    let window = ctx.create_window(WindowKind::MessageOnly)?;
    window::arm_delayed_render(&station);
    let mut has_text = false;
    let mut result = Ok(());
    for op in ops.iter().take(limits::MAX_CLIP_OPS) {
        result = run_op(ctx, &station, &window, *op, &mut has_text);
        if result.is_err() {
            break;
        }
    }
    window::disarm_delayed_render();
    ctx.destroy_window(window);
    drop(station);
    result
}

/// Commands from the parent, delivered through an event the pump can wait on.
struct ParentCommands {
    incoming: Receiver<ParentCommand>,
    arrived: Arc<OwnedHandle>,
}

impl ParentCommands {
    /// Starts the standard-input reader thread.
    fn start() -> Result<Self, SimError> {
        let arrived = Arc::new(new_event().map_err(|code| SimError::Api { api: "CreateEventW", code })?);
        let (sender, incoming) = channel::<ParentCommand>();
        let event = Arc::clone(&arrived);
        std::thread::Builder::new()
            .name("r13-sim-stdin".to_string())
            .spawn(move || {
                let mut input = BufReader::new(std::io::stdin());
                loop {
                    let line = protocol::read_bounded_line(&mut input, limits::MAX_PARENT_LINE_BYTES);
                    // Anything but a known word ends the conversation.
                    let command = match &line {
                        Ok(Some(line)) => ParentCommand::from_line(line),
                        _ => None,
                    };
                    let last = command.is_none();
                    let delivered =
                        sender.send(command.unwrap_or(ParentCommand::Exit)).is_ok() && signal(&event).is_ok();
                    if last || !delivered {
                        return;
                    }
                }
            })
            .map_err(|e| SimError::Spawn(format!("stdin thread: {e}")))?;
        Ok(Self { incoming, arrived })
    }

    /// Pumps messages until the next command arrives or the deadline passes.
    fn wait(&self, ctx: &Ctx) -> Result<ParentCommand, SimError> {
        loop {
            if let Ok(command) = self.incoming.try_recv() {
                return Ok(command);
            }
            match pump_until(ctx.deadline.end(), Some(&self.arrived)) {
                PumpEnd::Signaled => {}
                PumpEnd::TimeUp => return Err(SimError::TimeLimit),
                PumpEnd::Quit => return Ok(ParentCommand::Exit),
                PumpEnd::Failed(code) => return Err(SimError::Api { api: "MsgWaitForMultipleObjectsEx", code }),
            }
        }
    }
}

fn send_ready(station: &PrivateStation) -> Result<(), SimError> {
    let message = ChildMessage::Ready { station: station.name().to_string(), desktop: names::DESKTOP_NAME.to_string() };
    let line = protocol::encode(&message).map_err(|e| SimError::Output(e.to_string()))?;
    output::write_stdout_line(&line)
}

fn owner(ctx: &Ctx, mode: StationMode, delayed: bool) -> Result<(), SimError> {
    let commands = ParentCommands::start()?;
    let station = PrivateStation::create(&ctx.rec, mode)?;
    let window = ctx.create_window(WindowKind::MessageOnly)?;
    let op = if delayed {
        window::arm_delayed_render(&station);
        ClipOp::WriteDelayed
    } else {
        ClipOp::WriteText
    };
    let mut has_text = false;
    let mut result = run_op(ctx, &station, &window, op, &mut has_text);
    if result.is_ok() && !has_text {
        result = Err(SimError::ChildFailed { role: "clip-owner", detail: "the text could not be written".to_string() });
    }
    if result.is_ok() {
        result = send_ready(&station);
    }
    if result.is_ok() {
        // `go` is not a command for the owner; like everything else it means
        // "finish". The pump inside serves WM_RENDERFORMAT while waiting.
        result = commands.wait(ctx).map(|_| ());
    }
    if delayed {
        record_render_events(ctx);
        window::disarm_delayed_render();
    }
    ctx.destroy_window(window);
    drop(station);
    result
}

fn reader(ctx: &Ctx, station_name: &str, desktop_name: &str, ansi: bool) -> Result<(), SimError> {
    let commands = ParentCommands::start()?;
    let station = PrivateStation::join(&ctx.rec, station_name, desktop_name)?;
    send_ready(&station)?;
    match commands.wait(ctx)? {
        ParentCommand::Go => {}
        ParentCommand::Exit => {
            ctx.rec.deviation("told to exit before reading: no read was made");
            return Ok(());
        }
    }
    station.verify()?;
    content_step(
        ctx,
        "GetClipboardOwner",
        json!({}),
        || clip::owner_pid(&station),
        |pid| Some(json!({"owner_pid": pid})),
    )?;
    let guard = open_clipboard(ctx, None, "null")?;
    let result = read_text_step(ctx, &station, &guard, true);
    if ansi && result.is_ok() {
        // The process is on the private station (verified above): this is
        // never a request on the interactive clipboard. Handle only.
        let mut args = get_data_args(clip::CF_TEXT_ID, "CF_TEXT");
        args["conversion"] = json!("synthesized from CF_UNICODETEXT");
        if let Err(code) = ctx.rec.call("GetClipboardData", args, || guard.request_handle(clip::CF_TEXT_ID)) {
            ctx.rec.deviation(format!("GetClipboardData(CF_TEXT) returned no handle (error {code})"));
        }
    }
    close_clipboard(ctx, guard);
    sequence_step(ctx, "after read-text (private station)");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenario::testing::ctx;
    use std::time::Instant;

    #[test]
    fn sleep_role_sleeps_and_does_nothing_else() {
        let c = ctx(Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(run(&c, &ChildRole::Sleep { ms: 30 }), Ok(()));
        assert!(start.elapsed() >= Duration::from_millis(30));
        let report = c.rec.snapshot();
        assert!(report.steps.is_empty());
        assert!(report.notes.is_empty());
    }

    #[test]
    fn sleep_role_is_capped_even_without_the_parser() {
        let c = ctx(Duration::from_secs(30));
        let start = Instant::now();
        assert_eq!(run(&c, &ChildRole::Sleep { ms: u32::MAX }), Ok(()));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(u64::from(limits::MAX_SHORT_LIVED_MS)));
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }

    #[test]
    fn reader_role_refuses_a_foreign_station_without_touching_anything() {
        // (The parser already refuses these names; this is the second line.)
        let c = ctx(Duration::from_secs(30));
        let result = PrivateStation::join(&c.rec, "WinSta0", names::DESKTOP_NAME);
        assert!(matches!(result, Err(SimError::Isolation(_))));
        assert!(c.rec.snapshot().steps.is_empty());
    }

    #[test]
    fn a_refused_content_call_is_not_recorded_as_a_call() {
        let c = ctx(Duration::from_secs(30));
        let refused: Result<Option<()>, SimError> = content_step(
            &c,
            "EmptyClipboard",
            json!({}),
            || Err(ContentError::Refused(SimError::Isolation("test".into()))),
            |()| None,
        );
        assert_eq!(refused, Err(SimError::Isolation("test".into())));
        let report = c.rec.snapshot();
        assert!(report.steps.is_empty(), "no API was called, so no step may claim one");
        assert!(report.notes[0].contains("was NOT called"));

        let failed: Result<Option<()>, SimError> =
            content_step(&c, "EmptyClipboard", json!({}), || Err(ContentError::Api(1418)), |()| None);
        assert_eq!(failed, Ok(None));
        let ok: Result<Option<bool>, SimError> =
            content_step(&c, "GetClipboardData", json!({}), || Ok(true), |m| Some(json!({"matches_constant": m})));
        assert_eq!(ok, Ok(Some(true)));
        let report = c.rec.snapshot();
        assert_eq!(report.steps.len(), 2);
        assert_eq!(report.steps[0].last_error, Some(1418));
        assert_eq!(report.steps[1].result, Some(json!({"matches_constant": true})));
    }

    #[test]
    fn render_log_is_empty_when_nothing_was_rendered() {
        let c = ctx(Duration::from_secs(30));
        record_render_events(&c);
        assert!(c.rec.snapshot().steps.is_empty());
        assert!(!c.rec.deviated());
    }
}
