//! Live measurement of what moves the clipboard sequence number, and a live
//! replay of the event patterns the clipboard normaliser is built on.
//!
//! Everything happens on a private window station (the same isolation as the
//! clipboard canary), with one constant text. The interactive clipboard is
//! never opened; its sequence number is read before and after and must not
//! change (another program of the session can change it, which fails the
//! test without the probe being the cause).
//!
//! The parent test starts the child half, collects the raw clipboard calls
//! the child caused, prints the sequence numbers the child logged per step
//! and the calls with their offsets, and then feeds the calls to a
//! [`ClipboardNormalizer`] and checks the classes the normaliser's
//! documentation derives from this probe.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardOwner, IsClipboardFormatAvailable, OpenClipboard,
    SetClipboardData,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, HWND_MESSAGE, RegisterClassW, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_RENDERALLFORMATS, WM_RENDERFORMAT, WNDCLASSW,
};
use windows::core::PCWSTR;

use super::{
    CF_UNICODETEXT, CLIPBOARD_CANARY_TEXT, child_process_key, clipboard_sequence_number, copy_to_global,
    on_private_station, wide_z,
};
use r13_model::{ClipboardWriteClass, Evidence, ObservationKind, RewriteBasis};

use crate::clipboard::{ClipboardCall, ClipboardNormalizer};
use crate::clock::EventClock;
use crate::consumer::Consumer;
use crate::session::{SessionConfig, TraceSession};
use crate::win32k::{self, Win32kAdapter, Win32kEvent};

/// `CF_TEXT`.
const CF_TEXT: u32 = 1;

/// Set in the environment of the child half; its absence makes the child test a no-op.
const CHILD_ENV: &str = "R13_ETW_SEQUENCE_PROBE_CHILD";

/// Prefix of the lines the child prints for the parent.
const LINE_PREFIX: &str = "R13PROBE ";

/// Pause between two steps: far longer than any pairing window of the
/// normaliser, so that calls of different steps are never paired.
const STEP_GAP: Duration = Duration::from_millis(40);

/// How often the owner window was asked to render one format / all formats.
static RENDER_FORMAT_CALLS: AtomicU32 = AtomicU32::new(0);
static RENDER_ALL_CALLS: AtomicU32 = AtomicU32::new(0);
/// Whether the owner window answers `WM_RENDERALLFORMATS` with a `SetClipboardData` call.
static RENDER_ON_DESTROY: AtomicBool = AtomicBool::new(true);

/// Puts the constant text on the (already open) clipboard.
fn set_constant_text() -> bool {
    let Some(memory) = copy_to_global(&wide_z(CLIPBOARD_CANARY_TEXT)) else { return false };
    // SAFETY: the clipboard is open (the caller's contract) and `memory` is a
    // movable global block holding NUL-terminated UTF-16 text; on success
    // the system owns it, on failure it leaks in a process about to exit.
    unsafe { SetClipboardData(CF_UNICODETEXT, Some(HANDLE(memory.0))) }.is_ok()
}

/// Window procedure of the clipboard owner window: renders the constant text on demand.
unsafe extern "system" fn owner_proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match message {
        WM_RENDERFORMAT => {
            RENDER_FORMAT_CALLS.fetch_add(1, Ordering::Relaxed);
            // The clipboard is open by the reader; the owner must not open it.
            if wparam.0 == CF_UNICODETEXT as usize {
                set_constant_text();
            }
            LRESULT(0)
        }
        WM_RENDERALLFORMATS => {
            RENDER_ALL_CALLS.fetch_add(1, Ordering::Relaxed);
            if !RENDER_ON_DESTROY.load(Ordering::Relaxed) {
                return LRESULT(0);
            }
            // SAFETY: `hwnd` is this thread's own window, still valid while it handles the message.
            if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
                // SAFETY: no preconditions; the result is only compared.
                if unsafe { GetClipboardOwner() }.ok() == Some(hwnd) {
                    set_constant_text();
                }
                // SAFETY: this thread opened the clipboard just above.
                let _ = unsafe { CloseClipboard() };
            }
            LRESULT(0)
        }
        // SAFETY: forwards the unchanged arguments of a message this procedure does not handle.
        _ => unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
}

/// Creates a message-only window on the calling thread's (private) desktop.
fn create_owner_window() -> Option<HWND> {
    let class_name = wide_z("R13SequenceProbeOwner");
    let class =
        WNDCLASSW { lpfnWndProc: Some(owner_proc), lpszClassName: PCWSTR(class_name.as_ptr()), ..Default::default() };
    // Registering fails harmlessly when an earlier call already registered
    // the class; a real failure shows up as a failed window creation.
    // SAFETY: `class` is fully initialised and the class name outlives the call.
    let _ = unsafe { RegisterClassW(&class) };
    // SAFETY: the names outlive the call; a message-only window has no
    // parent other than HWND_MESSAGE.
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR::null(),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
    }
    .ok()
}

/// One clipboard session: open, run `body`, close.
fn with_clipboard(owner: Option<HWND>, body: impl FnOnce() -> bool) -> bool {
    // SAFETY: `owner` is None or a window of this thread.
    if unsafe { OpenClipboard(owner) }.is_err() {
        return false;
    }
    let ok = body();
    // SAFETY: this thread opened the clipboard just above.
    let _ = unsafe { CloseClipboard() };
    ok
}

fn read(format: u32) -> bool {
    // SAFETY: the clipboard is open on this thread (called inside `with_clipboard`).
    // The returned handle is not dereferenced: only success is recorded.
    unsafe { GetClipboardData(format) }.is_ok()
}

fn empty() -> bool {
    // SAFETY: the clipboard is open on this thread (called inside `with_clipboard`).
    unsafe { EmptyClipboard() }.is_ok()
}

/// Promises `CF_UNICODETEXT` without supplying it (delayed rendering).
fn promise_text() -> bool {
    // SAFETY: the clipboard is open on this thread and owned by its window.
    // A NULL handle is the documented way to promise a format; the call then
    // returns NULL also on success, so success is checked separately.
    let _ = unsafe { SetClipboardData(CF_UNICODETEXT, None) };
    // SAFETY: no preconditions.
    unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) }.is_ok()
}

/// The steps of the child. Each entry of the result is
/// `(label, sequence before, sequence after, the step's calls succeeded)`.
fn probe_steps() -> Result<Vec<(&'static str, u32, u32, bool)>, usize> {
    let window = create_owner_window().ok_or(100usize)?;
    let mut log = Vec::new();
    let mut step = |label: &'static str, action: &mut dyn FnMut() -> bool| {
        std::thread::sleep(STEP_GAP);
        let before = clipboard_sequence_number();
        let ok = action();
        log.push((label, before, clipboard_sequence_number(), ok));
    };

    step("write", &mut || with_clipboard(None, || empty() && set_constant_text()));
    step("read", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    step("read-converted", &mut || with_clipboard(None, || read(CF_TEXT)));
    step("read-converted-again", &mut || with_clipboard(None, || read(CF_TEXT)));
    step("read-then-rewrite", &mut || with_clipboard(None, || read(CF_UNICODETEXT) && empty() && set_constant_text()));
    step("read-after-rewrite", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    step("replace-without-empty", &mut || with_clipboard(None, set_constant_text));
    step("empty-only", &mut || with_clipboard(None, empty));
    step("promise", &mut || with_clipboard(Some(window), || empty() && promise_text()));
    step("read-promised", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    step("read-promised-again", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    step("promise-again", &mut || with_clipboard(Some(window), || empty() && promise_text()));
    // SAFETY: `window` was created by this thread and is destroyed once.
    step("destroy-owner-window", &mut || unsafe { DestroyWindow(window) }.is_ok());
    step("read-after-owner-gone", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    // An owner window whose data is complete (nothing promised) goes away.
    let second = create_owner_window().ok_or(101usize)?;
    step("write-with-owner-window", &mut || with_clipboard(Some(second), || empty() && set_constant_text()));
    step("read-own-data", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    // SAFETY: `second` was created by this thread and is destroyed once.
    step("destroy-owner-window-nothing-promised", &mut || unsafe { DestroyWindow(second) }.is_ok());
    step("read-after-second-owner-gone", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    // The same, with an owner that makes no call at all when it is destroyed.
    let third = create_owner_window().ok_or(102usize)?;
    step("write-with-silent-owner-window", &mut || with_clipboard(Some(third), || empty() && set_constant_text()));
    RENDER_ON_DESTROY.store(false, Ordering::Relaxed);
    // SAFETY: `third` was created by this thread and is destroyed once.
    step("destroy-silent-owner-window", &mut || unsafe { DestroyWindow(third) }.is_ok());
    step("read-after-silent-owner-gone", &mut || with_clipboard(None, || read(CF_UNICODETEXT)));
    Ok(log)
}

/// Child half: does nothing unless started by `live_clipboard_sequence_semantics`.
#[test]
#[ignore = "child half of live_clipboard_sequence_semantics: a no-op unless that test started it"]
fn probe_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    // The test harness has printed "test <name> ... " without a line end.
    println!();
    match on_private_station(probe_steps) {
        Ok(log) => {
            for (label, before, after, ok) in log {
                println!("{LINE_PREFIX}{label} {before} {after} {ok}");
            }
            println!(
                "{LINE_PREFIX}renders {} {} true",
                RENDER_FORMAT_CALLS.load(Ordering::Relaxed),
                RENDER_ALL_CALLS.load(Ordering::Relaxed)
            );
        }
        Err(step) => println!("{LINE_PREFIX}failed {step} 0 false"),
    }
}

/// Needs an elevated process (a named window station and an ETW session).
#[test]
#[ignore = "needs elevation: private window station and a real ETW session"]
fn live_clipboard_sequence_semantics() {
    let name = format!("RADAR13-dev-etw-test-seqprobe-{}", std::process::id());
    let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
    session
        .enable_provider(
            win32k::PROVIDER,
            win32k::LEVEL,
            win32k::KEYWORDS_CLIPBOARD,
            Some(&win32k::CLIPBOARD_EVENT_IDS),
        )
        .unwrap();
    let (tx, rx) = sync_channel::<ClipboardCall>(65_536);
    let mut adapter = Win32kAdapter::new();
    let consumer = Consumer::spawn(&name, move |event| {
        if let Ok(Some(Win32kEvent::Clipboard(call))) = adapter.translate(event) {
            let _ = tx.try_send(call);
        }
    })
    .unwrap();

    let interactive_before = clipboard_sequence_number();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "canary::sequence_probe::probe_child", "--ignored", "--nocapture", "--test-threads", "1"])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let key = child_process_key(&child).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the probe child did not finish within 30 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    let interactive_after = clipboard_sequence_number();
    session.flush().unwrap();

    let mut calls = Vec::new();
    let collect_until = Instant::now() + Duration::from_secs(3);
    while let Some(left) = collect_until.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(call) if call.process() == key => calls.push(call),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let report = consumer.stop(Duration::from_secs(5));
    let stats = session.stop().unwrap();
    assert!(report.ended && !stats.any_loss());

    let text = String::from_utf8_lossy(&output.stdout);
    let steps: Vec<Vec<&str>> =
        text.lines().filter_map(|line| line.strip_prefix(LINE_PREFIX)).map(|line| line.split(' ').collect()).collect();
    println!("interactive clipboard sequence: before {interactive_before}, after {interactive_after}");
    for step in &steps {
        println!("step {step:?}");
    }
    let origin = calls.first().map_or(0, ClipboardCall::at);
    for call in &calls {
        let micros = call.at().saturating_sub(origin) / 10;
        match call {
            ClipboardCall::Read { owner, sequence, .. } => {
                let owner = match owner {
                    None => "none",
                    Some(owner) if *owner == key => "self",
                    Some(_) => "other",
                };
                println!("+{micros} us: read, owner {owner}, sequence {sequence}");
            }
            ClipboardCall::Set { .. } => println!("+{micros} us: set"),
            ClipboardCall::SetDenied { .. } => println!("+{micros} us: set denied"),
        }
    }
    assert!(!steps.is_empty(), "the child printed nothing: {text}");
    assert_eq!(
        interactive_before, interactive_after,
        "the interactive clipboard changed during the probe (another program?)"
    );

    // Replay through the normaliser. The child is alone on its window
    // station; its session is reported as unknown, so it is a group of its own.
    let mut normalizer = ClipboardNormalizer::new(EventClock::new(origin, 0));
    let mut out = Vec::new();
    for call in &calls {
        normalizer.push(call, &|_| None, &mut out);
    }
    normalizer.flush(&mut out);
    let mut by_class: BTreeMap<String, u64> = BTreeMap::new();
    let mut read_calls = 0u64;
    let mut hypotheses = Vec::new();
    for observation in &out {
        println!("record +{} us: {:?} {:?}", observation.at.mono_ns / 1_000, observation.evidence, observation.kind);
        match observation.kind {
            ObservationKind::ClipboardRead { calls, .. } => read_calls += u64::from(calls),
            ObservationKind::ClipboardWrite {
                class: ClipboardWriteClass::SuspectedRewrite, writer, rewrite, ..
            } => {
                hypotheses.push((writer, observation.evidence, observation.at.mono_ns, rewrite));
            }
            ObservationKind::ClipboardWrite { class, calls, rewrite, .. } => {
                assert_eq!(rewrite, None, "only a suspected rewrite carries a basis: {observation:?}");
                *by_class.entry(format!("{class:?}")).or_default() += u64::from(calls);
            }
            ref other => panic!("not a clipboard record: {other:?}"),
        }
    }
    let raw_reads = calls.iter().filter(|call| matches!(call, ClipboardCall::Read { .. })).count() as u64;
    let raw_sets = calls.iter().filter(|call| matches!(call, ClipboardCall::Set { .. })).count() as u64;
    println!("normalised: {read_calls} read calls, write calls by class {by_class:?}, hypotheses {hypotheses:?}");
    assert_eq!(read_calls, raw_reads, "every read is counted once");
    assert_eq!(by_class.values().sum::<u64>(), raw_sets, "every SetClipboardData call is counted once");
    // Two conversions (read-converted, read-then-rewrite), no other process: no rendering, no denial.
    assert_eq!(by_class.get("SynthesizedByRead"), Some(&2));
    assert_eq!(by_class.get("Render"), None);
    assert_eq!(by_class.get("Denied"), None);
    // The rewrite is suspected once, at the time of its call, when the next read sees the change.
    assert_eq!(hypotheses.len(), 1, "{hypotheses:?}");
    assert_eq!((hypotheses[0].0, hypotheses[0].1), (key, Evidence::Hypothesis));
    // Its basis: the child's own read in the rewrite step saw the number before the step,
    // and its next read (the step after) the number the rewrite left.
    let before_of = |label: &str| {
        steps
            .iter()
            .find(|step| step.first() == Some(&label))
            .and_then(|step| step.get(1))
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("step {label} missing in the child's output"))
    };
    let expected = RewriteBasis {
        judged_by: key,
        sequence_before: before_of("read-then-rewrite"),
        sequence_after: before_of("read-after-rewrite"),
    };
    println!("rewrite basis: {:?}", hypotheses[0].3);
    assert_eq!(hypotheses[0].3, Some(expected));
}
