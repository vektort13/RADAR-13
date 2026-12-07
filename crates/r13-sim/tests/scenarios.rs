//! End-to-end tests: run the built `r13-sim` binary and check, from the
//! outside, that it did what it reports and nothing else.
//!
//! These tests make the real calls of the scenarios on the machine that runs
//! them. That is safe for the reasons the crate documentation gives: hooks
//! are no-ops held for at most 100 ms here, key states are discarded, and
//! every clipboard write happens on a private window station. The tests
//! themselves read one thing from the interactive session: the clipboard
//! *sequence number* (a counter, not content).
//!
//! What cannot be asserted unconditionally is said where it applies: a
//! scenario whose result depends on other programs (is some text on the
//! user's clipboard, is the lab hot key free) may deviate, and then the test
//! requires the deviation to be reported instead of requiring success.

use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use r13_sim::cli::SCENARIOS;
use r13_sim::names;
use r13_sim::protocol::{self, ChildMessage};
use r13_sim::report::{Report, Step};
use serde_json::Value;
use windows::Win32::Foundation::{CloseHandle, FILETIME, WAIT_TIMEOUT};
use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

/// FILETIME ticks (100 ns) between 1601-01-01 and 1970-01-01.
const FILETIME_UNIX_DIFF: u64 = 116_444_736_000_000_000;

/// The kernel stamps process times with a clock that may lag the precise
/// wall clock by one timer tick; comparisons across the two allow this much.
const CLOCK_TOLERANCE_MS: i64 = 50;

const CF_UNICODETEXT: u64 = 13;
const CF_LOCALE: u64 = 16;

/// Clipboard calls that must never happen before the process is on a private station.
const CLIPBOARD_CONTENT_APIS: [&str; 6] =
    ["OpenClipboard", "EmptyClipboard", "SetClipboardData", "GetClipboardData", "CloseClipboard", "GetClipboardOwner"];

/// Scenarios share machine-wide things (one hot key and, without
/// administrator rights, one window station per logon session), so the
/// tests that run them take turns.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn unix_ms_now() -> i64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).expect("the clock is after 1970");
    i64::try_from(since_epoch.as_millis()).expect("milliseconds fit i64")
}

fn filetime_to_unix_ms(filetime: u64) -> i64 {
    i64::try_from(filetime.saturating_sub(FILETIME_UNIX_DIFF) / 10_000).expect("milliseconds fit i64")
}

/// The clipboard sequence number of the station the tests run on: a counter
/// of changes, 0 when the station grants no clipboard access.
fn interactive_sequence_number() -> u32 {
    // SAFETY: the function takes no arguments and has no preconditions.
    unsafe { GetClipboardSequenceNumber() }
}

/// One finished run of the binary.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    wall: Duration,
    /// Wall clock just before the process was started and just after it ended.
    between_ms: (i64, i64),
}

fn sim(args: &[&str]) -> Run {
    let before_ms = unix_ms_now();
    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_r13-sim"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("r13-sim must start");
    let wall = started.elapsed();
    Run {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout).expect("stdout is UTF-8"),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        wall,
        between_ms: (before_ms, unix_ms_now()),
    }
}

/// Parses the single report line and checks everything that holds for every
/// report: the exact set of keys, the step shape, and the cross-field rules.
fn report_of(run: &Run) -> Report {
    assert!(run.stdout.ends_with('\n'), "the report line is terminated: {:?}", run.stdout);
    assert_eq!(run.stdout.lines().count(), 1, "exactly one line on stdout: {:?}", run.stdout);
    let value: Value = serde_json::from_str(run.stdout.trim_end()).expect("stdout is one JSON value");
    let object = value.as_object().expect("the report is a JSON object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "children",
            "finished_utc_ms",
            "interactive_clipboard_unchanged",
            "notes",
            "pid",
            "process_created_filetime",
            "scenario",
            "started_utc_ms",
            "steps"
        ]
    );
    for step in value["steps"].as_array().expect("steps is an array") {
        let step = step.as_object().expect("a step is an object");
        for required in ["pid", "api", "args", "ok", "last_error", "at_utc_ms"] {
            assert!(step.contains_key(required), "step without '{required}': {step:?}");
        }
        for key in step.keys() {
            assert!(
                ["pid", "api", "args", "ok", "last_error", "at_utc_ms", "result", "part"].contains(&key.as_str()),
                "unknown step key '{key}'"
            );
        }
        assert!(step["args"].is_object(), "args is always an object: {step:?}");
    }

    let report: Report = serde_json::from_value(value).expect("the documented report shape");
    assert!(report.started_utc_ms <= report.finished_utc_ms);
    for step in &report.steps {
        assert_eq!(step.last_error.is_none(), step.ok, "last_error is null exactly when ok is true: {step:?}");
        assert!(
            step.pid == report.pid || report.children.iter().any(|c| c.pid == step.pid),
            "every step belongs to the simulator or to a listed child: {step:?}"
        );
        assert!(
            (report.started_utc_ms..=report.finished_utc_ms).contains(&step.at_utc_ms),
            "a step lies inside the run: {step:?}"
        );
    }

    // The simulator names its own process instance truthfully: it was
    // created while the test waited for it, shortly before it started recording.
    assert_eq!(report.pid != 0, report.process_created_filetime != 0);
    let created_ms = filetime_to_unix_ms(report.process_created_filetime);
    assert!(
        created_ms >= run.between_ms.0 - CLOCK_TOLERANCE_MS,
        "created {created_ms}, test started it at {}",
        run.between_ms.0
    );
    assert!(created_ms <= report.started_utc_ms, "created {created_ms}, recording began {}", report.started_utc_ms);
    assert!(report.finished_utc_ms <= run.between_ms.1 + CLOCK_TOLERANCE_MS);

    // Children were created by it, during the run, and are gone afterwards.
    for child in &report.children {
        assert_ne!(child.pid, report.pid);
        assert!(child.process_created_filetime >= report.process_created_filetime, "{child:?}");
        assert!(filetime_to_unix_ms(child.process_created_filetime) <= report.finished_utc_ms, "{child:?}");
        assert!(!instance_is_running(child.pid, child.process_created_filetime), "child left behind: {child:?}");
    }
    report
}

/// Whether the process instance (PID plus creation time) is still running.
/// A reused PID has another creation time and does not count.
fn instance_is_running(pid: u32, created: u64) -> bool {
    // SAFETY: no pointers are passed; a PID that no longer exists makes the call fail.
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, pid) })
    else {
        return false;
    };
    let mut times = [FILETIME::default(); 4];
    let [creation, exit, kernel, user] = &mut times;
    // SAFETY: `process` is a live handle and the four out-pointers refer to
    // live, writable FILETIME values for the duration of the call.
    let have_times = unsafe { GetProcessTimes(process, creation, exit, kernel, user) }.is_ok();
    // SAFETY: `process` is a live handle; a zero timeout never blocks.
    let running = unsafe { WaitForSingleObject(process, 0) } == WAIT_TIMEOUT;
    // SAFETY: `process` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(process) };
    let same_instance =
        have_times && ((u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime)) == created;
    running && same_instance
}

fn steps_named<'a>(steps: &'a [Step], api: &str) -> Vec<&'a Step> {
    steps.iter().filter(|s| s.api == api).collect()
}

fn steps_of(report: &Report, pid: u32) -> Vec<Step> {
    report.steps.iter().filter(|s| s.pid == pid).cloned().collect()
}

fn apis(steps: &[Step]) -> Vec<&str> {
    steps.iter().map(|s| s.api.as_str()).collect()
}

/// Exit code 0, or exit code 1 with the deviation spelled out in a note.
/// For scenarios whose defining result depends on other programs.
fn assert_performed_or_explained(run: &Run, report: &Report) {
    match run.code {
        Some(0) => assert!(!report.notes.iter().any(|n| n.starts_with("DEVIATION:")), "{:?}", report.notes),
        Some(1) => assert!(
            report.notes.iter().any(|n| n.starts_with("DEVIATION:") || n.starts_with("STOPPED:")),
            "exit code 1 without an explanation: {:?}",
            report.notes
        ),
        other => panic!("unexpected exit code {other:?}: {report:#?}"),
    }
}

/// The report's verdict follows from the two readings it shows.
fn assert_sequence_verdict_is_consistent(report: &Report) {
    let reading = |when: &str| {
        report
            .steps
            .iter()
            .find(|s| s.pid == report.pid && s.api == "GetClipboardSequenceNumber" && s.args["when"] == when)
            .and_then(|s| s.result.as_ref())
            .and_then(|r| r["sequence"].as_u64())
            .unwrap_or_else(|| panic!("no '{when}' reading of the sequence number"))
    };
    let (before, after) = (reading("before"), reading("after"));
    let expected = if before == 0 || after == 0 { None } else { Some(before == after) };
    assert_eq!(report.interactive_clipboard_unchanged, expected);
    if expected == Some(false) {
        assert!(report.notes.iter().any(|n| n.contains("changed during the run")), "{:?}", report.notes);
    }
}

/// Runs an isolated clipboard scenario and checks the isolation from the
/// outside: if the test's own two readings of the interactive sequence
/// number are equal, nothing wrote to the interactive clipboard while the
/// scenario ran, and the report must say so.
fn sim_isolated(args: &[&str]) -> (Run, Report) {
    let before = interactive_sequence_number();
    let run = sim(args);
    let after = interactive_sequence_number();
    let report = report_of(&run);
    assert_sequence_verdict_is_consistent(&report);
    if before != 0 && before == after {
        assert_eq!(report.interactive_clipboard_unchanged, Some(true), "{report:#?}");
    }
    (run, report)
}

/// Every clipboard call of a child comes after it moved to a private window
/// station and desktop. Returns the station name.
fn assert_private_station_first(steps: &[Step]) -> String {
    let attached = steps
        .iter()
        .position(|s| s.api == "SetProcessWindowStation" && s.ok)
        .expect("the child must attach to a window station");
    let station = steps[attached].args["station"].as_str().expect("station name").to_string();
    assert!(names::is_private_station_name(&station), "'{station}' is not a private station");
    assert!(!names::is_interactive_station_name(&station));
    let on_desktop =
        steps.iter().position(|s| s.api == "SetThreadDesktop" && s.ok).expect("the child must switch desktop");
    assert!(names::is_private_desktop_name(steps[on_desktop].args["desktop"].as_str().expect("desktop name")));
    assert!(attached < on_desktop);
    for (index, step) in steps.iter().enumerate() {
        if CLIPBOARD_CONTENT_APIS.contains(&step.api.as_str()) {
            assert!(index > on_desktop, "{} before the private station was entered", step.api);
        }
    }
    station
}

/// A text read reports the verdict of the comparison and nothing else.
fn assert_read_matched(step: &Step) {
    assert!(step.ok, "{step:?}");
    assert_eq!(step.args["format"], CF_UNICODETEXT);
    assert_eq!(step.result, Some(serde_json::json!({"matches_constant": true})));
}

#[test]
fn help_lists_every_scenario_on_one_line() {
    for flag in ["--help", "-h"] {
        let run = sim(&[flag]);
        assert_eq!(run.code, Some(0));
        assert!(run.stderr.is_empty());
        for (name, about) in SCENARIOS {
            let lines: Vec<&str> = run.stdout.lines().filter(|l| l.split_whitespace().next() == Some(*name)).collect();
            assert_eq!(lines.len(), 1, "'{name}' must have exactly one line in --help");
            assert!(lines[0].ends_with(*about));
        }
    }
    // `--help` after a scenario name works too and runs nothing.
    let run = sim(&["kbd-hook", "--help"]);
    assert_eq!(run.code, Some(0));
    assert!(run.stdout.starts_with("r13-sim - "));
}

#[test]
fn usage_errors_perform_nothing_and_exit_2() {
    let cases: [&[&str]; 14] = [
        &[],
        &["no-such-scenario"],
        &["kbd-hook"],
        &["kbd-hook", "--type", "ll", "--hold-ms", "1001"],
        &["kbd-hook", "--type", "ll", "--hold-ms", "200", "--time-limit-ms", "200"],
        &["kbd-hook", "--type", "ll", "--type", "ll"],
        &["kbd-raw", "--hold-ms", "1001"],
        &["kbd-poll", "--calls", "500001"],
        &["short-lived", "--ms", "1001"],
        &["net-connect"],
        &["net-connect", "--port", "80", "--addr", "example.com"],
        &["clip-isolated"],
        &["clip-isolated", "--ops", "paste"],
        // A child role can never be pointed at the interactive window station.
        &["__clip-reader", "--station-name", "WinSta0", "--desktop-name", "Default"],
    ];
    for args in cases {
        let run = sim(args);
        assert_eq!(run.code, Some(2), "{args:?}");
        assert!(run.stdout.is_empty(), "{args:?} printed {:?}", run.stdout);
        assert!(run.stderr.starts_with("r13-sim: "), "{args:?}: {:?}", run.stderr);
    }
}

#[test]
fn failing_hook_calls_are_reported_with_their_error_codes() {
    for (mode, id_hook, code) in [("invalid-id", 99, 1426), ("global-only", 13, 1429)] {
        let run = sim(&["kbd-hook-fail", "--mode", mode]);
        let report = report_of(&run);
        assert_eq!(run.code, Some(0), "{report:#?}");
        assert_eq!(report.scenario, "kbd-hook-fail");
        assert_eq!(apis(&report.steps), ["SetWindowsHookExW"]);
        let step = &report.steps[0];
        assert!(!step.ok);
        assert_eq!(step.last_error, Some(code));
        assert_eq!(step.args["id_hook"], id_hook);
        assert_ne!(step.args["thread_id"], 0, "the failing call targets the simulator's own thread");
        assert_eq!(report.interactive_clipboard_unchanged, None);
        assert!(report.children.is_empty());
    }
}

#[test]
fn hooks_are_installed_held_and_removed_in_time() {
    let _turn = one_at_a_time();
    for (kind, id_hook, global) in
        [("ll", 13, true), ("mouse-ll", 14, true), ("keyboard", 2, false), ("getmessage", 3, false)]
    {
        let run = sim(&["kbd-hook", "--type", kind, "--hold-ms", "100"]);
        let report = report_of(&run);
        assert_eq!(run.code, Some(0), "{kind}: {report:#?}");
        assert_eq!(apis(&report.steps), ["SetWindowsHookExW", "UnhookWindowsHookEx"], "{kind}");
        let (install, remove) = (&report.steps[0], &report.steps[1]);
        assert!(install.ok && remove.ok, "{kind}");
        assert_eq!(install.args["id_hook"], id_hook);
        assert_eq!(install.args["thread_id"] == 0, global, "{kind}: only low-level hooks are system-wide");
        assert_eq!(install.args["procedure"], "no-op (CallNextHookEx only)");
        let held_ms = remove.result.as_ref().expect("held_ms")["held_ms"].as_u64().expect("a number");
        assert!((100..=1_000).contains(&held_ms), "{kind}: held {held_ms} ms");
        assert!(remove.at_utc_ms - install.at_utc_ms >= 100, "{kind}");
        // The process is gone (the test waited for it) well inside the hard
        // limit: hold + start-up, not the 5 s limit or the watchdog.
        assert!(run.wall >= Duration::from_millis(100), "{kind}");
        assert!(run.wall < Duration::from_secs(4), "{kind}: took {:?}", run.wall);
    }
}

#[test]
fn raw_input_is_registered_and_removed() {
    let _turn = one_at_a_time();
    for (args, flags) in
        [(&["kbd-raw", "--hold-ms", "50"][..], 0), (&["kbd-raw", "--sink", "--hold-ms", "50"][..], 0x100)]
    {
        let run = sim(args);
        let report = report_of(&run);
        assert_eq!(run.code, Some(0), "{report:#?}");
        assert_eq!(
            apis(&report.steps),
            ["CreateWindowExW", "RegisterRawInputDevices", "RegisterRawInputDevices", "DestroyWindow"]
        );
        assert!(report.steps.iter().all(|s| s.ok));
        assert_eq!(report.steps[0].args["kind"], "message-only");
        assert_eq!(report.steps[1].args["usage_page"], 1);
        assert_eq!(report.steps[1].args["usage"], 6);
        assert_eq!(report.steps[1].args["flags"], flags);
        assert_eq!(report.steps[2].args["flag_names"], "RIDEV_REMOVE");
    }
}

#[test]
fn polling_reports_counts_and_no_key_state() {
    for api in [("async", "GetAsyncKeyState"), ("keystate", "GetKeyState"), ("keyboardstate", "GetKeyboardState")] {
        let run = sim(&["kbd-poll", "--api", api.0, "--vk", "letters", "--calls", "52", "--interval-us", "0"]);
        let report = report_of(&run);
        assert_eq!(run.code, Some(0), "{report:#?}");
        assert_eq!(apis(&report.steps), [api.1]);
        let step = &report.steps[0];
        assert_eq!(step.args["calls_requested"], 52);
        assert_eq!(step.args["results"], "discarded");
        let result = step.result.as_ref().expect("result").as_object().expect("object");
        let keys: Vec<&str> = result.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["calls_failed", "calls_made", "elapsed_us", "last_call_utc_ms"],
            "nothing but counts and times"
        );
        assert_eq!(result["calls_made"], 52);
        assert_eq!(result["calls_failed"], 0);
    }
}

#[test]
fn hot_key_is_registered_and_unregistered() {
    let _turn = one_at_a_time();
    let run = sim(&["hotkey"]);
    let report = report_of(&run);
    // Another program may hold Ctrl+Alt+Shift+F24; then the deviation must be reported.
    assert_performed_or_explained(&run, &report);
    assert_eq!(report.steps[0].api, "RegisterHotKey");
    assert_eq!(report.steps[0].args["vk"], 0x87);
    if run.code == Some(0) {
        assert_eq!(apis(&report.steps), ["RegisterHotKey", "UnregisterHotKey"]);
        assert!(report.steps.iter().all(|s| s.ok));
    }
}

#[test]
fn interactive_clipboard_scenarios_touch_metadata_only() {
    let _turn = one_at_a_time();
    let allowed = [
        "GetClipboardSequenceNumber",
        "OpenClipboard",
        "CloseClipboard",
        "GetClipboardData",
        "RegisterClipboardFormatW",
        "IsClipboardFormatAvailable",
        "CountClipboardFormats",
        "CreateWindowExW",
        "AddClipboardFormatListener",
        "RemoveClipboardFormatListener",
        "DestroyWindow",
    ];
    for scenario in ["clip-read-locale", "clip-read-missing", "clip-probe-noread"] {
        let run = sim(&[scenario]);
        let report = report_of(&run);
        // Whether CF_LOCALE is present, and whether another program holds the
        // clipboard open at that instant, is not ours to decide.
        assert_performed_or_explained(&run, &report);
        assert_sequence_verdict_is_consistent(&report);
        assert!(report.children.is_empty(), "{scenario}: runs in the simulator process itself");
        for step in &report.steps {
            assert!(allowed.contains(&step.api.as_str()), "{scenario}: unexpected call {}", step.api);
            assert!(
                step.result
                    .as_ref()
                    .is_none_or(|r| r.as_object().is_some_and(|o| o.keys().all(|k| k == "sequence" || k == "format")))
            );
        }
        // The only formats ever requested there: CF_LOCALE, or the registered
        // (0xC000..) format nobody writes - and that one must come back empty.
        for read in steps_named(&report.steps, "GetClipboardData") {
            let format = read.args["format"].as_u64().expect("format id");
            if format == CF_LOCALE {
                assert_eq!(scenario, "clip-read-locale");
            } else {
                assert!(format >= 0xC000, "{scenario}: format {format} requested on the interactive station");
                assert_eq!(read.args["format_name"], r13_sim::limits::ABSENT_FORMAT_NAME);
                assert!(!read.ok || report.notes.iter().any(|n| n.starts_with("DEVIATION:")));
            }
            assert!(read.result.is_none(), "a handle is never looked into");
        }
    }
}

#[test]
fn isolated_clipboard_work_happens_in_a_child_on_a_private_station() {
    let _turn = one_at_a_time();
    let (run, report) = sim_isolated(&[
        "clip-isolated",
        "--ops",
        "empty,write-text,read-text,read-twice,write-delayed,read-text,read-missing",
    ]);
    assert_eq!(run.code, Some(0), "{report:#?}");
    assert_eq!(report.children.len(), 1);
    let child = &report.children[0];
    assert_eq!(child.role, "clip-isolated");

    // The simulator itself only counts, starts the child and waits for it.
    assert_eq!(
        apis(&steps_of(&report, report.pid)),
        ["GetClipboardSequenceNumber", "CreateProcessW", "WaitForSingleObject", "GetClipboardSequenceNumber"]
    );
    let own_steps = steps_of(&report, report.pid);
    let spawned = own_steps[1].result.as_ref().expect("result");
    assert_eq!(spawned["pid"], child.pid);
    assert_eq!(spawned["process_created_filetime"], child.process_created_filetime);

    let steps = steps_of(&report, child.pid);
    assert_private_station_first(&steps);
    assert_eq!(steps_named(&steps, "EmptyClipboard").len(), 3, "empty, write-text, write-delayed");
    let writes = steps_named(&steps, "SetClipboardData");
    assert_eq!(writes.len(), 3, "write-text, write-delayed, and the delayed rendering");
    assert!(writes.iter().all(|s| s.ok && s.args["format"] == CF_UNICODETEXT));
    assert_eq!(writes.iter().filter(|s| s.args["in"] == "WM_RENDERFORMAT handler").count(), 1);

    let reads = steps_named(&steps, "GetClipboardData");
    assert_eq!(reads.len(), 5);
    for read in &reads[..4] {
        assert_read_matched(read);
    }
    // The delayed text was rendered by the read that follows write-delayed.
    let rendered = steps.iter().position(|s| s.args["in"] == "WM_RENDERFORMAT handler").expect("render step");
    assert_eq!(steps[rendered - 1].api, "GetClipboardData");
    // read-missing: the format nobody writes comes back empty.
    assert!(!reads[4].ok);
    assert_eq!(reads[4].args["format_name"], r13_sim::limits::ABSENT_FORMAT_NAME);
    assert!(reads[4].result.is_none());
}

#[test]
fn a_read_on_a_fresh_private_station_finds_nothing() {
    let _turn = one_at_a_time();
    let (run, report) = sim_isolated(&["clip-isolated", "--ops", "read-text"]);
    assert_eq!(run.code, Some(0), "{report:#?}");
    let steps = steps_of(&report, report.children[0].pid);
    assert_private_station_first(&steps);
    let reads = steps_named(&steps, "GetClipboardData");
    assert_eq!(reads.len(), 1);
    assert!(!reads[0].ok, "nothing was written on this station: the read must fail");
    assert!(reads[0].result.is_none());
    assert!(steps_named(&steps, "SetClipboardData").is_empty());
}

#[test]
fn relay_reader_sees_the_owner_until_the_owner_exits() {
    let _turn = one_at_a_time();
    for owner_exits in [false, true] {
        let args: &[&str] = if owner_exits { &["clip-relay", "--owner-exits"] } else { &["clip-relay"] };
        let (run, report) = sim_isolated(args);
        assert_eq!(run.code, Some(0), "{report:#?}");
        let roles: Vec<&str> = report.children.iter().map(|c| c.role.as_str()).collect();
        assert_eq!(roles, ["clip-owner", "clip-reader"]);
        let (owner, reader) = (&report.children[0], &report.children[1]);
        assert_ne!(owner.pid, reader.pid);

        let owner_steps = steps_of(&report, owner.pid);
        let station = assert_private_station_first(&owner_steps);
        assert_eq!(steps_named(&owner_steps, "SetClipboardData").len(), 1);
        assert!(steps_named(&owner_steps, "GetClipboardData").is_empty(), "the owner only writes");

        let reader_steps = steps_of(&report, reader.pid);
        assert_eq!(assert_private_station_first(&reader_steps), station, "both children share one private station");
        assert_eq!(steps_named(&reader_steps, "OpenWindowStationW")[0].args["name"], station.as_str());
        assert!(steps_named(&reader_steps, "SetClipboardData").is_empty(), "the reader only reads");
        assert!(steps_named(&reader_steps, "EmptyClipboard").is_empty());
        let read = steps_named(&reader_steps, "GetClipboardData");
        assert_eq!(read.len(), 1);
        assert_read_matched(read[0]);

        let owner_seen =
            &steps_named(&reader_steps, "GetClipboardOwner")[0].result.as_ref().expect("result")["owner_pid"];
        if owner_exits {
            // The owner process had ended before the read: Windows names no
            // owner, and the kernel's exit time is not later than the read.
            assert!(owner_seen.is_null(), "{owner_seen}");
            let owner_exit = steps_of(&report, report.pid)
                .iter()
                .find(|s| s.api == "WaitForSingleObject" && s.args["pid"] == owner.pid)
                .and_then(|s| s.result.as_ref().and_then(|r| r["exit_filetime"].as_u64()))
                .expect("the owner's exit time");
            assert!(filetime_to_unix_ms(owner_exit) <= read[0].at_utc_ms);
        } else {
            assert_eq!(owner_seen, owner.pid, "the reader saw the owner's window as clipboard owner");
        }
    }
}

#[test]
fn relay_reader_ansi_also_requests_cf_text_on_the_private_station() {
    let _turn = one_at_a_time();
    let (run, report) = sim_isolated(&["clip-relay", "--reader-ansi"]);
    assert_eq!(run.code, Some(0), "{report:#?}");
    let reader = &report.children[1];
    assert_eq!(reader.role, "clip-reader");
    let reader_steps = steps_of(&report, reader.pid);
    assert_private_station_first(&reader_steps);
    let reads = steps_named(&reader_steps, "GetClipboardData");
    assert_eq!(reads.len(), 2);
    assert_read_matched(reads[0]);
    assert_eq!(reads[1].args["format"], 1, "the second read asks for CF_TEXT");
    assert!(reads[1].ok, "Windows synthesizes CF_TEXT from the text: {:?}", reads[1]);
    assert!(reads[1].result.is_none(), "handle only: nothing of the data is recorded");
    assert!(steps_named(&reader_steps, "SetClipboardData").is_empty(), "the reader makes no write call");
}

#[test]
fn relay_owner_delayed_renders_for_the_reader() {
    let _turn = one_at_a_time();
    let (run, report) = sim_isolated(&["clip-relay", "--owner-delayed"]);
    assert_eq!(run.code, Some(0), "{report:#?}");
    let (owner, reader) = (&report.children[0], &report.children[1]);
    let owner_steps = steps_of(&report, owner.pid);
    let writes = steps_named(&owner_steps, "SetClipboardData");
    assert_eq!(writes.len(), 2, "the announcement and the render");
    assert_eq!(writes[0].args["data"], "null (delayed rendering)");
    assert_eq!(writes[1].args["in"], "WM_RENDERFORMAT handler");
    let reader_steps = steps_of(&report, reader.pid);
    let read = steps_named(&reader_steps, "GetClipboardData");
    assert_eq!(read.len(), 1);
    assert_read_matched(read[0]);
    assert!(writes[1].at_utc_ms >= read[0].at_utc_ms, "rendered during the reader's call");
    let owner_seen = &steps_named(&reader_steps, "GetClipboardOwner")[0].result.as_ref().expect("result")["owner_pid"];
    assert_eq!(owner_seen, owner.pid);
}

#[test]
fn short_lived_child_is_identified_by_pid_and_creation_time() {
    let run = sim(&["short-lived", "--ms", "50"]);
    let report = report_of(&run);
    assert_eq!(run.code, Some(0), "{report:#?}");
    assert_eq!(apis(&report.steps), ["CreateProcessW", "WaitForSingleObject"]);
    assert_eq!(report.children.len(), 1);
    let child = &report.children[0];
    assert_eq!(child.role, "short-lived");
    assert_ne!(child.process_created_filetime, 0);

    let spawned = report.steps[0].result.as_ref().expect("result");
    assert_eq!(spawned["pid"], child.pid);
    assert_eq!(spawned["process_created_filetime"], child.process_created_filetime);
    // Created while the test was waiting for the simulator - not at some other time.
    let created_ms = filetime_to_unix_ms(child.process_created_filetime);
    assert!((run.between_ms.0 - CLOCK_TOLERANCE_MS..=run.between_ms.1 + CLOCK_TOLERANCE_MS).contains(&created_ms));

    let waited = report.steps[1].result.as_ref().expect("result");
    assert_eq!(waited["exit_code"], 0);
    let exit = waited["exit_filetime"].as_u64().expect("exit time");
    assert!(exit > child.process_created_filetime);
    let lifetime_us = waited["lifetime_us"].as_u64().expect("lifetime");
    assert_eq!(lifetime_us, (exit - child.process_created_filetime) / 10);
    // It slept 50 ms; the kernel's two stamps may each be one timer tick coarse.
    assert!((30_000..5_000_000).contains(&lifetime_us), "{lifetime_us} us");
}

#[test]
fn net_connect_reaches_a_local_listener_and_sends_nothing() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local listener");
    let port = listener.local_addr().expect("address").port().to_string();
    let run = sim(&["net-connect", "--port", &port, "--timeout-ms", "2000"]);
    let report = report_of(&run);
    assert_eq!(run.code, Some(0), "{report:#?}");
    assert_eq!(apis(&report.steps), ["connect"]);
    let step = &report.steps[0];
    assert!(step.ok, "{step:?}");
    assert_eq!(step.args["address"], "127.0.0.1");
    assert_eq!(step.args["data_sent"], false);
    // The listener saw exactly that connection, and no byte came over it.
    let (mut peer, from) = listener.accept().expect("the connection the report claims");
    assert_eq!(step.result.as_ref().expect("result")["local_port"], from.port());
    let mut buffer = [0u8; 16];
    assert_eq!(peer.read(&mut buffer).expect("read"), 0, "end of stream without data");
}

#[test]
fn net_connect_to_a_closed_port_is_a_failed_step_not_a_failed_run() {
    // Bind and drop: free a moment ago, and nobody listens on it now.
    let port =
        TcpListener::bind("127.0.0.1:0").expect("a local listener").local_addr().expect("address").port().to_string();
    let run = sim(&["net-connect", "--port", &port, "--timeout-ms", "500"]);
    let report = report_of(&run);
    assert_eq!(run.code, Some(0), "the attempt was made, which is what was asked: {report:#?}");
    let step = &report.steps[0];
    assert!(!step.ok);
    // Refused at once or, behind some local firewalls, silently dropped.
    assert!(matches!(step.last_error, Some(10_061) | Some(10_060)), "{step:?}");
    assert!(step.result.as_ref().expect("result").get("local_port").is_none());
}

#[test]
fn time_limit_ends_the_run_with_exit_code_3_and_no_child_left() {
    let _turn = one_at_a_time();
    // 401 ms is the smallest limit the parser accepts for a scenario with
    // children. The second child of the relay can then never be started
    // (less than 400 ms are left), whatever the speed of the machine.
    let run = sim(&["clip-relay", "--time-limit-ms", "401"]);
    let report = report_of(&run); // also checks that no listed child is still running
    assert_eq!(run.code, Some(3), "{report:#?}");
    assert!(report.notes.iter().any(|n| n.starts_with("STOPPED: the time limit of 401 ms")), "{:?}", report.notes);
    assert!(report.children.len() <= 1);
    assert!(!report.children.iter().any(|c| c.role == "clip-reader"));
    assert!(run.wall < Duration::from_secs(4), "ended by the cooperative path, not by the watchdog");
}

#[test]
fn child_roles_started_by_hand_stay_on_a_private_station() {
    let _turn = one_at_a_time();
    // No parent supervises this child. It must still move to a private
    // station before its first clipboard call; the step order proves it.
    let run = sim(&["__clip-isolated", "--ops", "write-text,read-text"]);
    assert_eq!(run.code, Some(0), "{:?}", run.stdout);
    assert_eq!(run.stdout.lines().count(), 1);
    match protocol::decode(run.stdout.trim_end().as_bytes()).expect("a protocol line") {
        ChildMessage::Report { outcome, steps, notes } => {
            assert_eq!(outcome, 0, "{notes:?}");
            assert_private_station_first(&steps);
            assert_eq!(steps_named(&steps, "SetClipboardData").len(), 1);
            assert_read_matched(steps_named(&steps, "GetClipboardData")[0]);
        }
        other => panic!("{other:?}"),
    }

    let run = sim(&["__sleep", "--ms", "0"]);
    assert_eq!(run.code, Some(0));
    assert!(matches!(
        protocol::decode(run.stdout.trim_end().as_bytes()),
        Ok(ChildMessage::Report { outcome: 0, steps, .. }) if steps.is_empty()
    ));
}

#[test]
fn verbose_progress_goes_to_stderr_only() {
    let quiet = sim(&["kbd-hook-fail"]);
    assert!(quiet.stderr.is_empty());
    let run = sim(&["kbd-hook-fail", "--verbose"]);
    let report = report_of(&run);
    assert_eq!(run.code, Some(0));
    assert_eq!(report.steps.len(), 1);
    assert!(run.stderr.contains("SetWindowsHookExW"), "{:?}", run.stderr);
    assert!(run.stderr.lines().all(|l| l.starts_with("[r13-sim ")), "{:?}", run.stderr);
}

#[test]
fn convenience_runs_label_every_step_with_its_part() {
    let _turn = one_at_a_time();

    let run = sim(&["all-keyboard"]);
    let report = report_of(&run);
    assert_performed_or_explained(&run, &report); // the hot key may be taken
    let mut parts: Vec<&str> = report.steps.iter().map(|s| s.part.as_deref().expect("every step has a part")).collect();
    parts.dedup();
    assert_eq!(
        parts,
        [
            "kbd-hook ll",
            "kbd-hook keyboard",
            "kbd-hook getmessage",
            "kbd-hook mouse-ll",
            "kbd-hook-fail invalid-id",
            "kbd-hook-fail global-only",
            "kbd-raw",
            "kbd-raw sink",
            "kbd-poll async",
            "kbd-poll keystate",
            "kbd-poll keyboardstate",
            "hotkey"
        ]
    );
    assert!(report.children.is_empty());
    assert_eq!(report.interactive_clipboard_unchanged, None);
    // Every hook that was installed was removed again.
    let installed = steps_named(&report.steps, "SetWindowsHookExW").iter().filter(|s| s.ok).count();
    assert_eq!(installed, 4);
    assert_eq!(steps_named(&report.steps, "UnhookWindowsHookEx").iter().filter(|s| s.ok).count(), installed);

    let before = interactive_sequence_number();
    let run = sim(&["all-clipboard"]);
    let after = interactive_sequence_number();
    let report = report_of(&run);
    assert_performed_or_explained(&run, &report); // clip-read-locale needs text on the user's clipboard
    let mut parts: Vec<&str> = report.steps.iter().map(|s| s.part.as_deref().expect("every step has a part")).collect();
    parts.dedup();
    assert_eq!(
        parts,
        [
            "clip-read-locale",
            "clip-read-missing",
            "clip-probe-noread",
            "clip-isolated",
            "clip-relay",
            "clip-relay owner-exits"
        ]
    );
    let roles: Vec<&str> = report.children.iter().map(|c| c.role.as_str()).collect();
    assert_eq!(roles, ["clip-isolated", "clip-owner", "clip-reader", "clip-owner", "clip-reader"]);
    // No write or empty call was made by the simulator process itself.
    for step in steps_of(&report, report.pid) {
        assert!(!["EmptyClipboard", "SetClipboardData"].contains(&step.api.as_str()), "{step:?}");
    }
    for child in &report.children {
        assert_private_station_first(&steps_of(&report, child.pid));
    }
    if before != 0 && before == after {
        assert_eq!(report.interactive_clipboard_unchanged, Some(true));
    }
}
