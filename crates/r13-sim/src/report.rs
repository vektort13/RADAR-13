//! The report a scenario prints, and the bounded recorder that builds it.
//!
//! # Shape
//!
//! Exactly one JSON object per run:
//!
//! ```json
//! { "scenario": "kbd-hook", "pid": 1234, "process_created_filetime": 134000000000000000,
//!   "started_utc_ms": 1796515200000, "finished_utc_ms": 1796515200250,
//!   "steps": [ { "pid": 1234, "api": "SetWindowsHookExW", "args": { "id_hook": 13 },
//!                "ok": true, "last_error": null, "at_utc_ms": 1796515200010 } ],
//!   "children": [ { "pid": 5678, "process_created_filetime": 134000000000001000, "role": "clip-owner" } ],
//!   "interactive_clipboard_unchanged": null, "notes": [] }
//! ```
//!
//! # Meaning of the fields
//!
//! * `pid` + `process_created_filetime` identify the process *instance*
//!   (FILETIME: 100 ns ticks since 1601-01-01 UTC). `0` means the creation
//!   time could not be read; a note says so.
//! * A step is one API call (or, for `kbd-poll`, one series of identical
//!   calls). `at_utc_ms` is the wall clock taken immediately *before* the
//!   call. `ok` is the call's own success indication. `last_error` is `null`
//!   when `ok` is true; otherwise it is the calling thread's last-error code
//!   captured right after the call (0 when the function failed without
//!   setting one; for `connect` it is the socket error code).
//! * `step.pid` is the process that made the call: the reporting process or
//!   one of `children`. A parent never trusts a child's own claim here; it
//!   stamps the PID it holds a process handle for.
//! * `step.result` (optional) holds non-sensitive outputs of the call, such
//!   as a clipboard sequence number or a child's exit code. `step.part`
//!   (optional) names the sub-scenario in `all-*` runs.
//! * Steps of one PID appear in call order. Steps of different PIDs are
//!   grouped by the moment the child's report reached the parent, not merged
//!   by time; sort by `at_utc_ms` if a global order is needed (millisecond
//!   resolution, wall clock).
//! * `interactive_clipboard_unchanged`: `null` when the scenario does not
//!   concern the clipboard; otherwise whether `GetClipboardSequenceNumber` of
//!   the station the parent runs on was the same before and after. `false`
//!   is reported, never repaired.
//!
//! # What is never in a report
//!
//! Clipboard content, key states, keystrokes, window titles, pixels. The
//! return values of `IsClipboardFormatAvailable` and `CountClipboardFormats`
//! are discarded as well: they describe the user's clipboard.
//!
//! # Bounds
//!
//! At most [`limits::MAX_STEPS`] steps, [`limits::MAX_NOTES`] notes of
//! [`limits::MAX_NOTE_CHARS`] characters and [`limits::MAX_CHILDREN`]
//! children are stored. What does not fit is counted, and the count is
//! stated in a final note, so a truncated report never looks complete.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::limits;

/// A source of wall-clock time. Injected so that tests are deterministic.
pub trait Clock: Send + Sync {
    /// Milliseconds since the Unix epoch, UTC.
    fn now_utc_ms(&self) -> i64;
}

/// One API call the simulator made. See the module documentation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Step {
    /// The process that made the call.
    pub pid: u32,
    /// Name of the function, exactly as in the Windows SDK (`connect` for the TCP attempt).
    pub api: String,
    /// Non-sensitive arguments, always a JSON object.
    pub args: Value,
    /// Non-sensitive outputs, when the call has any worth recording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// The call's own success indication.
    pub ok: bool,
    /// Last-error code when `ok` is false, otherwise `None`.
    pub last_error: Option<u32>,
    /// Wall clock immediately before the call, Unix milliseconds.
    pub at_utc_ms: i64,
    /// Sub-scenario label in `all-*` runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<String>,
}

/// A process the scenario started.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildProcess {
    /// Process id.
    pub pid: u32,
    /// Creation time read from the process handle while the parent held it
    /// (FILETIME), so it belongs to exactly this instance. `0` if unreadable.
    pub process_created_filetime: u64,
    /// What the child did: `clip-isolated`, `clip-owner`, `clip-reader` or `short-lived`.
    pub role: String,
}

/// The complete output of one scenario. See the module documentation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Scenario name as given on the command line.
    pub scenario: String,
    /// Process id of the simulator.
    pub pid: u32,
    /// Creation time of the simulator process (FILETIME), `0` if unreadable.
    pub process_created_filetime: u64,
    /// Wall clock when the recorder was created, Unix milliseconds.
    pub started_utc_ms: i64,
    /// Wall clock when the report was produced, Unix milliseconds.
    pub finished_utc_ms: i64,
    /// The calls made, see [`Step`].
    pub steps: Vec<Step>,
    /// The processes started, see [`ChildProcess`].
    pub children: Vec<ChildProcess>,
    /// See the module documentation.
    pub interactive_clipboard_unchanged: Option<bool>,
    /// Human-readable remarks: deviations, truncation, environment facts.
    pub notes: Vec<String>,
}

/// How a run ended; maps one-to-one to the process exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Every step had the outcome the scenario is defined by. Exit code 0.
    Performed,
    /// The scenario ran, but some step did not have the defining outcome
    /// (for example the hook could not be installed). Exit code 1.
    Deviated,
    /// The command line was refused; nothing ran. Exit code 2.
    Usage,
    /// The time limit was exceeded; the run was cut short and cleaned up. Exit code 3.
    TimeLimit,
    /// The simulator itself failed (child process, protocol, output). Exit code 4.
    Internal,
}

impl Outcome {
    /// The process exit code.
    pub const fn exit_code(self) -> u8 {
        match self {
            Outcome::Performed => 0,
            Outcome::Deviated => 1,
            Outcome::Usage => 2,
            Outcome::TimeLimit => 3,
            Outcome::Internal => 4,
        }
    }

    /// The inverse of [`Outcome::exit_code`]; `None` for any other code
    /// (a crash, a kill, a foreign program).
    pub const fn from_exit_code(code: u32) -> Option<Self> {
        Some(match code {
            0 => Outcome::Performed,
            1 => Outcome::Deviated,
            2 => Outcome::Usage,
            3 => Outcome::TimeLimit,
            4 => Outcome::Internal,
            _ => return None,
        })
    }

    /// The more severe of two outcomes, in the order
    /// `Performed < Deviated < Internal < TimeLimit`. `Usage` never combines.
    pub const fn worst(self, other: Outcome) -> Outcome {
        const fn rank(o: Outcome) -> u8 {
            match o {
                Outcome::Performed => 0,
                Outcome::Deviated => 1,
                Outcome::Usage => 2,
                Outcome::Internal => 3,
                Outcome::TimeLimit => 4,
            }
        }
        if rank(other) > rank(self) { other } else { self }
    }
}

struct Inner {
    steps: Vec<Step>,
    dropped_steps: u64,
    children: Vec<ChildProcess>,
    dropped_children: u64,
    notes: Vec<String>,
    dropped_notes: u64,
    deviated: bool,
    part: Option<String>,
    interactive_clipboard_unchanged: Option<bool>,
}

/// Collects steps, children and notes of one run, with hard caps.
///
/// Thread-safe: the scenario thread records, the watchdog thread may take a
/// snapshot at any moment. The internal lock is never held while an API call
/// runs, so a call that hangs cannot block the watchdog.
pub struct Recorder {
    scenario: String,
    pid: u32,
    process_created_filetime: u64,
    started_utc_ms: i64,
    clock: Box<dyn Clock>,
    verbose: bool,
    inner: Mutex<Inner>,
}

impl fmt::Debug for Recorder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recorder").field("scenario", &self.scenario).field("pid", &self.pid).finish_non_exhaustive()
    }
}

fn cut_note(text: &str) -> String {
    if text.chars().count() <= limits::MAX_NOTE_CHARS {
        text.to_string()
    } else {
        let mut cut: String = text.chars().take(limits::MAX_NOTE_CHARS.saturating_sub(3)).collect();
        cut.push_str("...");
        cut
    }
}

fn as_object(args: Value) -> Value {
    match args {
        Value::Object(_) => args,
        Value::Null => Value::Object(Map::new()),
        other => {
            let mut map = Map::new();
            map.insert("value".to_string(), other);
            Value::Object(map)
        }
    }
}

impl Recorder {
    /// Starts a recording. `started_utc_ms` of the report is taken from `clock` now.
    pub fn new(scenario: &str, pid: u32, process_created_filetime: u64, clock: Box<dyn Clock>, verbose: bool) -> Self {
        let started_utc_ms = clock.now_utc_ms();
        Self {
            scenario: scenario.to_string(),
            pid,
            process_created_filetime,
            started_utc_ms,
            clock,
            verbose,
            inner: Mutex::new(Inner {
                steps: Vec::new(),
                dropped_steps: 0,
                children: Vec::new(),
                dropped_children: 0,
                notes: Vec::new(),
                dropped_notes: 0,
                deviated: false,
                part: None,
                interactive_clipboard_unchanged: None,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A poisoned lock only means another thread panicked while holding
        // it; the data is plain values and stays usable.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn say(&self, text: &str) {
        if self.verbose {
            use std::io::Write;
            // Progress is best effort: a closed stderr must not fail the run.
            let _ = writeln!(std::io::stderr().lock(), "[r13-sim {}] {}", self.pid, text);
        }
    }

    /// Process id this recorder stamps on its own steps.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Creation time of the recording process (FILETIME), `0` if unknown.
    pub fn process_created_filetime(&self) -> u64 {
        self.process_created_filetime
    }

    /// Current wall clock from the injected clock.
    pub fn now_utc_ms(&self) -> i64 {
        self.clock.now_utc_ms()
    }

    /// Records one step made by this process.
    ///
    /// `last_error` is stored only when `ok` is false (and then defaults to 0).
    /// `args` that is not a JSON object is wrapped into one. Beyond
    /// [`limits::MAX_STEPS`] the step is counted but not stored.
    pub fn step(
        &self,
        at_utc_ms: i64,
        api: &str,
        args: Value,
        ok: bool,
        last_error: Option<u32>,
        result: Option<Value>,
    ) {
        let last_error = if ok { None } else { Some(last_error.unwrap_or(0)) };
        if self.verbose {
            let outcome = match last_error {
                None => "ok".to_string(),
                Some(code) => format!("FAILED last_error={code}"),
            };
            self.say(&format!("{api} {outcome} args={args}"));
        }
        let mut inner = self.lock();
        if inner.steps.len() >= limits::MAX_STEPS {
            inner.dropped_steps += 1;
            return;
        }
        let part = inner.part.clone();
        inner.steps.push(Step {
            pid: self.pid,
            api: api.to_string(),
            args: as_object(args),
            result,
            ok,
            last_error,
            at_utc_ms,
            part,
        });
    }

    /// Runs `call`, timing it from just before, and records it as a step.
    /// `Err(code)` is recorded as a failed step with that last-error code.
    pub fn call<T>(&self, api: &str, args: Value, call: impl FnOnce() -> Result<T, u32>) -> Result<T, u32> {
        self.call_with(api, args, call, |_| None)
    }

    /// As [`Recorder::call`]; on success `describe` turns the value into the step's `result`.
    pub fn call_with<T>(
        &self,
        api: &str,
        args: Value,
        call: impl FnOnce() -> Result<T, u32>,
        describe: impl FnOnce(&T) -> Option<Value>,
    ) -> Result<T, u32> {
        let at = self.now_utc_ms();
        let outcome = call();
        match &outcome {
            Ok(value) => self.step(at, api, args, true, None, describe(value)),
            Err(code) => self.step(at, api, args, false, Some(*code), None),
        }
        outcome
    }

    /// Adds a note. Long notes are cut; beyond [`limits::MAX_NOTES`] notes are counted only.
    pub fn note(&self, text: impl AsRef<str>) {
        let text = cut_note(text.as_ref());
        self.say(&format!("note: {text}"));
        let mut inner = self.lock();
        if inner.notes.len() >= limits::MAX_NOTES {
            inner.dropped_notes += 1;
        } else {
            inner.notes.push(text);
        }
    }

    /// Adds a note and marks the run as deviated: some step did not have the
    /// outcome the scenario is defined by.
    pub fn deviation(&self, text: impl AsRef<str>) {
        self.lock().deviated = true;
        self.note(format!("DEVIATION: {}", text.as_ref()));
    }

    /// Whether [`Recorder::deviation`] was ever called.
    pub fn deviated(&self) -> bool {
        self.lock().deviated
    }

    /// Sets (or clears) the label stamped on subsequent steps as `part`.
    pub fn set_part(&self, part: Option<&str>) {
        self.lock().part = part.map(str::to_string);
    }

    /// Registers a started process. Beyond [`limits::MAX_CHILDREN`] it is counted only.
    pub fn add_child(&self, child: ChildProcess) {
        let mut inner = self.lock();
        if inner.children.len() >= limits::MAX_CHILDREN {
            inner.dropped_children += 1;
        } else {
            inner.children.push(child);
        }
    }

    /// Appends steps reported by a child process.
    ///
    /// Every step gets `pid` (the PID the parent holds a handle for, whatever
    /// the child wrote) and the current part label; non-object `args` are
    /// wrapped; the step cap applies.
    pub fn absorb_steps(&self, pid: u32, steps: Vec<Step>) {
        let mut inner = self.lock();
        for mut step in steps {
            if inner.steps.len() >= limits::MAX_STEPS {
                inner.dropped_steps += 1;
                continue;
            }
            step.pid = pid;
            step.part = inner.part.clone();
            step.args = as_object(step.args);
            if step.ok {
                step.last_error = None;
            } else if step.last_error.is_none() {
                step.last_error = Some(0);
            }
            inner.steps.push(step);
        }
    }

    /// Combines a before/after comparison of the interactive clipboard
    /// sequence number into the report field: `None` leaves it untouched,
    /// and once any comparison said "changed" the field stays `false`.
    pub fn merge_interactive_clipboard(&self, unchanged: Option<bool>) {
        let mut inner = self.lock();
        inner.interactive_clipboard_unchanged = match (inner.interactive_clipboard_unchanged, unchanged) {
            (current, None) => current,
            (None, Some(new)) => Some(new),
            (Some(current), Some(new)) => Some(current && new),
        };
    }

    /// The steps and notes recorded so far, as a child process hands them to its parent.
    pub fn steps_and_notes(&self) -> (Vec<Step>, Vec<String>) {
        let report = self.snapshot();
        (report.steps, report.notes)
    }

    /// The report as of now. `finished_utc_ms` is taken from the clock at
    /// this moment. If anything was dropped because of a cap, a final note
    /// says how much.
    pub fn snapshot(&self) -> Report {
        let finished_utc_ms = self.now_utc_ms();
        let inner = self.lock();
        let mut notes = inner.notes.clone();
        if inner.dropped_steps > 0 {
            notes.push(format!(
                "INCOMPLETE: {} step(s) were not recorded (cap of {} steps)",
                inner.dropped_steps,
                limits::MAX_STEPS
            ));
        }
        if inner.dropped_children > 0 {
            notes.push(format!(
                "INCOMPLETE: {} child process(es) were not recorded (cap of {})",
                inner.dropped_children,
                limits::MAX_CHILDREN
            ));
        }
        if inner.dropped_notes > 0 {
            notes.push(format!(
                "INCOMPLETE: {} note(s) were not recorded (cap of {} notes)",
                inner.dropped_notes,
                limits::MAX_NOTES
            ));
        }
        Report {
            scenario: self.scenario.clone(),
            pid: self.pid,
            process_created_filetime: self.process_created_filetime,
            started_utc_ms: self.started_utc_ms,
            finished_utc_ms,
            steps: inner.steps.clone(),
            children: inner.children.clone(),
            interactive_clipboard_unchanged: inner.interactive_clipboard_unchanged,
            notes,
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::Clock;
    use std::sync::atomic::{AtomicI64, Ordering};

    /// A clock that starts at a fixed value and advances by one millisecond per reading.
    pub(crate) struct TickClock(AtomicI64);

    impl TickClock {
        pub(crate) fn starting_at(ms: i64) -> Self {
            Self(AtomicI64::new(ms))
        }
    }

    impl Clock for TickClock {
        fn now_utc_ms(&self) -> i64 {
            self.0.fetch_add(1, Ordering::SeqCst)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TickClock;
    use super::*;
    use serde_json::json;

    fn recorder() -> Recorder {
        Recorder::new("test", 42, 134_000_000_000_000_000, Box::new(TickClock::starting_at(1_000)), false)
    }

    #[test]
    fn report_has_exactly_the_documented_fields() {
        let rec = recorder();
        rec.step(5, "OpenClipboard", json!({"hwnd": "null"}), true, Some(77), None);
        rec.step(6, "GetClipboardData", json!({"format": 16}), false, None, Some(json!({"ignored": true})));
        rec.add_child(ChildProcess { pid: 7, process_created_filetime: 9, role: "short-lived".into() });
        let value = serde_json::to_value(rec.snapshot()).unwrap();
        let object = value.as_object().unwrap();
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
        assert_eq!(value["scenario"], "test");
        assert_eq!(value["pid"], 42);
        assert_eq!(value["process_created_filetime"], 134_000_000_000_000_000_u64);
        assert_eq!(value["started_utc_ms"], 1_000);
        assert_eq!(value["finished_utc_ms"], 1_001);
        assert_eq!(value["interactive_clipboard_unchanged"], Value::Null);
        // A successful step never carries a last error, whatever was passed.
        assert_eq!(
            value["steps"][0],
            json!({"pid": 42, "api": "OpenClipboard", "args": {"hwnd": "null"}, "ok": true, "last_error": null, "at_utc_ms": 5})
        );
        // A failed step always carries one (0 when the API set none).
        assert_eq!(value["steps"][1]["last_error"], 0);
        assert_eq!(value["steps"][1]["result"], json!({"ignored": true}));
        assert_eq!(value["children"][0], json!({"pid": 7, "process_created_filetime": 9, "role": "short-lived"}));
    }

    #[test]
    fn report_round_trips() {
        let rec = recorder();
        rec.set_part(Some("part-a"));
        rec.step(5, "A", json!({}), false, Some(5), None);
        rec.merge_interactive_clipboard(Some(true));
        rec.note("hello");
        let report = rec.snapshot();
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains('\n'));
        let back: Report = serde_json::from_str(&text).unwrap();
        assert_eq!(back, report);
        assert_eq!(back.steps[0].part.as_deref(), Some("part-a"));
    }

    #[test]
    fn call_records_time_before_and_outcome() {
        let rec = recorder(); // started at 1000
        let ok: Result<u32, u32> = rec.call_with("Seq", json!({}), || Ok(7), |v| Some(json!({"sequence": v})));
        assert_eq!(ok, Ok(7));
        let err: Result<(), u32> = rec.call("Open", json!({"hwnd": "null"}), || Err(5));
        assert_eq!(err, Err(5));
        let report = rec.snapshot();
        assert_eq!(report.steps.len(), 2);
        assert_eq!(report.steps[0].at_utc_ms, 1_001);
        assert!(report.steps[0].ok);
        assert_eq!(report.steps[0].result, Some(json!({"sequence": 7})));
        assert_eq!(report.steps[1].at_utc_ms, 1_002);
        assert!(!report.steps[1].ok);
        assert_eq!(report.steps[1].last_error, Some(5));
        assert_eq!(report.steps[1].result, None);
    }

    #[test]
    fn args_are_always_an_object() {
        let rec = recorder();
        rec.step(1, "A", Value::Null, true, None, None);
        rec.step(2, "B", json!(13), true, None, None);
        rec.step(3, "C", json!({"k": 1}), true, None, None);
        let report = rec.snapshot();
        assert_eq!(report.steps[0].args, json!({}));
        assert_eq!(report.steps[1].args, json!({"value": 13}));
        assert_eq!(report.steps[2].args, json!({"k": 1}));
    }

    #[test]
    fn step_cap_counts_what_it_drops() {
        let rec = recorder();
        for i in 0..(limits::MAX_STEPS + 3) {
            rec.step(i as i64, "Poll", json!({}), true, None, None);
        }
        let report = rec.snapshot();
        assert_eq!(report.steps.len(), limits::MAX_STEPS);
        assert_eq!(report.steps.last().unwrap().at_utc_ms, (limits::MAX_STEPS - 1) as i64);
        assert_eq!(report.notes.len(), 1);
        assert!(report.notes[0].starts_with("INCOMPLETE: 3 step(s)"), "{}", report.notes[0]);
        // Absorbed child steps obey the same cap.
        rec.absorb_steps(9, vec![report.steps[0].clone()]);
        assert!(rec.snapshot().notes[0].starts_with("INCOMPLETE: 4 step(s)"));
    }

    #[test]
    fn note_cap_and_truncation() {
        let rec = recorder();
        rec.note("x".repeat(limits::MAX_NOTE_CHARS));
        rec.note("y".repeat(limits::MAX_NOTE_CHARS + 1));
        rec.note("\u{44f}".repeat(limits::MAX_NOTE_CHARS * 2));
        for _ in 0..limits::MAX_NOTES {
            rec.note("more");
        }
        let report = rec.snapshot();
        assert_eq!(report.notes.len(), limits::MAX_NOTES + 1);
        assert_eq!(report.notes[0].chars().count(), limits::MAX_NOTE_CHARS);
        assert!(!report.notes[0].ends_with("..."));
        assert_eq!(report.notes[1].chars().count(), limits::MAX_NOTE_CHARS);
        assert!(report.notes[1].ends_with("..."));
        assert_eq!(report.notes[2].chars().count(), limits::MAX_NOTE_CHARS);
        assert_eq!(
            report.notes.last().unwrap(),
            &format!("INCOMPLETE: 3 note(s) were not recorded (cap of {} notes)", limits::MAX_NOTES)
        );
    }

    #[test]
    fn child_cap() {
        let rec = recorder();
        for pid in 0..(limits::MAX_CHILDREN as u32 + 2) {
            rec.add_child(ChildProcess { pid, process_created_filetime: 1, role: "r".into() });
        }
        let report = rec.snapshot();
        assert_eq!(report.children.len(), limits::MAX_CHILDREN);
        assert!(report.notes[0].starts_with("INCOMPLETE: 2 child"));
    }

    #[test]
    fn absorbed_steps_get_the_parents_view_of_the_pid() {
        let rec = recorder();
        rec.set_part(Some("relay"));
        let lying = Step {
            pid: 4, // claims to be the System process
            api: "GetClipboardData".into(),
            args: json!("not an object"),
            result: None,
            ok: false,
            last_error: None,
            at_utc_ms: 77,
            part: Some("forged".into()),
        };
        let confused = Step { ok: true, last_error: Some(5), ..lying.clone() };
        rec.absorb_steps(5150, vec![lying, confused]);
        let report = rec.snapshot();
        assert_eq!(report.steps[0].pid, 5150);
        assert_eq!(report.steps[0].part.as_deref(), Some("relay"));
        assert_eq!(report.steps[0].args, json!({"value": "not an object"}));
        assert_eq!(report.steps[0].last_error, Some(0));
        assert_eq!(report.steps[0].at_utc_ms, 77);
        assert_eq!(report.steps[1].last_error, None);
    }

    #[test]
    fn interactive_clipboard_merge() {
        let rec = recorder();
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, None);
        rec.merge_interactive_clipboard(None);
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, None);
        rec.merge_interactive_clipboard(Some(true));
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, Some(true));
        rec.merge_interactive_clipboard(None);
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, Some(true));
        rec.merge_interactive_clipboard(Some(false));
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, Some(false));
        rec.merge_interactive_clipboard(Some(true));
        assert_eq!(rec.snapshot().interactive_clipboard_unchanged, Some(false), "a change is never forgotten");
    }

    #[test]
    fn deviation_sets_the_flag_and_explains() {
        let rec = recorder();
        assert!(!rec.deviated());
        rec.note("just a remark");
        assert!(!rec.deviated());
        rec.deviation("hook was refused");
        assert!(rec.deviated());
        assert_eq!(rec.snapshot().notes, ["just a remark", "DEVIATION: hook was refused"]);
    }

    #[test]
    fn outcome_codes() {
        for outcome in [Outcome::Performed, Outcome::Deviated, Outcome::Usage, Outcome::TimeLimit, Outcome::Internal] {
            assert_eq!(Outcome::from_exit_code(u32::from(outcome.exit_code())), Some(outcome));
        }
        assert_eq!(Outcome::Performed.exit_code(), 0);
        assert_eq!(Outcome::TimeLimit.exit_code(), 3);
        assert_eq!(Outcome::from_exit_code(5), None);
        assert_eq!(Outcome::from_exit_code(0xC000_0005), None);
        assert_eq!(Outcome::Performed.worst(Outcome::Deviated), Outcome::Deviated);
        assert_eq!(Outcome::Deviated.worst(Outcome::Performed), Outcome::Deviated);
        assert_eq!(Outcome::Internal.worst(Outcome::Deviated), Outcome::Internal);
        assert_eq!(Outcome::Internal.worst(Outcome::TimeLimit), Outcome::TimeLimit);
        assert_eq!(Outcome::TimeLimit.worst(Outcome::Internal), Outcome::TimeLimit);
    }

    #[test]
    fn snapshot_can_be_taken_from_another_thread_while_recording() {
        let rec = std::sync::Arc::new(recorder());
        let writer = {
            let rec = rec.clone();
            std::thread::spawn(move || {
                for i in 0..500 {
                    rec.step(i, "Poll", json!({}), true, None, None);
                }
            })
        };
        let mut last = 0;
        for _ in 0..50 {
            let n = rec.snapshot().steps.len();
            assert!(n >= last);
            last = n;
        }
        writer.join().unwrap();
        assert_eq!(rec.snapshot().steps.len(), 500);
    }
}
