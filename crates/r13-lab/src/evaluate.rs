//! Judging one capture against the simulator's report (pure, fully tested).
//!
//! Input: the simulator's [`Report`] (ground truth: which calls were made, by
//! which process instance, when, with what result), the events the probe's
//! session received during that run ([`Seen`]), and the probe's own process
//! key. Output: one [`Sample`] per matrix row the scenario feeds, made of
//! [`Check`]s, each tied to a ladder step (2 event occurs, 3 event received by
//! the real-time session, 4 process identified, 5 semantics). Step 1 (schema)
//! is added from the `schema` command by [`crate::rows`].
//!
//! # Algorithm
//!
//! 1. **Lab processes.** The simulator's process and its children (from
//!    `report.children`) are the lab processes; every other event is ignored
//!    here. Events are attributed by the subject the adapter gives (`caller` of
//!    463, `process` of 460, 1001, 1002, 1003 and of Kernel-Process events),
//!    by PID first; whether the creation time agrees is a separate step-4 check.
//! 2. **Pairing.** For one process and one kind of call, the simulator's steps
//!    (report order, which is call order within a process) and the events
//!    (event time order) are paired in order: the k-th call with the k-th
//!    event. The expected number of events is the number of calls that the
//!    lab facts say are logged (every `GetClipboardData`, every
//!    `SetClipboardData` including the one made in `WM_RENDERFORMAT`, every
//!    `RegisterRawInputDevices`; `SetWindowsHookEx` when it succeeded or failed
//!    with 1427, 1428 or 1429). Fewer events is `Missing` (steps 2, 3), more
//!    is `Fail` (step 2: an action the lab calls invisible produced an event,
//!    or one call produced two).
//! 3. **Identity (step 4).** An event that carries a creation time must name
//!    exactly the simulator's process instance (PID and creation time). An
//!    event that carries only a PID (1002, 1003) is identified when the same
//!    capture holds the Kernel-Process start event of that PID with the
//!    simulator's creation time: the join the service performs. Without it the
//!    check is `Undecided`.
//! 4. **Time.** For every pair, `event time (ms) - step time (ms)` is kept
//!    (`step_to_event_ms`); the simulator stamps a step just before the call,
//!    in whole milliseconds, so 0 or 1 is the expected value. The time from
//!    the event's own timestamp to its arrival at the consumer is kept as
//!    `delivery_ms`.
//! 5. **Semantics (step 5)**, per row: owner and sequence number of a read,
//!    hook type, success flag and module of a hook, flags of a Raw Input
//!    registration and whether the model calls it a removal or a background
//!    registration, the capability the model derives, parent and creator of a
//!    new process, exit codes, and the clipboard normaliser's records for the
//!    lab processes' calls (sum of `calls` equals the number of calls; record
//!    classes as expected).
//!
//! # What a passing sample does NOT prove
//!
//! * Steps 2 and 3 come from one observation: an elevated administrator's
//!   real-time session in the interactive session received the event. It does
//!   not prove that the service (a different session, possibly another
//!   account) receives it; it proves the event exists and needs no driver or
//!   protected process.
//! * Absence checks ("no event") are meaningful only because the capture's end
//!   marker arrived and nothing was lost (judged before evaluation). They
//!   cover only the calls the simulator made, with its arguments.
//! * The normaliser is fed only the lab processes' calls. Its behaviour with
//!   other programs' calls interleaved is not tested here.
//!
//! # Limits
//!
//! * Results files never get PIDs, creation times or image paths from here:
//!   notes are fixed texts with booleans and counts. They are written in
//!   Russian because they go verbatim into the Russian matrix page.
//! * At most [`MAX_NOTES_PER_SAMPLE`] notes per sample are kept; later ones
//!   are counted in `notes_dropped`.

use r13_etw::clipboard::is_self_read;
use r13_etw::{ClipboardCall, ClipboardNormalizer, EventClock, NormalizerStats};
use r13_model::{
    Capability, ClipboardWriteClass, Observation, ObservationKind, ProcessKey,
    hook::call_sees_keystrokes,
    raw_input::{RIDEV_INPUTSINK, RIDEV_REMOVE, covers_keyboard, in_background},
};
use r13_sim::report::{Report, Step as SimStep};
use serde_json::Value;

use crate::scenarios::Kind;

/// FILETIME of 1970-01-01T00:00:00Z.
pub const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// FILETIME ticks (100 ns) per millisecond.
pub const TICKS_PER_MS: u64 = 10_000;

/// Win32 errors with which a failed `SetWindowsHookEx` is still logged as 1002
/// (findings Q5: the call reached the kernel's hook-setting routine).
pub const HOOK_ERRORS_LOGGED: [u32; 3] = [1427, 1428, 1429];

/// Largest gap between a 463 and the owner's 460 written by its
/// `WM_RENDERFORMAT` handler that still counts as "rendered for this read":
/// the normaliser's `RENDER_WINDOW` (50 ms).
pub const RENDER_WINDOW_MS: i64 = 50;

/// Largest number of notes a sample keeps.
pub const MAX_NOTES_PER_SAMPLE: usize = 16;

/// Which provider an event came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    /// Microsoft-Windows-Win32k.
    Win32k,
    /// Microsoft-Windows-Kernel-Process.
    KernelProcess,
}

/// What the adapter made of an event.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "the replay evaluator consumes owned observations without per-event allocation"
)]
pub enum Item {
    /// A clipboard call (463, 460, 459).
    Clipboard(ClipboardCall),
    /// Any other translated event.
    Observation(ObservationKind),
    /// The adapter refused the event; the reason code.
    Undecoded(&'static str),
    /// The adapter ignored the event (an id it does not translate).
    Nothing,
}

/// One received event, as kept by the capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// Provider.
    pub provider: Provider,
    /// Event id.
    pub id: u16,
    /// Event version.
    pub version: u8,
    /// PID in the event header.
    pub header_pid: u32,
    /// Event time from the header (FILETIME).
    pub time: u64,
    /// When the consumer received it (FILETIME).
    pub arrived: u64,
    /// The adapter's translation.
    pub item: Item,
}

impl Seen {
    /// The process the adapter says the event is about.
    pub fn subject(&self) -> Option<ProcessKey> {
        match &self.item {
            Item::Clipboard(call) => Some(call.process()),
            Item::Observation(kind) => kind.subject(),
            Item::Undecoded(_) | Item::Nothing => None,
        }
    }

    /// Event time in Unix milliseconds.
    pub fn time_ms(&self) -> i64 {
        filetime_to_unix_ms(self.time)
    }

    /// Milliseconds from the event's timestamp to its arrival at the consumer.
    pub fn delivery_ms(&self) -> i64 {
        ticks_to_ms(i128::from(self.arrived) - i128::from(self.time))
    }
}

/// Unix milliseconds of a FILETIME (0 before 1970).
pub fn filetime_to_unix_ms(filetime: u64) -> i64 {
    i64::try_from(filetime.saturating_sub(FILETIME_UNIX_EPOCH) / TICKS_PER_MS).unwrap_or(i64::MAX)
}

/// Whole milliseconds of a signed tick difference (rounded toward negative infinity).
pub fn ticks_to_ms(ticks: i128) -> i64 {
    let ms = ticks.div_euclid(i128::from(TICKS_PER_MS));
    i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX })
}

/// The result of one check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The expectation holds.
    Pass,
    /// The expectation is contradicted: the product assumption is wrong on
    /// this build (or the probe is).
    Fail(String),
    /// An expected event did not arrive.
    Missing(String),
    /// The capture cannot decide (for example no Kernel-Process join).
    Undecided(String),
}

/// One check, tied to a ladder step (2..=5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// Ladder step.
    pub step: u8,
    /// Result.
    pub outcome: Outcome,
}

/// One row's result from one repetition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// Row id (see [`crate::rows::ROWS`]).
    pub row: &'static str,
    /// The checks.
    pub checks: Vec<Check>,
    /// Lab-process events this row counted.
    pub events: u32,
    /// Event time minus step time, per paired event.
    pub step_to_event_ms: Vec<i64>,
    /// Arrival minus event time, per counted event.
    pub delivery_ms: Vec<i64>,
    /// Notes beyond [`MAX_NOTES_PER_SAMPLE`] that were dropped.
    pub notes_dropped: u32,
}

impl Sample {
    fn new(row: &'static str) -> Self {
        Self { row, ..Self::default() }
    }

    fn push(&mut self, step: u8, outcome: Outcome) {
        let has_note = !matches!(outcome, Outcome::Pass);
        let notes = self.checks.iter().filter(|c| !matches!(c.outcome, Outcome::Pass)).count();
        if has_note && notes >= MAX_NOTES_PER_SAMPLE {
            self.notes_dropped = self.notes_dropped.saturating_add(1);
            return;
        }
        self.checks.push(Check { step, outcome });
    }

    fn pass(&mut self, step: u8) {
        self.push(step, Outcome::Pass);
    }

    fn fail(&mut self, step: u8, why: impl Into<String>) {
        self.push(step, Outcome::Fail(why.into()));
    }

    fn missing(&mut self, step: u8, why: impl Into<String>) {
        self.push(step, Outcome::Missing(why.into()));
    }

    fn undecided(&mut self, step: u8, why: impl Into<String>) {
        self.push(step, Outcome::Undecided(why.into()));
    }

    fn expect(&mut self, step: u8, ok: bool, why: impl Into<String>) {
        if ok { self.pass(step) } else { self.fail(step, why) }
    }

    fn count(&mut self, event: &Seen) {
        self.events = self.events.saturating_add(1);
        self.delivery_ms.push(event.delivery_ms());
    }

    /// Steps 2 and 3 from a count: `got` events for `want` expected ones.
    fn presence(&mut self, what: &str, want: usize, got: usize) {
        if got > want {
            self.fail(2, format!("{what}: {got} событий при ожидаемых {want}"));
        } else if got < want {
            self.missing(2, format!("{what}: пришло {got} из {want}"));
        } else {
            self.pass(2);
        }
        if got == 0 && want > 0 {
            self.missing(3, format!("{what}: ничего не получено"));
        } else if want > 0 {
            self.pass(3);
        }
    }

    /// Steps 2, 3 and 5 of an absence row: no event was expected.
    fn absence(&mut self, what: &str, got: usize) {
        if got == 0 {
            self.pass(2);
            // The capture's end marker arrived (otherwise it would not be
            // evaluated): the session was receiving when nothing came.
            self.pass(3);
            self.pass(5);
        } else {
            self.fail(2, format!("{what}: {got} событий там, где лаборатория их не ожидает"));
        }
    }
}

/// Everything about one repetition that evaluation needs.
#[derive(Clone, Copy, Debug)]
pub struct Trial<'a> {
    /// How the scenario is judged.
    pub kind: Kind,
    /// The simulator's report.
    pub report: &'a Report,
    /// The simulator's exit code.
    pub sim_exit: i32,
    /// Every event the capture kept.
    pub seen: &'a [Seen],
    /// The probe's own process.
    pub probe: ProcessKey,
    /// Unix ms just before the probe started the simulator.
    pub spawned_utc_ms: i64,
}

impl<'a> Trial<'a> {
    fn sim_key(&self) -> ProcessKey {
        ProcessKey::new(self.report.pid, self.report.process_created_filetime)
    }

    fn child(&self, role: &str) -> Option<ProcessKey> {
        self.report.children.iter().find(|c| c.role == role).map(|c| ProcessKey::new(c.pid, c.process_created_filetime))
    }

    fn lab_pids(&self) -> Vec<u32> {
        let mut pids = vec![self.report.pid];
        pids.extend(self.report.children.iter().map(|c| c.pid));
        pids
    }

    fn steps(&self, pid: u32, api: &str) -> Vec<&'a SimStep> {
        self.report.steps.iter().filter(|s| s.pid == pid && s.api == api).collect()
    }

    fn steps_of(&self, pid: u32) -> Vec<&'a SimStep> {
        self.report.steps.iter().filter(|s| s.pid == pid).collect()
    }

    /// Events of one provider and id whose subject has this PID, in time order.
    fn events(&self, provider: Provider, id: u16, pid: u32) -> Vec<&'a Seen> {
        let mut out: Vec<&'a Seen> = self
            .seen
            .iter()
            .filter(|e| e.provider == provider && e.id == id && e.subject().map(|k| k.pid) == Some(pid))
            .collect();
        out.sort_by_key(|e| e.time);
        out
    }

    /// Win32k events of any of `ids` whose subject is a lab process.
    fn lab_win32k(&self, ids: &[u16]) -> Vec<&'a Seen> {
        let pids = self.lab_pids();
        self.seen
            .iter()
            .filter(|e| {
                e.provider == Provider::Win32k
                    && ids.contains(&e.id)
                    && e.subject().is_some_and(|k| pids.contains(&k.pid))
            })
            .collect()
    }

    /// The Kernel-Process start event of this PID, if the capture holds one.
    fn start_of(&self, pid: u32) -> Option<(&'a Seen, &'a ObservationKind)> {
        self.seen.iter().find_map(|e| match &e.item {
            Item::Observation(kind @ ObservationKind::ProcessStarted { process, .. })
                if e.provider == Provider::KernelProcess && process.pid == pid =>
            {
                Some((e, kind))
            }
            _ => None,
        })
    }
}

fn arg_i64(step: &SimStep, key: &str) -> Option<i64> {
    step.args.get(key).and_then(Value::as_i64)
}

fn result_field<'s>(step: &'s SimStep, key: &str) -> Option<&'s Value> {
    step.result.as_ref().and_then(|r| r.get(key))
}

fn yes_no(value: bool) -> &'static str {
    if value { "да" } else { "нет" }
}

fn key_note(what: &str, got: ProcessKey, want: ProcessKey) -> String {
    format!(
        "{what} не совпадает с процессом опыта: PID совпадает — {}, время создания совпадает — {}",
        yes_no(got.pid == want.pid),
        yes_no(got.created == want.created)
    )
}

fn delta(sample: &mut Sample, step: &SimStep, event: &Seen) {
    sample.step_to_event_ms.push(event.time_ms().saturating_sub(step.at_utc_ms));
}

/// The sequence number the simulator read with the first
/// `GetClipboardSequenceNumber` after `index` in `steps`.
fn next_sequence(steps: &[&SimStep], index: usize) -> Option<u64> {
    steps
        .iter()
        .skip(index.saturating_add(1))
        .find(|s| s.api == "GetClipboardSequenceNumber")
        .and_then(|s| result_field(s, "sequence"))
        .and_then(Value::as_u64)
}

/// Identity of a PID-only event: joined to the Kernel-Process start event.
fn identify_weak(sample: &mut Sample, trial: &Trial<'_>, got: ProcessKey, want: ProcessKey) {
    if got.is_exact() {
        sample.expect(4, got == want, key_note("subject", got, want));
        return;
    }
    if got.pid != want.pid {
        sample.fail(4, "событие называет другой PID");
        return;
    }
    match trial.start_of(want.pid) {
        Some((_, ObservationKind::ProcessStarted { process, .. })) if *process == want => sample.pass(4),
        Some(_) => sample.fail(4, "событие запуска этого PID имеет другое время создания"),
        None => sample.undecided(4, "в событии только PID, а события запуска этого PID в записи нет"),
    }
}

/// Runs the clipboard normaliser over the lab processes' calls, in event time
/// order, and flushes it.
pub fn normalize(calls: &[ClipboardCall]) -> (Vec<Observation>, NormalizerStats) {
    let mut sorted: Vec<ClipboardCall> = calls.to_vec();
    sorted.sort_by_key(ClipboardCall::at);
    let origin = sorted.first().map_or(0, ClipboardCall::at);
    let mut normalizer = ClipboardNormalizer::new(EventClock::new(origin, 0));
    let mut out = Vec::new();
    for call in &sorted {
        normalizer.push(call, &|_| None, &mut out);
    }
    normalizer.flush(&mut out);
    (out, normalizer.stats())
}

/// Evaluates one valid repetition. Returns the samples of every row the
/// scenario feeds, Kernel-Process rows included.
pub fn evaluate(trial: &Trial<'_>) -> Vec<Sample> {
    let mut samples = match trial.kind {
        Kind::ClipReadInteractive => vec![interactive_read(trial, "clip.read.interactive")],
        Kind::ClipReadFailed => vec![interactive_read(trial, "clip.read.failed")],
        Kind::ClipInvisible => vec![clip_invisible(trial)],
        Kind::ClipIsolated => clip_isolated(trial),
        Kind::ClipRelay => vec![clip_relay(trial, "clip.read.owner")],
        Kind::ClipRelayOwnerGone => vec![clip_relay(trial, "clip.read.owner_gone")],
        Kind::ClipRelayConversion => vec![clip_conversion(trial)],
        Kind::ClipRelayRender => vec![clip_render_cross(trial)],
        Kind::KbdHook | Kind::KbdHookFail => hooks(trial),
        Kind::KbdRaw => vec![raw_input(trial)],
        Kind::KbdPoll => polling(trial).into_iter().collect(),
        Kind::Hotkey => vec![hotkey(trial)],
        Kind::ShortLived => Vec::new(),
    };
    samples.extend(processes(trial));
    samples
}

// ---------------------------------------------------------------- clipboard

const GET_DATA: &str = "GetClipboardData";
const SET_DATA: &str = "SetClipboardData";

/// Reads of one process paired with 463 events; checks presence, caller
/// identity, delta and the sequence number. Returns the pairs.
fn reads<'t>(
    sample: &mut Sample,
    trial: &Trial<'t>,
    reader: ProcessKey,
    sequence_of: &dyn Fn(usize, &[&SimStep]) -> Option<u64>,
) -> Vec<(usize, &'t Seen)> {
    let steps = trial.steps_of(reader.pid);
    let read_steps: Vec<usize> = steps.iter().enumerate().filter(|(_, s)| s.api == GET_DATA).map(|(i, _)| i).collect();
    let events = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_READ_CLIPBOARD, reader.pid);
    sample.presence("463 на каждый GetClipboardData", read_steps.len(), events.len());
    let mut pairs = Vec::new();
    for (&index, &event) in read_steps.iter().zip(events.iter()) {
        sample.count(event);
        let Some(step) = steps.get(index) else { continue };
        delta(sample, step, event);
        if let Item::Clipboard(ClipboardCall::Read { caller, sequence, .. }) = &event.item {
            sample.expect(4, *caller == reader, key_note("463: вызывающий", *caller, reader));
            match sequence_of(index, &steps) {
                Some(want) => sample.expect(
                    5,
                    u64::from(*sequence) == want,
                    "463: номер последовательности не равен прочитанному имитатором на его станции",
                ),
                None => sample.undecided(5, "имитатор не записал номер последовательности для этого чтения"),
            }
        }
        pairs.push((index, event));
    }
    pairs
}

fn interactive_read(trial: &Trial<'_>, row: &'static str) -> Sample {
    let mut sample = Sample::new(row);
    let sim = trial.sim_key();
    let before = trial
        .report
        .steps
        .iter()
        .find(|s| {
            s.pid == sim.pid && s.api == "GetClipboardSequenceNumber" && s.args.get("when") == Some(&"before".into())
        })
        .and_then(|s| result_field(s, "sequence"))
        .and_then(Value::as_u64);
    reads(&mut sample, trial, sim, &|_, _| before);
    // CF_LOCALE (synthesized or absent) and a missing format produce no 460.
    let writes = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_WRITE_CLIPBOARD, sim.pid);
    sample.expect(5, writes.is_empty(), "чтение породило 460 от читателя");
    let calls: Vec<ClipboardCall> = lab_calls(trial);
    let (records, _) = normalize(&calls);
    let (reads_kept, _) = conserved(&records, &calls);
    sample.expect(5, reads_kept, NOT_CONSERVED_READS);
    sample
}

const NOT_CONSERVED_READS: &str = "записи нормализатора о чтении не сходятся с числом поданных 463";
const NOT_CONSERVED_WRITES: &str = "записи нормализатора о записи не сходятся с числом поданных 460";

/// Whether the normaliser's records account for every call it was given:
/// (reads, writes). `SuspectedRewrite` records are hypotheses about calls
/// already counted and are left out of the sum.
fn conserved(records: &[Observation], calls: &[ClipboardCall]) -> (bool, bool) {
    let given_reads = calls.iter().filter(|c| matches!(c, ClipboardCall::Read { .. })).count() as u64;
    let given_writes = calls.iter().filter(|c| matches!(c, ClipboardCall::Set { .. })).count() as u64;
    let read_calls: u64 = records.iter().map(|o| read_calls_of(&o.kind)).sum();
    let write_calls: u64 = records.iter().map(|o| write_calls_of(&o.kind)).sum();
    (read_calls == given_reads, write_calls == given_writes)
}

fn clip_invisible(trial: &Trial<'_>) -> Sample {
    let mut sample = Sample::new("clip.invisible");
    let events = trial.lab_win32k(&r13_etw::win32k::CLIPBOARD_EVENT_IDS);
    sample.absence("события буфера от вызовов, не читающих данные", events.len());
    sample
}

fn lab_calls(trial: &Trial<'_>) -> Vec<ClipboardCall> {
    let pids = trial.lab_pids();
    trial
        .seen
        .iter()
        .filter_map(|e| match &e.item {
            Item::Clipboard(call) if pids.contains(&call.process().pid) => Some(*call),
            _ => None,
        })
        .collect()
}

fn read_calls_of(kind: &ObservationKind) -> u64 {
    match kind {
        ObservationKind::ClipboardRead { calls, .. } => u64::from(*calls),
        _ => 0,
    }
}

fn write_calls_of(kind: &ObservationKind) -> u64 {
    match kind {
        ObservationKind::ClipboardWrite { class, calls, .. } if *class != ClipboardWriteClass::SuspectedRewrite => {
            u64::from(*calls)
        }
        _ => 0,
    }
}

/// Writes of one process paired with 460 events: presence, writer identity, delta.
fn writes<'t>(sample: &mut Sample, trial: &Trial<'t>, writer: ProcessKey) -> Vec<(usize, &'t Seen)> {
    let steps = trial.steps_of(writer.pid);
    let write_steps: Vec<usize> = steps.iter().enumerate().filter(|(_, s)| s.api == SET_DATA).map(|(i, _)| i).collect();
    let events = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_WRITE_CLIPBOARD, writer.pid);
    sample.presence("460 на каждый SetClipboardData", write_steps.len(), events.len());
    let mut pairs = Vec::new();
    for (&index, &event) in write_steps.iter().zip(events.iter()) {
        sample.count(event);
        if let Some(step) = steps.get(index) {
            delta(sample, step, event);
        }
        if let Item::Clipboard(ClipboardCall::Set { process, .. }) = &event.item {
            sample.expect(4, *process == writer, key_note("460: писатель", *process, writer));
        }
        pairs.push((index, event));
    }
    pairs
}

fn clip_isolated(trial: &Trial<'_>) -> Vec<Sample> {
    let Some(child) = trial.child("clip-isolated") else {
        let mut sample = Sample::new("clip.write.private");
        sample.undecided(2, "имитатор не сообщил о дочернем процессе clip-isolated");
        return vec![sample];
    };
    let calls = lab_calls(trial);
    let (records, stats) = normalize(&calls);
    let steps = trial.steps_of(child.pid);

    let mut write = Sample::new("clip.write.private");
    let write_pairs = writes(&mut write, trial, child);
    let (reads_kept, writes_kept) = conserved(&records, &calls);
    write.expect(5, writes_kept, NOT_CONSERVED_WRITES);
    let all_plain = records.iter().all(|o| match &o.kind {
        ObservationKind::ClipboardWrite { class, .. } => *class == ClipboardWriteClass::Write,
        _ => true,
    });
    write.expect(5, all_plain, "запись своих данных классифицирована не как write");

    let mut read = Sample::new("clip.read.self");
    let read_pairs = reads(&mut read, trial, child, &|i, s| next_sequence(s, i));
    for (_, event) in &read_pairs {
        if let Item::Clipboard(ClipboardCall::Read { owner, .. }) = &event.item {
            read.expect(5, *owner == Some(child), "чтение своих данных называет другого владельца");
        }
    }
    let read_records: Vec<&Observation> =
        records.iter().filter(|o| matches!(o.kind, ObservationKind::ClipboardRead { .. })).collect();
    read.expect(5, reads_kept, NOT_CONSERVED_READS);
    read.expect(
        5,
        read_records.iter().all(|o| is_self_read(&o.kind)),
        "запись о чтении не помечена как чтение своих данных",
    );
    read.expect(5, stats.hypotheses == 0, "нормализатор заподозрил перезапись там, где её нет");

    // The delayed render: the SetClipboardData made inside WM_RENDERFORMAT and
    // the GetClipboardData that caused it (the last read step before it).
    let mut render = Sample::new("clip.render.self");
    let render_index = steps.iter().position(|s| s.api == SET_DATA && s.args.get("in").is_some());
    match render_index {
        None => render.undecided(2, "имитатор не записал шаг отрисовки"),
        Some(ri) => {
            let read_index = steps.iter().take(ri).rposition(|s| s.api == GET_DATA);
            let w = write_pairs.iter().find(|(i, _)| *i == ri).map(|(_, e)| *e);
            let r = read_index.and_then(|i| read_pairs.iter().find(|(j, _)| *j == i)).map(|(_, e)| *e);
            match (r, w) {
                (Some(r), Some(w)) => {
                    render.presence("463 и затем 460 отрисовки", 2, 2);
                    render.count(r);
                    render.count(w);
                    if let Some(step) = steps.get(ri) {
                        delta(&mut render, step, w);
                    }
                    if let Item::Clipboard(ClipboardCall::Set { process, .. }) = &w.item {
                        render.expect(4, *process == child, key_note("460 отрисовки: писатель", *process, child));
                    }
                    let gap = ticks_to_ms(i128::from(w.time) - i128::from(r.time));
                    render.expect(5, w.time >= r.time, "460 отрисовки пришло раньше вызвавшего его 463");
                    render.expect(5, gap <= RENDER_WINDOW_MS, "460 отрисовки пришло позже 50 мс после чтения");
                    render.expect(5, all_plain, "отрисовка своего чтения классифицирована не как write");
                }
                _ => render.missing(2, "нет чтения или 460 отрисовки"),
            }
        }
    }
    vec![write, read, render]
}

fn clip_relay(trial: &Trial<'_>, row: &'static str) -> Sample {
    let mut sample = Sample::new(row);
    let (Some(owner), Some(reader)) = (trial.child("clip-owner"), trial.child("clip-reader")) else {
        sample.undecided(2, "имитатор не сообщил об обоих дочерних процессах");
        return sample;
    };
    // Ground truth of the owner at the read: GetClipboardOwner in the reader.
    let truth = trial
        .steps(reader.pid, "GetClipboardOwner")
        .first()
        .and_then(|s| result_field(s, "owner_pid"))
        .map(|v| v.as_u64().map(|pid| pid == u64::from(owner.pid)));
    let expected_owner = match truth {
        Some(Some(true)) => Some(owner),
        Some(None) => None,
        _ => {
            sample.undecided(5, "читатель не записал пригодный ответ GetClipboardOwner");
            return sample;
        }
    };
    let pairs = reads(&mut sample, trial, reader, &|i, s| next_sequence(s, i));
    for (_, event) in &pairs {
        if let Item::Clipboard(ClipboardCall::Read { owner: got, .. }) = &event.item {
            match (got, expected_owner) {
                (Some(g), Some(w)) => sample.expect(4, *g == w, key_note("463: владелец", *g, w)),
                (None, None) => sample.pass(5),
                (Some(_), None) => sample.fail(5, "463 называет владельца, хотя процесс-владелец завершился"),
                (None, Some(_)) => sample.fail(5, "463 не называет владельца, хотя окно владельца было живо"),
            }
        }
    }
    writes(&mut sample, trial, owner);
    let calls = lab_calls(trial);
    let (records, _) = normalize(&calls);
    let (reads_kept, writes_kept) = conserved(&records, &calls);
    sample.expect(5, reads_kept, NOT_CONSERVED_READS);
    sample.expect(5, writes_kept, NOT_CONSERVED_WRITES);
    let reader_records: Vec<&ObservationKind> = records
        .iter()
        .map(|o| &o.kind)
        .filter(|k| matches!(k, ObservationKind::ClipboardRead { caller, .. } if *caller == reader))
        .collect();
    let owners_ok = !reader_records.is_empty()
        && reader_records
            .iter()
            .all(|k| matches!(k, ObservationKind::ClipboardRead { owner: o, .. } if *o == expected_owner));
    sample.expect(5, owners_ok, "запись нормализатора о чтении не несёт ожидаемого владельца");
    let classes_ok = records.iter().all(|o| match &o.kind {
        ObservationKind::ClipboardWrite { writer, class, .. } => {
            *writer == owner && *class == ClipboardWriteClass::Write
        }
        _ => true,
    });
    sample.expect(5, classes_ok, "запись владельца не стала записью класса write");
    sample
}

/// Formats Windows synthesizes from `CF_UNICODETEXT` at read time
/// (`CF_TEXT`, `CF_OEMTEXT`): reading them makes the reader emit a 460.
pub const CONVERSION_FORMATS: [u64; 2] = [1, 7];

/// Largest gap between a conversion read's 463 and the reader's 460 that the
/// normaliser pairs: its `PAIR_WINDOW` (5 ms). The lab measured 0.2 ms.
pub const PAIR_WINDOW_TICKS: u64 = 5 * TICKS_PER_MS;

fn clip_conversion(trial: &Trial<'_>) -> Sample {
    let mut sample = Sample::new("clip.read.conversion");
    let (Some(owner), Some(reader)) = (trial.child("clip-owner"), trial.child("clip-reader")) else {
        sample.undecided(2, "имитатор не сообщил об обоих дочерних процессах");
        return sample;
    };
    let steps = trial.steps_of(reader.pid);
    let read_pairs = reads(&mut sample, trial, reader, &|i, s| next_sequence(s, i));
    let conversions: Vec<usize> = steps
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.api == GET_DATA
                && s.args.get("format").and_then(Value::as_u64).is_some_and(|f| CONVERSION_FORMATS.contains(&f))
        })
        .map(|(i, _)| i)
        .collect();
    let reader_writes = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_WRITE_CLIPBOARD, reader.pid);
    sample.presence("460 читателя на каждое чтение с преобразованием", conversions.len(), reader_writes.len());
    for (&index, &write) in conversions.iter().zip(reader_writes.iter()) {
        sample.count(write);
        if let Some(step) = steps.get(index) {
            delta(&mut sample, step, write);
        }
        if let Item::Clipboard(ClipboardCall::Set { process, .. }) = &write.item {
            sample.expect(4, *process == reader, key_note("460 читателя: процесс", *process, reader));
        }
        match read_pairs.iter().find(|(i, _)| *i == index) {
            Some((_, read)) => sample.expect(
                5,
                write.time >= read.time && write.time - read.time <= PAIR_WINDOW_TICKS,
                "460 читателя пришло не в пределах 5 мс после его 463",
            ),
            None => sample.missing(5, "нет 463 чтения с преобразованием"),
        }
    }
    writes(&mut sample, trial, owner);
    let calls = lab_calls(trial);
    let (records, _) = normalize(&calls);
    let (reads_kept, writes_kept) = conserved(&records, &calls);
    sample.expect(5, reads_kept, NOT_CONSERVED_READS);
    sample.expect(5, writes_kept, NOT_CONSERVED_WRITES);
    let mut synthesized = 0u64;
    for record in &records {
        if let ObservationKind::ClipboardWrite { writer, class, calls, .. } = &record.kind {
            if *writer == reader {
                sample.expect(
                    5,
                    *class == ClipboardWriteClass::SynthesizedByRead,
                    "460 читателя классифицировано не как synthesized_by_read",
                );
                sample.expect(5, record.kind.capability().is_none(), "модель выводит возможность записи для чтения");
                synthesized += u64::from(*calls);
            } else {
                sample.expect(
                    5,
                    *writer == owner && *class == ClipboardWriteClass::Write,
                    "запись владельца не стала записью класса write",
                );
            }
        }
    }
    sample.expect(
        5,
        synthesized == reader_writes.len() as u64,
        "число вызовов synthesized_by_read не равно числу 460 читателя",
    );
    sample
}

fn clip_render_cross(trial: &Trial<'_>) -> Sample {
    let mut sample = Sample::new("clip.render.cross");
    let (Some(owner), Some(reader)) = (trial.child("clip-owner"), trial.child("clip-reader")) else {
        sample.undecided(2, "имитатор не сообщил об обоих дочерних процессах");
        return sample;
    };
    let read_pairs = reads(&mut sample, trial, reader, &|i, s| next_sequence(s, i));
    for (_, event) in &read_pairs {
        if let Item::Clipboard(ClipboardCall::Read { owner: got, .. }) = &event.item {
            match got {
                Some(g) => sample.expect(4, *g == owner, key_note("463: владелец", *g, owner)),
                None => sample.fail(5, "463 не называет владельца, хотя окно владельца было живо"),
            }
        }
    }
    let owner_steps = trial.steps_of(owner.pid);
    let write_pairs = writes(&mut sample, trial, owner);
    let render_steps: Vec<usize> = owner_steps
        .iter()
        .enumerate()
        .filter(|(_, s)| s.api == SET_DATA && s.args.get("in").is_some())
        .map(|(i, _)| i)
        .collect();
    if render_steps.is_empty() {
        sample.undecided(5, "имитатор не записал шаг отрисовки");
    }
    let first_read = read_pairs.first().map(|(_, e)| e.time);
    for index in &render_steps {
        match (write_pairs.iter().find(|(i, _)| i == index), first_read) {
            (Some((_, render)), Some(read)) => {
                let gap = ticks_to_ms(i128::from(render.time) - i128::from(read));
                sample.expect(5, render.time >= read, "460 отрисовки пришло раньше вызвавшего его 463");
                sample.expect(5, gap <= RENDER_WINDOW_MS, "460 отрисовки пришло позже 50 мс после чтения");
            }
            _ => sample.missing(5, "нет чтения или 460 отрисовки"),
        }
    }
    let calls = lab_calls(trial);
    let (records, _) = normalize(&calls);
    let (reads_kept, writes_kept) = conserved(&records, &calls);
    sample.expect(5, reads_kept, NOT_CONSERVED_READS);
    sample.expect(5, writes_kept, NOT_CONSERVED_WRITES);
    let class_calls = |want: ClipboardWriteClass| -> u64 {
        records
            .iter()
            .map(|o| match &o.kind {
                ObservationKind::ClipboardWrite { writer, class, calls, .. } if *writer == owner && *class == want => {
                    u64::from(*calls)
                }
                _ => 0,
            })
            .sum()
    };
    let announcements = trial.steps(owner.pid, SET_DATA).len().saturating_sub(render_steps.len()) as u64;
    sample.expect(
        5,
        class_calls(ClipboardWriteClass::Render) == render_steps.len() as u64,
        "отрисовка для чужого чтения классифицирована не как render",
    );
    sample.expect(
        5,
        class_calls(ClipboardWriteClass::Write) == announcements,
        "объявление отложенного формата классифицировано не как write",
    );
    let reader_writes =
        records.iter().any(|o| matches!(&o.kind, ObservationKind::ClipboardWrite { writer, .. } if *writer == reader));
    sample.expect(5, !reader_writes, "у читателя появилась запись");
    sample
}

// ---------------------------------------------------------------- keyboard

fn hooks(trial: &Trial<'_>) -> Vec<Sample> {
    let sim = trial.sim_key();
    let steps = trial.steps(sim.pid, "SetWindowsHookExW");
    let logged: Vec<&&SimStep> =
        steps.iter().filter(|s| s.ok || s.last_error.is_some_and(|e| HOOK_ERRORS_LOGGED.contains(&e))).collect();
    let events = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_SET_WINDOWS_HOOK, sim.pid);
    let row = match (trial.kind, steps.first()) {
        (Kind::KbdHookFail, Some(s)) if s.last_error.is_some_and(|e| HOOK_ERRORS_LOGGED.contains(&e)) => {
            "kbd.hook.failed_logged"
        }
        (Kind::KbdHookFail, _) => "kbd.hook.failed_unlogged",
        (_, Some(s)) => match arg_i64(s, "id_hook") {
            Some(13) => "kbd.hook.ll",
            Some(2) => "kbd.hook.keyboard",
            Some(3) => "kbd.hook.getmessage",
            Some(14) => "kbd.hook.mouse_ll",
            _ => "kbd.hook.other",
        },
        (_, None) => "kbd.hook.other",
    };
    let mut sample = Sample::new(row);
    if logged.is_empty() {
        sample.absence("1002 для вызова, отклонённого ранней проверкой", events.len());
        return vec![sample];
    }
    // UnhookWindowsHookEx is invisible: exactly one 1002 per logged call.
    sample.presence("1002 на каждый SetWindowsHookEx", logged.len(), events.len());
    for (step, event) in logged.iter().zip(events.iter()) {
        sample.count(event);
        delta(&mut sample, step, event);
        if let Item::Observation(kind @ ObservationKind::WindowsHook { process, hook_type, module, succeeded, .. }) =
            &event.item
        {
            identify_weak(&mut sample, trial, *process, sim);
            let want_type = arg_i64(step, "id_hook");
            sample.expect(5, want_type == Some(i64::from(*hook_type)), "1002: тип хука не совпадает с вызовом");
            sample.expect(5, *succeeded == step.ok, "1002: признак успеха не совпадает с результатом вызова");
            sample.expect(5, module.is_none(), "1002 называет модуль, хотя модуль хука — сам исполняемый файл");
            let want_cap = call_sees_keystrokes(*hook_type, module.as_deref()).then_some(Capability::KbdHook);
            sample.expect(5, kind.capability() == want_cap, "модель выводит для этого хука другую возможность");
        }
    }
    vec![sample]
}

fn raw_input(trial: &Trial<'_>) -> Sample {
    let sim = trial.sim_key();
    let steps = trial.steps(sim.pid, "RegisterRawInputDevices");
    let sink = steps.iter().any(|s| arg_i64(s, "flags").is_some_and(|f| f & i64::from(RIDEV_INPUTSINK) != 0));
    let mut sample = Sample::new(if sink { "kbd.raw.sink" } else { "kbd.raw" });
    let events = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_REGISTER_RAW_INPUT, sim.pid);
    sample.presence("1001 на каждый RegisterRawInputDevices (и снятие)", steps.len(), events.len());
    for (step, event) in steps.iter().zip(events.iter()) {
        sample.count(event);
        delta(&mut sample, step, event);
        if let Item::Observation(
            kind @ ObservationKind::RawInputRegistration { process, usage_page, usage, flags, succeeded, .. },
        ) = &event.item
        {
            sample.expect(4, *process == sim, key_note("1001: процесс", *process, sim));
            let same_args = arg_i64(step, "usage_page") == Some(i64::from(*usage_page))
                && arg_i64(step, "usage") == Some(i64::from(*usage))
                && arg_i64(step, "flags") == Some(i64::from(*flags));
            sample.expect(5, same_args, "1001: страница, usage или флаги не совпадают с вызовом");
            sample.expect(5, *succeeded == step.ok, "1001: признак успеха не совпадает с результатом вызова");
            if flags & RIDEV_REMOVE != 0 {
                sample.expect(
                    5,
                    !covers_keyboard(*usage_page, *usage, *flags),
                    "снятие регистрации классифицировано как регистрация клавиатуры",
                );
                sample.expect(5, kind.capability().is_none(), "снятие регистрации отнесено к возможности kbd.raw");
            } else {
                sample.expect(5, covers_keyboard(*usage_page, *usage, *flags), "регистрация клавиатуры не распознана");
                sample.expect(5, in_background(*flags) == sink, "неверно определена фоновая регистрация (sink)");
                sample.expect(
                    5,
                    kind.capability() == Some(Capability::KbdRaw),
                    "регистрация клавиатуры не отнесена к возможности kbd.raw",
                );
            }
        }
    }
    sample
}

/// 1003 is written at the next keyboard event, so a run without one has
/// nothing to judge: no sample, and the row stays "not exercised".
fn polling(trial: &Trial<'_>) -> Option<Sample> {
    let sim = trial.sim_key();
    let events = trial.events(Provider::Win32k, r13_etw::win32k::EVENT_GET_ASYNC_KEY_STATE, sim.pid);
    if events.is_empty() {
        return None;
    }
    let mut sample = Sample::new("kbd.poll");
    sample.pass(2);
    sample.pass(3);
    let calls_made = trial
        .steps(sim.pid, "GetAsyncKeyState")
        .first()
        .and_then(|s| result_field(s, "calls_made"))
        .and_then(Value::as_u64);
    for event in events {
        sample.count(event);
        if let Item::Observation(ObservationKind::KeyStatePolling { process, background_calls, .. }) = &event.item {
            identify_weak(&mut sample, trial, *process, sim);
            let plausible = *background_calls >= 2 && calls_made.is_none_or(|c| u64::from(*background_calls) <= c);
            sample.expect(5, plausible, "1003: число вызовов меньше 2 или больше сделанных");
        }
    }
    Some(sample)
}

fn hotkey(trial: &Trial<'_>) -> Sample {
    let mut sample = Sample::new("kbd.hotkey");
    let mut ids = r13_etw::win32k::ALL_EVENT_IDS.to_vec();
    ids.sort_unstable();
    let events = trial.lab_win32k(&ids);
    sample.absence("события Win32k от RegisterHotKey / UnregisterHotKey", events.len());
    sample
}

// ---------------------------------------------------------------- processes

fn image_is_simulator(image: &str) -> bool {
    image.to_ascii_lowercase().ends_with("\\r13-sim.exe")
}

fn processes(trial: &Trial<'_>) -> Vec<Sample> {
    let sim = trial.sim_key();
    let mut out = Vec::new();

    let mut rundown = Sample::new("proc.rundown");
    let seen_probe = trial.seen.iter().find_map(|e| match &e.item {
        Item::Observation(ObservationKind::ProcessSeen { process, image, .. })
            if e.provider == Provider::KernelProcess && process.pid == trial.probe.pid =>
        {
            Some((e, *process, image.to_ascii_lowercase().ends_with("\\r13-probe.exe")))
        }
        _ => None,
    });
    match seen_probe {
        Some((event, process, image_ok)) => {
            rundown.presence("событие перечня для зонда", 1, 1);
            rundown.count(event);
            rundown.expect(4, process == trial.probe, key_note("перечень: процесс", process, trial.probe));
            rundown.expect(5, image_ok, "образ в событии перечня — не исполняемый файл зонда");
        }
        None => rundown.presence("событие перечня для зонда", 1, 0),
    }
    out.push(rundown);

    let mut start = Sample::new("proc.start");
    match trial.start_of(sim.pid) {
        Some((event, ObservationKind::ProcessStarted { process, parent, creator, image, .. })) => {
            start.presence("событие запуска имитатора", 1, 1);
            start.count(event);
            start.step_to_event_ms.push(event.time_ms().saturating_sub(trial.spawned_utc_ms));
            start.expect(4, *process == sim, key_note("событие запуска", *process, sim));
            start.expect(5, *parent == Some(trial.probe), "родитель — не точный процесс зонда");
            start.expect(5, *creator == Some(trial.probe), "создатель — не точный процесс зонда");
            start.expect(5, image_is_simulator(image), "образ — не исполняемый файл имитатора");
        }
        _ => start.presence("событие запуска имитатора", 1, 0),
    }
    out.push(start);

    let mut exit = Sample::new("proc.exit");
    let exited = |key: ProcessKey| {
        trial.seen.iter().find_map(|e| match &e.item {
            Item::Observation(ObservationKind::ProcessExited { process, exit_code })
                if e.provider == Provider::KernelProcess && process.pid == key.pid =>
            {
                Some((e, *process, *exit_code))
            }
            _ => None,
        })
    };
    let mut want_exits = 1;
    let mut got_exits = 0;
    if let Some((event, process, code)) = exited(sim) {
        got_exits += 1;
        exit.count(event);
        exit.expect(4, process == sim, key_note("событие завершения", process, sim));
        exit.expect(5, code == u32::try_from(trial.sim_exit).ok(), "код выхода не совпадает с кодом имитатора");
    }

    if !trial.report.children.is_empty() {
        let mut child_start = Sample::new("proc.start.child");
        let mut got = 0;
        for child in &trial.report.children {
            let key = ProcessKey::new(child.pid, child.process_created_filetime);
            if let Some((event, ObservationKind::ProcessStarted { process, parent, creator, image, .. })) =
                trial.start_of(child.pid)
            {
                got += 1;
                child_start.count(event);
                let create_step = trial.report.steps.iter().find(|s| {
                    s.pid == sim.pid
                        && s.api == "CreateProcessW"
                        && result_field(s, "pid").and_then(Value::as_u64) == Some(u64::from(child.pid))
                });
                if let Some(step) = create_step {
                    delta(&mut child_start, step, event);
                }
                child_start.expect(4, *process == key, key_note("запуск дочернего", *process, key));
                child_start.expect(5, *parent == Some(sim), "родитель дочернего — не точный процесс имитатора");
                child_start.expect(5, *creator == Some(sim), "создатель дочернего — не точный процесс имитатора");
                child_start.expect(5, image_is_simulator(image), "образ дочернего — не исполняемый файл имитатора");
            }
            let wait = trial.report.steps.iter().find(|s| {
                s.pid == sim.pid && s.api == "WaitForSingleObject" && arg_i64(s, "pid") == Some(i64::from(child.pid))
            });
            want_exits += 1;
            if let Some((event, process, code)) = exited(key) {
                got_exits += 1;
                exit.count(event);
                exit.expect(4, process == key, key_note("завершение дочернего", process, key));
                let want_code = wait.and_then(|s| result_field(s, "exit_code")).and_then(Value::as_u64);
                exit.expect(
                    5,
                    code.map(u64::from) == want_code,
                    "код выхода дочернего не совпадает с отчётом имитатора",
                );
                if let Some(exit_ft) = wait.and_then(|s| result_field(s, "exit_filetime")).and_then(Value::as_u64) {
                    exit.step_to_event_ms.push(ticks_to_ms(i128::from(event.time) - i128::from(exit_ft)));
                }
            }
        }
        child_start.presence("событие запуска на каждый дочерний процесс", trial.report.children.len(), got);
        out.push(child_start);
    }
    exit.presence("событие завершения на каждый процесс опыта", want_exits, got_exits);
    out.push(exit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_etw::win32k::{
        EVENT_READ_CLIPBOARD, EVENT_REGISTER_RAW_INPUT, EVENT_SET_WINDOWS_HOOK, EVENT_WRITE_CLIPBOARD,
    };
    use r13_sim::report::ChildProcess;
    use serde_json::json;

    const T0: u64 = 134_410_000_000_000_000;
    const PROBE: ProcessKey = ProcessKey::new(100, T0 - 1_000_000);
    const SIM: ProcessKey = ProcessKey::new(200, T0);
    const CHILD_A: ProcessKey = ProcessKey::new(300, T0 + 100_000);
    const CHILD_B: ProcessKey = ProcessKey::new(400, T0 + 200_000);

    fn ms(ft: u64) -> i64 {
        filetime_to_unix_ms(ft)
    }

    fn step(pid: u32, api: &str, args: Value, result: Option<Value>, ok: bool, at: u64) -> SimStep {
        SimStep { pid, api: api.into(), args, result, ok, last_error: None, at_utc_ms: ms(at), part: None }
    }

    fn report(steps: Vec<SimStep>, children: &[(ProcessKey, &str)]) -> Report {
        Report {
            scenario: "test".into(),
            pid: SIM.pid,
            process_created_filetime: SIM.created,
            started_utc_ms: ms(T0),
            finished_utc_ms: ms(T0) + 100,
            steps,
            children: children
                .iter()
                .map(|(k, role)| ChildProcess { pid: k.pid, process_created_filetime: k.created, role: (*role).into() })
                .collect(),
            interactive_clipboard_unchanged: Some(true),
            notes: Vec::new(),
        }
    }

    fn seen(provider: Provider, id: u16, time: u64, item: Item) -> Seen {
        Seen { provider, id, version: 0, header_pid: 0, time, arrived: time + 5_000_000, item }
    }

    fn read(caller: ProcessKey, owner: Option<ProcessKey>, sequence: u32, at: u64) -> Seen {
        seen(
            Provider::Win32k,
            EVENT_READ_CLIPBOARD,
            at,
            Item::Clipboard(ClipboardCall::Read { caller, owner, sequence, at }),
        )
    }

    fn write(process: ProcessKey, at: u64) -> Seen {
        seen(Provider::Win32k, EVENT_WRITE_CLIPBOARD, at, Item::Clipboard(ClipboardCall::Set { process, at }))
    }

    fn started(process: ProcessKey, parent: ProcessKey, at: u64) -> Seen {
        seen(
            Provider::KernelProcess,
            1,
            at,
            Item::Observation(ObservationKind::ProcessStarted {
                process,
                parent: Some(parent),
                creator: Some(parent),
                image: "C:\\lab\\r13-sim.exe".into(),
                session: 1,
            }),
        )
    }

    fn exited(process: ProcessKey, code: u32, at: u64) -> Seen {
        seen(
            Provider::KernelProcess,
            2,
            at,
            Item::Observation(ObservationKind::ProcessExited { process, exit_code: Some(code) }),
        )
    }

    fn rundown_probe() -> Seen {
        seen(
            Provider::KernelProcess,
            15,
            T0 - 10,
            Item::Observation(ObservationKind::ProcessSeen {
                process: PROBE,
                parent: None,
                image: "C:\\lab\\r13-probe.exe".into(),
                session: 1,
            }),
        )
    }

    fn trial<'a>(kind: Kind, report: &'a Report, seen: &'a [Seen]) -> Trial<'a> {
        Trial { kind, report, sim_exit: 0, seen, probe: PROBE, spawned_utc_ms: ms(T0) }
    }

    fn sample<'s>(samples: &'s [Sample], row: &str) -> &'s Sample {
        samples.iter().find(|s| s.row == row).unwrap_or_else(|| panic!("no sample {row}: {samples:?}"))
    }

    fn all_pass(s: &Sample) -> bool {
        s.checks.iter().all(|c| c.outcome == Outcome::Pass)
    }

    fn has(s: &Sample, f: fn(&Outcome) -> bool) -> bool {
        s.checks.iter().any(|c| f(&c.outcome))
    }

    fn locale_report() -> Report {
        report(
            vec![
                step(
                    SIM.pid,
                    "GetClipboardSequenceNumber",
                    json!({"when": "before"}),
                    Some(json!({"sequence": 7191})),
                    true,
                    T0,
                ),
                step(SIM.pid, "OpenClipboard", json!({}), None, true, T0 + 10_000),
                step(SIM.pid, "GetClipboardData", json!({"format": 16}), None, true, T0 + 20_000),
                step(SIM.pid, "CloseClipboard", json!({}), None, true, T0 + 30_000),
            ],
            &[],
        )
    }

    fn base_events() -> Vec<Seen> {
        vec![rundown_probe(), started(SIM, PROBE, T0 - 5), exited(SIM, 0, T0 + 900_000)]
    }

    #[test]
    fn interactive_read_with_matching_event_passes_every_step() {
        let r = locale_report();
        let mut events = base_events();
        events.push(read(SIM, Some(ProcessKey::new(9, 9)), 7191, T0 + 20_100));
        let samples = evaluate(&trial(Kind::ClipReadInteractive, &r, &events));
        let s = sample(&samples, "clip.read.interactive");
        assert!(all_pass(s), "{s:?}");
        assert_eq!(s.events, 1);
        assert_eq!(s.step_to_event_ms, vec![0]);
        assert_eq!(s.delivery_ms, vec![500]);
        for step in 2..=5 {
            assert!(s.checks.iter().any(|c| c.step == step), "step {step}");
        }
        for row in ["proc.rundown", "proc.start", "proc.exit"] {
            assert!(all_pass(sample(&samples, row)), "{row}: {samples:?}");
        }
    }

    #[test]
    fn interactive_read_missing_wrong_key_wrong_sequence_and_extra_events() {
        let r = locale_report();
        let s = evaluate(&trial(Kind::ClipReadInteractive, &r, &base_events()));
        let s = sample(&s, "clip.read.interactive");
        assert!(has(s, |o| matches!(o, Outcome::Missing(_))) && !has(s, |o| matches!(o, Outcome::Fail(_))), "{s:?}");

        let mut events = base_events();
        events.push(read(ProcessKey::new(SIM.pid, SIM.created + 1), None, 7190, T0 + 20_100));
        let s = evaluate(&trial(Kind::ClipReadInteractive, &r, &events));
        let s = sample(&s, "clip.read.interactive");
        let fails: Vec<_> = s.checks.iter().filter(|c| matches!(c.outcome, Outcome::Fail(_))).map(|c| c.step).collect();
        assert_eq!(fails, vec![4, 5], "{s:?}");
        let note = format!("{:?}", s.checks);
        assert!(note.contains("PID совпадает — да, время создания совпадает — нет"), "{note}");
        assert!(!note.contains("200"), "notes never carry PIDs: {note}");

        let mut events = base_events();
        events.push(read(SIM, None, 7191, T0 + 20_100));
        events.push(read(SIM, None, 7191, T0 + 20_200));
        let s = evaluate(&trial(Kind::ClipReadInteractive, &r, &events));
        assert!(
            sample(&s, "clip.read.interactive")
                .checks
                .iter()
                .any(|c| c.step == 2 && matches!(c.outcome, Outcome::Fail(_)))
        );

        let mut events = base_events();
        events.push(read(SIM, None, 7191, T0 + 20_100));
        events.push(write(SIM, T0 + 20_200));
        let s = evaluate(&trial(Kind::ClipReadInteractive, &r, &events));
        assert!(has(sample(&s, "clip.read.interactive"), |o| matches!(o, Outcome::Fail(m) if m.contains("460"))));
    }

    #[test]
    fn foreign_events_are_ignored() {
        let r = locale_report();
        let mut events = base_events();
        events.push(read(SIM, None, 7191, T0 + 20_100));
        events.push(read(ProcessKey::new(77, 1), None, 7191, T0 + 20_150));
        events.push(write(ProcessKey::new(77, 1), T0 + 20_160));
        let s = evaluate(&trial(Kind::ClipReadInteractive, &r, &events));
        assert!(all_pass(sample(&s, "clip.read.interactive")));
    }

    #[test]
    fn invisible_calls_must_produce_nothing() {
        let r = report(vec![step(SIM.pid, "OpenClipboard", json!({}), None, true, T0)], &[]);
        let mut events = base_events();
        events.push(read(ProcessKey::new(77, 1), None, 1, T0 + 1));
        let s = evaluate(&trial(Kind::ClipInvisible, &r, &events));
        assert!(all_pass(sample(&s, "clip.invisible")));
        events.push(read(SIM, None, 1, T0 + 2));
        let s = evaluate(&trial(Kind::ClipInvisible, &r, &events));
        assert!(has(sample(&s, "clip.invisible"), |o| matches!(o, Outcome::Fail(_))));
    }

    fn isolated_report() -> Report {
        let c = CHILD_A.pid;
        let seq = |n: u64, at| step(c, "GetClipboardSequenceNumber", json!({}), Some(json!({"sequence": n})), true, at);
        report(
            vec![
                step(c, "SetClipboardData", json!({"format": 13}), None, true, T0 + 10_000),
                seq(5, T0 + 20_000),
                step(c, "GetClipboardData", json!({"format": 13}), None, true, T0 + 30_000),
                seq(5, T0 + 40_000),
                step(c, "EmptyClipboard", json!({}), None, true, T0 + 50_000),
                step(c, "SetClipboardData", json!({"format": 13}), None, true, T0 + 60_000),
                seq(11, T0 + 70_000),
                step(c, "GetClipboardData", json!({"format": 13}), None, true, T0 + 80_000),
                step(c, "SetClipboardData", json!({"in": "WM_RENDERFORMAT handler"}), None, true, T0 + 80_000),
                step(c, "GetClipboardData", json!({"format": 13}), None, true, T0 + 90_000),
                seq(11, T0 + 95_000),
                step(
                    SIM.pid,
                    "WaitForSingleObject",
                    json!({"pid": c}),
                    Some(json!({"exit_code": 0, "exit_filetime": T0 + 99_000})),
                    true,
                    T0 + 99_000,
                ),
            ],
            &[(CHILD_A, "clip-isolated")],
        )
    }

    fn isolated_events(render_after_read: bool) -> Vec<Seen> {
        let mut e = base_events();
        e.push(started(CHILD_A, SIM, T0 + 5_000));
        e.push(exited(CHILD_A, 0, T0 + 99_500));
        e.push(write(CHILD_A, T0 + 10_100));
        e.push(read(CHILD_A, Some(CHILD_A), 5, T0 + 30_100));
        e.push(write(CHILD_A, T0 + 60_100));
        e.push(read(CHILD_A, Some(CHILD_A), 11, T0 + 80_100));
        e.push(write(CHILD_A, if render_after_read { T0 + 80_200 } else { T0 + 80_050 }));
        e.push(read(CHILD_A, Some(CHILD_A), 11, T0 + 90_100));
        e
    }

    #[test]
    fn isolated_writes_reads_and_self_render() {
        let r = isolated_report();
        let events = isolated_events(true);
        let samples = evaluate(&trial(Kind::ClipIsolated, &r, &events));
        for row in ["clip.write.private", "clip.read.self", "clip.render.self", "proc.start.child", "proc.exit"] {
            assert!(all_pass(sample(&samples, row)), "{row}: {:?}", sample(&samples, row));
        }
        assert_eq!(sample(&samples, "clip.write.private").events, 3);
        assert_eq!(sample(&samples, "clip.read.self").events, 3);
        assert_eq!(sample(&samples, "proc.exit").step_to_event_ms, vec![0]);

        let events = isolated_events(false);
        let samples = evaluate(&trial(Kind::ClipIsolated, &r, &events));
        assert!(has(sample(&samples, "clip.render.self"), |o| matches!(o, Outcome::Fail(m) if m.contains("раньше"))));
    }

    #[test]
    fn isolated_extra_event_for_empty_clipboard_is_a_failure() {
        let r = isolated_report();
        let mut events = isolated_events(true);
        events.push(write(CHILD_A, T0 + 50_100));
        let samples = evaluate(&trial(Kind::ClipIsolated, &r, &events));
        let s = sample(&samples, "clip.write.private");
        assert!(s.checks.iter().any(|c| c.step == 2 && matches!(c.outcome, Outcome::Fail(_))), "{s:?}");
    }

    fn relay_report(owner_alive: bool) -> Report {
        let owner_pid = if owner_alive { json!(CHILD_A.pid) } else { Value::Null };
        report(
            vec![
                step(CHILD_A.pid, "SetClipboardData", json!({"format": 13}), None, true, T0 + 10_000),
                step(
                    CHILD_B.pid,
                    "GetClipboardOwner",
                    json!({}),
                    Some(json!({"owner_pid": owner_pid})),
                    true,
                    T0 + 20_000,
                ),
                step(CHILD_B.pid, "GetClipboardData", json!({"format": 13}), None, true, T0 + 30_000),
                step(
                    CHILD_B.pid,
                    "GetClipboardSequenceNumber",
                    json!({}),
                    Some(json!({"sequence": 5})),
                    true,
                    T0 + 40_000,
                ),
            ],
            &[(CHILD_A, "clip-owner"), (CHILD_B, "clip-reader")],
        )
    }

    #[test]
    fn relay_owner_is_the_exact_owner_process_or_none() {
        let r = relay_report(true);
        let mut events = base_events();
        events.push(write(CHILD_A, T0 + 10_100));
        events.push(read(CHILD_B, Some(CHILD_A), 5, T0 + 30_100));
        let samples = evaluate(&trial(Kind::ClipRelay, &r, &events));
        assert!(all_pass(sample(&samples, "clip.read.owner")), "{samples:?}");

        let mut wrong = events.clone();
        if let Some(Item::Clipboard(ClipboardCall::Read { owner, .. })) = wrong.last_mut().map(|e| &mut e.item) {
            *owner = Some(ProcessKey::new(CHILD_A.pid, 1));
        }
        let samples = evaluate(&trial(Kind::ClipRelay, &r, &wrong));
        assert!(
            sample(&samples, "clip.read.owner")
                .checks
                .iter()
                .any(|c| c.step == 4 && matches!(c.outcome, Outcome::Fail(_)))
        );

        let r = relay_report(false);
        let mut events = base_events();
        events.push(write(CHILD_A, T0 + 10_100));
        events.push(read(CHILD_B, None, 5, T0 + 30_100));
        let samples = evaluate(&trial(Kind::ClipRelayOwnerGone, &r, &events));
        assert!(all_pass(sample(&samples, "clip.read.owner_gone")), "{samples:?}");
        events.pop();
        events.push(read(CHILD_B, Some(CHILD_A), 5, T0 + 30_100));
        let samples = evaluate(&trial(Kind::ClipRelayOwnerGone, &r, &events));
        assert!(has(sample(&samples, "clip.read.owner_gone"), |o| matches!(o, Outcome::Fail(_))));
    }

    fn conversion_report() -> Report {
        report(
            vec![
                step(CHILD_A.pid, "SetClipboardData", json!({"format": 13}), None, true, T0 + 10_000),
                step(
                    CHILD_B.pid,
                    "GetClipboardOwner",
                    json!({}),
                    Some(json!({"owner_pid": CHILD_A.pid})),
                    true,
                    T0 + 20_000,
                ),
                step(CHILD_B.pid, "GetClipboardData", json!({"format": 13}), None, true, T0 + 30_000),
                step(CHILD_B.pid, "GetClipboardData", json!({"format": 1}), None, true, T0 + 40_000),
                step(
                    CHILD_B.pid,
                    "GetClipboardSequenceNumber",
                    json!({}),
                    Some(json!({"sequence": 5})),
                    true,
                    T0 + 50_000,
                ),
            ],
            &[(CHILD_A, "clip-owner"), (CHILD_B, "clip-reader")],
        )
    }

    #[test]
    fn conversion_read_is_synthesized_by_read() {
        let r = conversion_report();
        let mut events = base_events();
        events.push(write(CHILD_A, T0 + 10_100));
        events.push(read(CHILD_B, Some(CHILD_A), 5, T0 + 30_100));
        events.push(read(CHILD_B, Some(CHILD_A), 5, T0 + 40_100));
        events.push(write(CHILD_B, T0 + 40_102));
        let samples = evaluate(&trial(Kind::ClipRelayConversion, &r, &events));
        let s = sample(&samples, "clip.read.conversion");
        assert!(all_pass(s), "{s:?}");
        assert_eq!(s.events, 4);

        // The reader's 460 far after its read is no longer a conversion.
        if let Some(last) = events.last_mut() {
            *last = write(CHILD_B, T0 + 40_100 + 20 * TICKS_PER_MS);
        }
        let samples = evaluate(&trial(Kind::ClipRelayConversion, &r, &events));
        assert!(has(sample(&samples, "clip.read.conversion"), |o| matches!(o, Outcome::Fail(m) if m.contains("5 мс"))));

        // No reader 460 at all.
        events.pop();
        let samples = evaluate(&trial(Kind::ClipRelayConversion, &r, &events));
        assert!(has(sample(&samples, "clip.read.conversion"), |o| matches!(o, Outcome::Missing(_))));
    }

    #[test]
    fn cross_process_render_is_classed_render() {
        let r = report(
            vec![
                step(
                    CHILD_A.pid,
                    "SetClipboardData",
                    json!({"data": "null (delayed rendering)"}),
                    None,
                    true,
                    T0 + 10_000,
                ),
                step(
                    CHILD_B.pid,
                    "GetClipboardOwner",
                    json!({}),
                    Some(json!({"owner_pid": CHILD_A.pid})),
                    true,
                    T0 + 20_000,
                ),
                step(CHILD_B.pid, "GetClipboardData", json!({"format": 13}), None, true, T0 + 30_000),
                step(
                    CHILD_B.pid,
                    "GetClipboardSequenceNumber",
                    json!({}),
                    Some(json!({"sequence": 5})),
                    true,
                    T0 + 40_000,
                ),
                step(
                    CHILD_A.pid,
                    "SetClipboardData",
                    json!({"in": "WM_RENDERFORMAT handler"}),
                    None,
                    true,
                    T0 + 30_000,
                ),
            ],
            &[(CHILD_A, "clip-owner"), (CHILD_B, "clip-reader")],
        );
        let mut events = base_events();
        events.push(write(CHILD_A, T0 + 10_100));
        events.push(read(CHILD_B, Some(CHILD_A), 5, T0 + 30_100));
        events.push(write(CHILD_A, T0 + 30_300));
        let samples = evaluate(&trial(Kind::ClipRelayRender, &r, &events));
        let s = sample(&samples, "clip.render.cross");
        assert!(all_pass(s), "{s:?}");
        assert_eq!(s.events, 3);

        // A render 200 ms after the read is not a render for that read.
        if let Some(last) = events.last_mut() {
            *last = write(CHILD_A, T0 + 30_100 + 200 * TICKS_PER_MS);
        }
        let samples = evaluate(&trial(Kind::ClipRelayRender, &r, &events));
        assert!(has(sample(&samples, "clip.render.cross"), |o| matches!(o, Outcome::Fail(_))));
    }

    fn hook_report(id: i64, ok: bool, error: Option<u32>) -> Report {
        let mut s = step(SIM.pid, "SetWindowsHookExW", json!({"id_hook": id}), None, ok, T0 + 10_000);
        s.last_error = error;
        report(vec![s, step(SIM.pid, "UnhookWindowsHookEx", json!({}), None, true, T0 + 20_000)], &[])
    }

    fn hook_event(hook_type: i32, succeeded: bool, exact: bool) -> Seen {
        let process = if exact { SIM } else { ProcessKey::weak(SIM.pid) };
        seen(
            Provider::Win32k,
            EVENT_SET_WINDOWS_HOOK,
            T0 + 10_050,
            Item::Observation(ObservationKind::WindowsHook {
                process,
                hook_type,
                module: None,
                succeeded,
                repeats: None,
            }),
        )
    }

    #[test]
    fn hooks_are_identified_through_the_process_start_event() {
        for (id, row) in
            [(13, "kbd.hook.ll"), (2, "kbd.hook.keyboard"), (3, "kbd.hook.getmessage"), (14, "kbd.hook.mouse_ll")]
        {
            let r = hook_report(id, true, None);
            let mut events = base_events();
            events.push(hook_event(i32::try_from(id).unwrap_or_default(), true, false));
            let samples = evaluate(&trial(Kind::KbdHook, &r, &events));
            assert!(all_pass(sample(&samples, row)), "{row}: {samples:?}");
            // Without the start event the PID-only identity stays undecided.
            events.retain(|e| e.id != 1);
            let samples = evaluate(&trial(Kind::KbdHook, &r, &events));
            assert!(has(sample(&samples, row), |o| matches!(o, Outcome::Undecided(_))));
        }
    }

    #[test]
    fn failed_hooks_logged_or_not_by_error() {
        let r = hook_report(13, false, Some(1429));
        let mut events = base_events();
        events.push(hook_event(13, false, false));
        let samples = evaluate(&trial(Kind::KbdHookFail, &r, &events));
        assert!(all_pass(sample(&samples, "kbd.hook.failed_logged")), "{samples:?}");

        let r = hook_report(99, false, Some(1426));
        let samples = evaluate(&trial(Kind::KbdHookFail, &r, &base_events()));
        assert!(all_pass(sample(&samples, "kbd.hook.failed_unlogged")), "{samples:?}");
        let mut events = base_events();
        events.push(hook_event(99, false, false));
        let samples = evaluate(&trial(Kind::KbdHookFail, &r, &events));
        assert!(has(sample(&samples, "kbd.hook.failed_unlogged"), |o| matches!(o, Outcome::Fail(_))));
    }

    fn raw_event(flags: u32, at: u64) -> Seen {
        seen(
            Provider::Win32k,
            EVENT_REGISTER_RAW_INPUT,
            at,
            Item::Observation(ObservationKind::RawInputRegistration {
                process: SIM,
                usage_page: 1,
                usage: 6,
                flags,
                windows: 1,
                visible_windows: 0,
                succeeded: true,
            }),
        )
    }

    #[test]
    fn raw_input_registration_and_removal() {
        for (sink, row) in [(false, "kbd.raw"), (true, "kbd.raw.sink")] {
            let flags: i64 = if sink { 256 } else { 0 };
            let r = report(
                vec![
                    step(
                        SIM.pid,
                        "RegisterRawInputDevices",
                        json!({"usage_page": 1, "usage": 6, "flags": flags}),
                        None,
                        true,
                        T0 + 10_000,
                    ),
                    step(
                        SIM.pid,
                        "RegisterRawInputDevices",
                        json!({"usage_page": 1, "usage": 6, "flags": 1}),
                        None,
                        true,
                        T0 + 20_000,
                    ),
                ],
                &[],
            );
            let mut events = base_events();
            events.push(raw_event(u32::try_from(flags).unwrap_or_default(), T0 + 10_010));
            events.push(raw_event(1, T0 + 20_010));
            let samples = evaluate(&trial(Kind::KbdRaw, &r, &events));
            assert!(all_pass(sample(&samples, row)), "{row}: {samples:?}");
            assert_eq!(sample(&samples, row).events, 2);
            events.pop();
            let samples = evaluate(&trial(Kind::KbdRaw, &r, &events));
            assert!(has(sample(&samples, row), |o| matches!(o, Outcome::Missing(_))));
        }
    }

    #[test]
    fn polling_without_1003_has_no_sample_and_with_it_is_judged() {
        let r = report(
            vec![step(SIM.pid, "GetAsyncKeyState", json!({}), Some(json!({"calls_made": 200})), true, T0 + 10_000)],
            &[],
        );
        let samples = evaluate(&trial(Kind::KbdPoll, &r, &base_events()));
        assert!(samples.iter().all(|s| s.row != "kbd.poll"));
        let mut events = base_events();
        events.push(seen(
            Provider::Win32k,
            r13_etw::win32k::EVENT_GET_ASYNC_KEY_STATE,
            T0 + 50_000,
            Item::Observation(ObservationKind::KeyStatePolling {
                process: ProcessKey::weak(SIM.pid),
                background_calls: 150,
                ms_since_last_key: Some(300),
            }),
        ));
        let samples = evaluate(&trial(Kind::KbdPoll, &r, &events));
        assert!(all_pass(sample(&samples, "kbd.poll")), "{samples:?}");
    }

    #[test]
    fn hotkey_must_be_silent() {
        let r = report(vec![step(SIM.pid, "RegisterHotKey", json!({}), None, true, T0)], &[]);
        let samples = evaluate(&trial(Kind::Hotkey, &r, &base_events()));
        assert!(all_pass(sample(&samples, "kbd.hotkey")));
    }

    #[test]
    fn process_rows_check_parent_creator_image_and_exit_codes() {
        let r = report(
            vec![
                step(SIM.pid, "CreateProcessW", json!({}), Some(json!({"pid": CHILD_A.pid})), true, T0 + 10_000),
                step(
                    SIM.pid,
                    "WaitForSingleObject",
                    json!({"pid": CHILD_A.pid}),
                    Some(json!({"exit_code": 0, "exit_filetime": T0 + 900_000})),
                    true,
                    T0 + 20_000,
                ),
            ],
            &[(CHILD_A, "short-lived")],
        );
        let mut events = base_events();
        events.push(started(CHILD_A, SIM, T0 + 10_100));
        events.push(exited(CHILD_A, 0, T0 + 900_100));
        let samples = evaluate(&trial(Kind::ShortLived, &r, &events));
        for row in ["proc.rundown", "proc.start", "proc.start.child", "proc.exit"] {
            assert!(all_pass(sample(&samples, row)), "{row}: {samples:?}");
        }
        assert_eq!(sample(&samples, "proc.exit").events, 2);

        // A child whose parent is not the simulator, and a wrong exit code.
        let mut wrong = events.clone();
        wrong.retain(|e| !(e.id == 1 && e.subject() == Some(CHILD_A)) && !(e.id == 2 && e.subject() == Some(CHILD_A)));
        wrong.push(started(CHILD_A, PROBE, T0 + 10_100));
        wrong.push(exited(CHILD_A, 5, T0 + 900_100));
        let samples = evaluate(&trial(Kind::ShortLived, &r, &wrong));
        assert!(has(sample(&samples, "proc.start.child"), |o| matches!(o, Outcome::Fail(_))));
        assert!(has(sample(&samples, "proc.exit"), |o| matches!(o, Outcome::Fail(_))));

        // No rundown of the probe.
        let samples = evaluate(&trial(Kind::ShortLived, &r, &events[1..]));
        assert!(has(sample(&samples, "proc.rundown"), |o| matches!(o, Outcome::Missing(_))));
    }

    #[test]
    fn notes_are_capped() {
        let mut s = Sample::new("x");
        for _ in 0..MAX_NOTES_PER_SAMPLE + 5 {
            s.fail(5, "n");
            s.pass(5);
        }
        assert_eq!(s.checks.iter().filter(|c| c.outcome != Outcome::Pass).count(), MAX_NOTES_PER_SAMPLE);
        assert_eq!(s.notes_dropped, 5);
    }

    #[test]
    fn time_helpers() {
        assert_eq!(filetime_to_unix_ms(FILETIME_UNIX_EPOCH + 12_345_678), 1234);
        assert_eq!(filetime_to_unix_ms(0), 0);
        assert_eq!(ticks_to_ms(-1), -1);
        assert_eq!(ticks_to_ms(19_999), 1);
        assert_eq!(ticks_to_ms(i128::MAX), i64::MAX);
    }
}
