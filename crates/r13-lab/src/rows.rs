//! The matrix rows: catalogue, aggregation over repetitions, row state
//! (pure, fully tested).
//!
//! # Row state algorithm
//!
//! Input per row: its [`RowSpec`], the samples of every *valid* repetition of
//! the scenarios that feed it (module [`crate::evaluate`]), how many
//! repetitions were run and how many were valid, and the schema results of the
//! events the row relies on.
//!
//! 1. Step 1 (schema) is `pass` when every event the row relies on has a
//!    verified schema, `fail` when one of them is missing or lacks a field the
//!    adapter reads, `n/a` when the row relies on no ETW event.
//! 2. Steps 2..=5: `fail` if any check of that step failed in any sample;
//!    `pass` if every sample has a check of that step and all passed;
//!    `partial` if some check was missing or undecided; `n/a` if no sample has
//!    a check of that step.
//! 3. State, first match wins:
//!    1. `failed`: step 1 or any check failed. A contradiction in one
//!       repetition is enough: the product assumption is wrong on this build
//!       (or the probe is), and repetition does not make it right.
//!    2. `not_exercised`: no sample. Either the row has no scenario (the lab
//!       fact comes from an earlier script, named in `reference`), no
//!       repetition was valid, or the row is optional and the event did not
//!       occur (1003 needs a key event the probe never causes).
//!    3. `not_observed`: every sample misses its expected event (step 2).
//!    4. `partial`: some check missing or undecided in some sample (also: the
//!       event came in some repetitions only, which is flakiness).
//!    5. `verified`.
//! 4. Notes: the distinct non-pass messages with how many samples had them,
//!    at most [`MAX_ROW_NOTES`]; then the reference, then invalid-repetition
//!    reasons.
//!
//! A row whose expectation is [`Expect::Verified`] and whose state is not
//! `verified` makes `r13-probe` exit with 1. [`Expect::Optional`] rows never
//! do: their absence is by design.

use serde::{Deserialize, Serialize};

use crate::evaluate::{Outcome, Provider, Sample};
use crate::schema::SchemaResult;

/// Largest number of notes a row keeps.
pub const MAX_ROW_NOTES: usize = 8;

/// Marker in [`RowSpec::scenarios`]: the row is fed by every scenario.
pub const EVERY_SCENARIO: &str = "*";

/// Area of a row (the Markdown groups rows by it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    /// Ladder step 1 only.
    Schema,
    /// Win32k clipboard events.
    Clipboard,
    /// Win32k keyboard-related events.
    Keyboard,
    /// Kernel-Process events.
    Process,
    /// WFP, merged from `wfp-deny-retry.json` and `wfp-inbound-watch.json`.
    Network,
    /// The service end to end, merged from `e2e-service.json`.
    Service,
}

impl Area {
    /// Russian heading of the area.
    pub const fn title(self) -> &'static str {
        match self {
            Area::Schema => "Схемы событий",
            Area::Clipboard => "Буфер обмена",
            Area::Keyboard => "Клавиатура",
            Area::Process => "Процессы",
            Area::Network => "Сеть (WFP)",
            Area::Service => "Служба целиком",
        }
    }
}

/// What a row is expected to reach on this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    /// `verified`; anything else fails the run (exit 1).
    Verified,
    /// May stay `not_exercised` by design; never fails the run.
    Optional,
}

/// Row state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Every applicable step passed in every valid repetition.
    Verified,
    /// Something is missing or undecided (the note says what).
    Partial,
    /// The expected event never arrived.
    NotObserved,
    /// Not tried in this run (no scenario, no valid repetition, or optional).
    NotExercised,
    /// A check was contradicted: the product assumption is wrong on this build.
    Failed,
}

impl State {
    /// Russian label.
    pub const fn label(self) -> &'static str {
        match self {
            State::Verified => "подтверждено",
            State::Partial => "частично",
            State::NotObserved => "не наблюдалось",
            State::NotExercised => "не проверялось",
            State::Failed => "опровергнуто",
        }
    }
}

/// One ladder step of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    /// Passed.
    Pass,
    /// Contradicted.
    Fail,
    /// Missing or undecided somewhere.
    Partial,
    /// Not applicable or not tried.
    NotApplicable,
}

impl Mark {
    /// One-character cell for the Markdown table.
    pub const fn cell(self) -> &'static str {
        match self {
            Mark::Pass => "✓",
            Mark::Fail => "✗",
            Mark::Partial => "~",
            Mark::NotApplicable => "–",
        }
    }
}

/// An ETW event a row relies on.
pub type EventRef = (Provider, u16);

/// Static description of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowSpec {
    /// Stable id.
    pub id: &'static str,
    /// Area.
    pub area: Area,
    /// Russian title.
    pub title: &'static str,
    /// Probe scenarios that feed it ([`EVERY_SCENARIO`] = all; empty = none).
    pub scenarios: &'static [&'static str],
    /// Events whose schema it relies on.
    pub events: &'static [EventRef],
    /// Expected outcome.
    pub expect: Expect,
    /// Where the lab fact comes from when this run does not exercise the row.
    pub reference: Option<&'static str>,
}

const W: Provider = Provider::Win32k;
const K: Provider = Provider::KernelProcess;

const fn row(
    id: &'static str,
    area: Area,
    title: &'static str,
    scenarios: &'static [&'static str],
    events: &'static [EventRef],
) -> RowSpec {
    RowSpec { id, area, title, scenarios, events, expect: Expect::Verified, reference: None }
}

const fn reference_row(
    id: &'static str,
    area: Area,
    title: &'static str,
    scenarios: &'static [&'static str],
    events: &'static [EventRef],
    reference: &'static str,
) -> RowSpec {
    RowSpec { id, area, title, scenarios, events, expect: Expect::Optional, reference: Some(reference) }
}

/// Every live row (schema and merged rows are built by their modules).
pub const ROWS: &[RowSpec] = &[
    row(
        "clip.read.interactive",
        Area::Clipboard,
        "Чтение CF_LOCALE в интерактивной станции → 463",
        &["clip-read-locale"],
        &[(W, 463)],
    ),
    row(
        "clip.read.failed",
        Area::Clipboard,
        "Неудачное чтение (формата нет) → 463",
        &["clip-read-missing"],
        &[(W, 463)],
    ),
    row(
        "clip.invisible",
        Area::Clipboard,
        "Открытие, проверка форматов, слушатель, номер последовательности → событий нет",
        &["clip-probe-noread"],
        &[(W, 459), (W, 460), (W, 463)],
    ),
    row(
        "clip.write.private",
        Area::Clipboard,
        "SetClipboardData → 460 на каждый вызов; EmptyClipboard невидим",
        &["clip-isolated"],
        &[(W, 460)],
    ),
    row(
        "clip.read.self",
        Area::Clipboard,
        "Чтение своих данных → 463, владелец = читатель, номер последовательности станции",
        &["clip-isolated"],
        &[(W, 463)],
    ),
    row(
        "clip.render.self",
        Area::Clipboard,
        "Отложенная отрисовка своим процессом → 463, затем 460 (класс write)",
        &["clip-isolated"],
        &[(W, 460), (W, 463)],
    ),
    row(
        "clip.read.owner",
        Area::Clipboard,
        "Чтение чужих данных → 463 с точным процессом владельца",
        &["clip-relay"],
        &[(W, 460), (W, 463)],
    ),
    row(
        "clip.read.owner_gone",
        Area::Clipboard,
        "Владелец завершился до чтения → 463 без владельца",
        &["clip-relay-owner-exits"],
        &[(W, 460), (W, 463)],
    ),
    row(
        "clip.read.conversion",
        Area::Clipboard,
        "Чтение CF_TEXT при записанном CF_UNICODETEXT → 463 и 460 читателя (класс synthesized_by_read)",
        &["clip-relay-ansi"],
        &[(W, 460), (W, 463)],
    ),
    row(
        "clip.render.cross",
        Area::Clipboard,
        "Отложенная отрисовка для чужого чтения → 463 читателя, затем 460 владельца (класс render)",
        &["clip-relay-render"],
        &[(W, 460), (W, 463)],
    ),
    reference_row(
        "clip.write.denied",
        Area::Clipboard,
        "Запись, запрещённая ограничением задания → 460 и 459",
        &[],
        &[(W, 459), (W, 460)],
        "нужно задание с ограничением UI, имитатор его не создаёт; факт из lab/scripts/q1b-clipboard-uilimit.ps1 (findings Q1)",
    ),
    row(
        "kbd.hook.ll",
        Area::Keyboard,
        "WH_KEYBOARD_LL → 1002; снятие хука невидимо",
        &["kbd-hook-ll"],
        &[(W, 1002), (K, 1)],
    ),
    row("kbd.hook.keyboard", Area::Keyboard, "WH_KEYBOARD → 1002", &["kbd-hook-keyboard"], &[(W, 1002), (K, 1)]),
    row("kbd.hook.getmessage", Area::Keyboard, "WH_GETMESSAGE → 1002", &["kbd-hook-getmessage"], &[(W, 1002), (K, 1)]),
    row(
        "kbd.hook.mouse_ll",
        Area::Keyboard,
        "WH_MOUSE_LL → 1002, но не клавиатурная возможность",
        &["kbd-hook-mouse-ll"],
        &[(W, 1002), (K, 1)],
    ),
    row(
        "kbd.hook.failed_logged",
        Area::Keyboard,
        "Отказ SetWindowsHookEx в ядре (ошибка 1429) → 1002 с признаком неуспеха",
        &["kbd-hook-fail-global-only"],
        &[(W, 1002), (K, 1)],
    ),
    row(
        "kbd.hook.failed_unlogged",
        Area::Keyboard,
        "Отказ на ранней проверке (ошибка 1426) → события нет",
        &["kbd-hook-fail-invalid-id"],
        &[(W, 1002)],
    ),
    row(
        "kbd.raw",
        Area::Keyboard,
        "RegisterRawInputDevices: регистрация и снятие → два 1001; снятие распознано",
        &["kbd-raw"],
        &[(W, 1001)],
    ),
    row(
        "kbd.raw.sink",
        Area::Keyboard,
        "RegisterRawInputDevices с RIDEV_INPUTSINK → 1001, фоновая регистрация",
        &["kbd-raw-sink"],
        &[(W, 1001)],
    ),
    reference_row(
        "kbd.poll",
        Area::Keyboard,
        "Опрос GetAsyncKeyState → 1003 только при следующем событии клавиатуры",
        &["kbd-poll"],
        &[(W, 1003), (K, 1)],
        "1003 пишется лишь при следующем нажатии или отпускании клавиши, а зонд клавиш не нажимает; факт из lab/scripts/q4-getasynckeystate.ps1 (findings Q4)",
    ),
    row(
        "kbd.hotkey",
        Area::Keyboard,
        "RegisterHotKey / UnregisterHotKey → событий нет",
        &["hotkey"],
        &[(W, 1001), (W, 1002), (W, 1003)],
    ),
    reference_row(
        "kbd.winevent",
        Area::Keyboard,
        "SetWinEventHook → 1000",
        &[],
        &[(W, 1000)],
        "сценария имитатора нет; факт из lab/scripts/q5-q6-hooks-hotkey.ps1 (findings Q5)",
    ),
    row(
        "proc.rundown",
        Area::Process,
        "Перечень процессов при подключении → зонд с точным ключом",
        &[EVERY_SCENARIO],
        &[(K, 15)],
    ),
    row(
        "proc.start",
        Area::Process,
        "Запуск имитатора → точный ключ; родитель и создатель = зонд",
        &[EVERY_SCENARIO],
        &[(K, 1)],
    ),
    row(
        "proc.start.child",
        Area::Process,
        "Запуск дочернего процесса → родитель и создатель = имитатор",
        &[
            "clip-isolated",
            "clip-relay",
            "clip-relay-owner-exits",
            "clip-relay-ansi",
            "clip-relay-render",
            "short-lived",
        ],
        &[(K, 1)],
    ),
    row(
        "proc.exit",
        Area::Process,
        "Завершение процессов опыта → точный ключ и код выхода",
        &[EVERY_SCENARIO],
        &[(K, 2)],
    ),
];

/// The live row with this id.
pub fn spec(id: &str) -> Option<&'static RowSpec> {
    ROWS.iter().find(|r| r.id == id)
}

/// Repetition counts of a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repetitions {
    /// Repetitions of the feeding scenarios that were run.
    pub run: u32,
    /// Of those, with a valid capture.
    pub valid: u32,
    /// Valid repetitions that produced a sample for this row.
    pub sampled: u32,
    /// Samples in which every check passed.
    pub passed: u32,
}

/// Smallest and largest value of a measurement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// Smallest.
    pub min: i64,
    /// Largest.
    pub max: i64,
}

impl Range {
    /// The range of the values, `None` when there are none.
    pub fn of(values: impl IntoIterator<Item = i64>) -> Option<Range> {
        values.into_iter().fold(None, |acc, v| match acc {
            None => Some(Range { min: v, max: v }),
            Some(r) => Some(Range { min: r.min.min(v), max: r.max.max(v) }),
        })
    }
}

/// The five ladder steps of a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ladder {
    /// Step 1: the schema exists.
    pub schema: Mark,
    /// Step 2: the event occurs.
    pub occurs: Mark,
    /// Step 3: the event reaches a real-time session without driver or PPL.
    pub received: Mark,
    /// Step 4: the process is identified (PID and creation time).
    pub process: Mark,
    /// Step 5: the semantics are measured.
    pub semantics: Mark,
}

impl Ladder {
    /// All five marks, step 1 first.
    pub const fn marks(&self) -> [Mark; 5] {
        [self.schema, self.occurs, self.received, self.process, self.semantics]
    }

    /// Every step `n/a`.
    pub const NONE: Ladder = Ladder {
        schema: Mark::NotApplicable,
        occurs: Mark::NotApplicable,
        received: Mark::NotApplicable,
        process: Mark::NotApplicable,
        semantics: Mark::NotApplicable,
    };
}

/// One matrix row, as written to `matrix.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowResult {
    /// Stable id.
    pub id: String,
    /// Area.
    pub area: Area,
    /// Russian title.
    pub title: String,
    /// Probe scenarios that feed it.
    pub scenarios: Vec<String>,
    /// Expected outcome.
    pub expect: Expect,
    /// Resulting state.
    pub state: State,
    /// Per-step marks.
    pub ladder: Ladder,
    /// Repetition counts.
    pub repetitions: Repetitions,
    /// Lab-process events counted for this row, all repetitions together.
    pub events: u64,
    /// Event time minus the simulator's step time, milliseconds.
    pub step_to_event_ms: Option<Range>,
    /// Arrival at the consumer minus event time, milliseconds.
    pub delivery_ms: Option<Range>,
    /// Russian notes.
    pub notes: Vec<String>,
}

impl RowResult {
    /// Whether this row makes the run fail (exit code 1).
    pub fn is_shortfall(&self) -> bool {
        self.expect == Expect::Verified && self.state != State::Verified
    }
}

/// Step 1 of a row from the schema results.
pub fn schema_mark(events: &[EventRef], schemas: &[SchemaResult]) -> Mark {
    if events.is_empty() {
        return Mark::NotApplicable;
    }
    let mut all = true;
    for (provider, id) in events {
        match schemas.iter().find(|s| s.provider == *provider && s.id == *id) {
            Some(s) if s.verified => {}
            Some(_) => return Mark::Fail,
            None => all = false,
        }
    }
    if all { Mark::Pass } else { Mark::NotApplicable }
}

fn step_mark(samples: &[&Sample], step: u8) -> Mark {
    let mut any = false;
    let mut every_sample_has_it = true;
    let mut partial = false;
    for sample in samples {
        let mut has = false;
        for check in sample.checks.iter().filter(|c| c.step == step) {
            has = true;
            match check.outcome {
                Outcome::Fail(_) => return Mark::Fail,
                Outcome::Missing(_) | Outcome::Undecided(_) => partial = true,
                Outcome::Pass => {}
            }
        }
        any |= has;
        every_sample_has_it &= has;
    }
    match (any, partial || !every_sample_has_it) {
        (false, _) => Mark::NotApplicable,
        (true, true) => Mark::Partial,
        (true, false) => Mark::Pass,
    }
}

fn note_of(outcome: &Outcome) -> Option<&str> {
    match outcome {
        Outcome::Pass => None,
        Outcome::Fail(m) | Outcome::Missing(m) | Outcome::Undecided(m) => Some(m),
    }
}

/// Repetition facts of the scenarios that feed a row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepFacts {
    /// Repetitions run.
    pub run: u32,
    /// Repetitions with a valid capture.
    pub valid: u32,
    /// Distinct reasons of invalid repetitions.
    pub invalid_reasons: Vec<String>,
}

/// Aggregates one live row (algorithm in the module documentation).
pub fn aggregate(spec: &RowSpec, samples: &[&Sample], reps: &RepFacts, schemas: &[SchemaResult]) -> RowResult {
    let ladder = Ladder {
        schema: schema_mark(spec.events, schemas),
        occurs: step_mark(samples, 2),
        received: step_mark(samples, 3),
        process: step_mark(samples, 4),
        semantics: step_mark(samples, 5),
    };
    let passed = samples.iter().filter(|s| s.checks.iter().all(|c| c.outcome == Outcome::Pass)).count();
    let any_fail = ladder.marks().contains(&Mark::Fail);
    let all_missing = !samples.is_empty()
        && samples.iter().all(|s| s.checks.iter().any(|c| c.step == 2 && matches!(c.outcome, Outcome::Missing(_))));
    let state = if any_fail {
        State::Failed
    } else if samples.is_empty() {
        State::NotExercised
    } else if all_missing {
        State::NotObserved
    } else if passed < samples.len() {
        State::Partial
    } else {
        State::Verified
    };

    let mut notes: Vec<(String, u32)> = Vec::new();
    let mut dropped = 0u32;
    for sample in samples {
        let mut seen_here: Vec<&str> = Vec::new();
        for note in sample.checks.iter().filter_map(|c| note_of(&c.outcome)) {
            if seen_here.contains(&note) {
                continue;
            }
            seen_here.push(note);
            if let Some((_, count)) = notes.iter_mut().find(|(n, _)| n == note) {
                *count += 1;
            } else if notes.len() < MAX_ROW_NOTES {
                notes.push((note.to_string(), 1));
            } else {
                dropped += 1;
            }
        }
        dropped = dropped.saturating_add(sample.notes_dropped);
    }
    let sampled = samples.len();
    let mut texts: Vec<String> = notes
        .into_iter()
        .map(|(n, count)| if sampled > 1 { format!("{n} (в {count} из {sampled} повторов)") } else { n })
        .collect();
    if dropped > 0 {
        texts.push(format!("ещё {dropped} замечаний опущено"));
    }
    if state == State::NotExercised {
        if let Some(reference) = spec.reference {
            texts.push(reference.to_string());
        } else if spec.scenarios.is_empty() {
            texts.push("сценария нет".to_string());
        } else if reps.valid == 0 {
            texts.push("ни одного действительного повтора".to_string());
        }
    }
    if reps.valid < reps.run {
        let reasons = reps.invalid_reasons.join("; ");
        texts.push(format!("недействительных повторов: {} из {} ({reasons})", reps.run - reps.valid, reps.run));
    }

    RowResult {
        id: spec.id.to_string(),
        area: spec.area,
        title: spec.title.to_string(),
        scenarios: spec.scenarios.iter().map(|s| (*s).to_string()).collect(),
        expect: spec.expect,
        state,
        ladder,
        repetitions: Repetitions {
            run: reps.run,
            valid: reps.valid,
            sampled: u32::try_from(sampled).unwrap_or(u32::MAX),
            passed: u32::try_from(passed).unwrap_or(u32::MAX),
        },
        events: samples.iter().map(|s| u64::from(s.events)).sum(),
        step_to_event_ms: Range::of(samples.iter().flat_map(|s| s.step_to_event_ms.iter().copied())),
        delivery_ms: Range::of(samples.iter().flat_map(|s| s.delivery_ms.iter().copied())),
        notes: texts,
    }
}

/// Counts of rows per state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// `verified` rows.
    pub verified: u32,
    /// `partial` rows.
    pub partial: u32,
    /// `not_observed` rows.
    pub not_observed: u32,
    /// `not_exercised` rows.
    pub not_exercised: u32,
    /// `failed` rows.
    pub failed: u32,
    /// Rows expected `verified` that are not.
    pub shortfalls: u32,
}

impl Summary {
    /// Counts the rows.
    pub fn of(rows: &[RowResult]) -> Summary {
        let mut s = Summary::default();
        for r in rows {
            let slot = match r.state {
                State::Verified => &mut s.verified,
                State::Partial => &mut s.partial,
                State::NotObserved => &mut s.not_observed,
                State::NotExercised => &mut s.not_exercised,
                State::Failed => &mut s.failed,
            };
            *slot += 1;
            if r.is_shortfall() {
                s.shortfalls += 1;
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluate::Check;

    fn sample(checks: &[(u8, Outcome)]) -> Sample {
        Sample {
            row: "kbd.raw",
            checks: checks.iter().map(|(step, outcome)| Check { step: *step, outcome: outcome.clone() }).collect(),
            events: 2,
            step_to_event_ms: vec![0, 1],
            delivery_ms: vec![900],
            notes_dropped: 0,
        }
    }

    fn pass_all() -> Sample {
        sample(&[(2, Outcome::Pass), (3, Outcome::Pass), (4, Outcome::Pass), (5, Outcome::Pass)])
    }

    fn schema_ok() -> Vec<SchemaResult> {
        vec![SchemaResult::test_verified(Provider::Win32k, 1001)]
    }

    fn reps(run: u32, valid: u32) -> RepFacts {
        RepFacts { run, valid, invalid_reasons: if valid < run { vec!["потери".into()] } else { Vec::new() } }
    }

    fn spec_raw() -> &'static RowSpec {
        spec("kbd.raw").unwrap_or(&ROWS[0])
    }

    #[test]
    fn verified_when_everything_passes() {
        let (a, b) = (pass_all(), pass_all());
        let r = aggregate(spec_raw(), &[&a, &b], &reps(2, 2), &schema_ok());
        assert_eq!(r.state, State::Verified);
        assert_eq!(r.ladder.marks(), [Mark::Pass; 5]);
        assert_eq!(r.events, 4);
        assert_eq!(r.step_to_event_ms, Some(Range { min: 0, max: 1 }));
        assert!(r.notes.is_empty());
        assert!(!r.is_shortfall());
    }

    #[test]
    fn one_contradiction_fails_the_row() {
        let a = pass_all();
        let b = sample(&[(2, Outcome::Pass), (4, Outcome::Fail("ключ".into()))]);
        let r = aggregate(spec_raw(), &[&a, &b], &reps(2, 2), &schema_ok());
        assert_eq!(r.state, State::Failed);
        assert_eq!(r.ladder.process, Mark::Fail);
        assert_eq!(r.notes, vec!["ключ (в 1 из 2 повторов)".to_string()]);
        assert!(r.is_shortfall());
    }

    #[test]
    fn missing_everywhere_is_not_observed_and_somewhere_is_partial() {
        let m = sample(&[(2, Outcome::Missing("нет".into())), (3, Outcome::Missing("нет".into()))]);
        let r = aggregate(spec_raw(), &[&m, &m], &reps(2, 2), &schema_ok());
        assert_eq!(r.state, State::NotObserved);
        let p = pass_all();
        let r = aggregate(spec_raw(), &[&p, &m], &reps(2, 2), &schema_ok());
        assert_eq!(r.state, State::Partial);
        assert_eq!(r.ladder.occurs, Mark::Partial);
        let u = sample(&[(2, Outcome::Pass), (4, Outcome::Undecided("?".into()))]);
        assert_eq!(aggregate(spec_raw(), &[&u], &reps(1, 1), &schema_ok()).state, State::Partial);
    }

    #[test]
    fn no_samples_is_not_exercised_with_the_reason() {
        let r = aggregate(spec_raw(), &[], &reps(3, 0), &schema_ok());
        assert_eq!(r.state, State::NotExercised);
        assert!(r.notes.iter().any(|n| n.contains("ни одного")), "{:?}", r.notes);
        assert!(r.notes.iter().any(|n| n.contains("3 из 3")), "{:?}", r.notes);
        assert!(r.is_shortfall());
        let poll = spec("kbd.poll").unwrap_or(&ROWS[0]);
        let r = aggregate(poll, &[], &reps(3, 3), &schema_ok());
        assert_eq!(r.state, State::NotExercised);
        assert!(!r.is_shortfall());
        assert!(r.notes.iter().any(|n| n.contains("q4-getasynckeystate")));
    }

    #[test]
    fn schema_failure_fails_the_row_and_unknown_schema_is_not_applicable() {
        let bad = vec![SchemaResult::test_failed(Provider::Win32k, 1001)];
        let a = pass_all();
        assert_eq!(aggregate(spec_raw(), &[&a], &reps(1, 1), &bad).state, State::Failed);
        let r = aggregate(spec_raw(), &[&a], &reps(1, 1), &[]);
        assert_eq!(r.ladder.schema, Mark::NotApplicable);
        assert_eq!(r.state, State::Verified);
    }

    #[test]
    fn notes_are_capped_and_counted() {
        let checks: Vec<(u8, Outcome)> =
            (0..MAX_ROW_NOTES + 3).map(|i| (5, Outcome::Undecided(format!("n{i}")))).collect();
        let s = sample(&checks);
        let r = aggregate(spec_raw(), &[&s], &reps(1, 1), &schema_ok());
        assert_eq!(r.notes.len(), MAX_ROW_NOTES + 1);
        assert!(r.notes.last().is_some_and(|n| n.contains("ещё 3")));
    }

    #[test]
    fn catalogue_is_consistent() {
        for (i, r) in ROWS.iter().enumerate() {
            assert!(ROWS[..i].iter().all(|o| o.id != r.id), "duplicate {}", r.id);
            for s in r.scenarios {
                assert!(*s == EVERY_SCENARIO || crate::scenarios::find(s).is_some(), "{}: {s}", r.id);
            }
            assert_eq!(r.expect == Expect::Optional, r.reference.is_some(), "{}", r.id);
        }
    }

    #[test]
    fn summary_counts_states_and_shortfalls() {
        let a = pass_all();
        let rows = vec![
            aggregate(spec_raw(), &[&a], &reps(1, 1), &schema_ok()),
            aggregate(spec_raw(), &[], &reps(1, 0), &schema_ok()),
        ];
        let s = Summary::of(&rows);
        assert_eq!((s.verified, s.not_exercised, s.shortfalls), (1, 1, 1));
    }

    #[test]
    fn range_of_values() {
        assert_eq!(Range::of([]), None);
        assert_eq!(Range::of([3, -1, 2]), Some(Range { min: -1, max: 3 }));
    }
}
