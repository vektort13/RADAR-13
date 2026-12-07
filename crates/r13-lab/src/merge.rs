//! Rows merged from other experiments' result files (pure, tested).
//!
//! # `wfp-deny-retry.json`
//!
//! Written by the WFP experiment; it has a `checks` array of
//! `{"check": "<id>", "pass": bool}` and a `verdict`. Checks are grouped by
//! the prefix of their id into rows ([`WFP_GROUPS`]); a row is `verified` when
//! it has at least one check and all passed, `failed` when one failed. Checks
//! that match no group go to `net.wfp.other`, which exists only if there are
//! any. Ladder steps per group are fixed by what the group's checks test.
//! Delivery times (`event_delivery.delivery_after_engine_timestamp_us`) are
//! shown on the blocking row. Nothing else of the file is copied: the matrix
//! needs no more, and the file's paths (relative to the repository root since
//! the experiment's privacy guard, `r13-wfp/examples/wfp_deny_retry.rs`)
//! still name this computer's build layout.
//!
//! The runtime layer ids the experiment recorded (check
//! [`LAYER_CHECK`]) are compared with the constants of the current
//! `r13-wfp` ([`layers_match`]); a mismatch means the result predates a change
//! of those constants, and the blocking row is then at most `partial`.
//!
//! # `e2e-service.json`
//!
//! Optional. When present and of the same shape (`checks`, `verdict`) it
//! becomes the row `service.e2e`; when absent the row is `not_exercised`; when
//! present but unreadable the row is `failed` with the parse error.
//!
//! The script writes a top-level `"verdict": "pass"` only when every check
//! passed and its privacy guard found nothing, `"fail"` otherwise. The row
//! agrees with that verdict ([`e2e_row`]):
//!
//! | checks | `verdict` | row |
//! |---|---|---|
//! | one failed | any | `failed` (a `pass` verdict is noted as contradicting) |
//! | all passed | `pass` | `verified` |
//! | all passed | `fail` | `failed`: the script failed for a reason outside its checks |
//! | all passed | absent or another value | at most `partial`: the file predates the verdict or is not the script's |
//!
//! # `wfp-inbound-watch.json`
//!
//! Optional. Written by the inbound-drop watch of `r13-wfp`
//! (`examples/wfp_inbound_watch.rs`, schema [`INBOUND_SCHEMA`]): drops of
//! filters that are not RADAR-13's, watched with the engine's port-scanning
//! drop keyword (`0x20`) as found and with it set, the inbound unicast ones
//! fed to the port-scan detector. The file becomes the row [`INBOUND_ROW`]
//! (`net.wfp.inbound_scan`). Absent, the row is `not_exercised` and optional;
//! unreadable (also: malformed, see below), it is `failed` with the reason,
//! as for `e2e-service.json`.
//!
//! Fields read ([`parse_inbound`]). Every other field is ignored, so a later
//! file that only adds fields is read the same way:
//!
//! | field | use |
//! |---|---|
//! | `schema` | absent or [`INBOUND_SCHEMA`]; another value refuses the file (it is another experiment's) |
//! | `version` | which detector `scan_detector.alerts_by_scope_kind` belongs to (table below) |
//! | `verdict`, `checks[].check`, `checks[].pass` | as for the other files ([`parse`]); the experiment's `internal_consistency` assertions are not checks and are not read (they are in its verdict) |
//! | `b_port_scanning_bit_set.passive.by_origin_direction["port_scan_prevention/inbound"]` | inbound drops of Windows' port-scanning prevention in the bit-on phase: the drops that are reported only while the bit is set. A map without that key means 0 (the experiment writes no zero entries) |
//! | `b_port_scanning_bit_set.passive.drops` | every drop of the bit-on phase (note) |
//! | [`REPLY_SHAPED_KEY`] (`reply_shaped_drops`), searched as below | reply-shaped drops of the bit-on phase (note); absent, the note does not mention them |
//! | `b_port_scanning_bit_set.passive.delivery_latency.min_ms` and `max_ms` | the row's delivery range: from the drop's engine time to its arrival at the subscriber |
//! | `scan_detector.with_reply_rule.alerts_by_scope_kind` | alerts of the detector fed with the reply-shape rule (note) |
//! | `scan_detector.without_reply_rule.alerts_by_scope_kind` | alerts of the detector fed without it (note) |
//! | `scan_detector.alerts_by_scope_kind` | alerts of the detector that `version` names, unless that detector's own map above is present (note) |
//!
//! Each alert map gives its sum and the sums of the keys that start with
//! `internet/` and `lan/`. The top-level map's detector changed with the
//! experiment's result version ([`ReplyRule`]):
//!
//! | `version` | `scan_detector.alerts_by_scope_kind` is the detector |
//! |---|---|
//! | 1 | without the reply-shape rule (the only one; the rule did not exist) |
//! | 2, 3 | with the rule (the one without it is under `without_reply_rule`) |
//! | absent or another value | unstated: the note says so |
//!
//! The note always names the detector, so that two rows of different
//! versions are never read as the same detector seeing fewer scans. Neither
//! detector of the experiment has the service's gateway allowlist or hourly
//! rate caps: the counts are the detector's, not what the service journals.
//!
//! `null` counts as absent. A field of the fixed paths above that is present
//! with another type (a section that is not an object, a count or a version
//! that is not a whole number ≥ 0, a latency that is not a whole number)
//! refuses the file: a malformed file gives a `failed` row, never a guessed
//! count. No text of the file except check ids and the verdict reaches the
//! matrix: alert keys are only compared with the two scope prefixes, never
//! copied.
//!
//! The reply-shaped count (late replies to this computer's own traffic: TCP
//! or UDP from a remote port on the rule's list, 1 to 1023, 3478, 5349 or
//! 19302, to a local port in the Windows dynamic range; the rule
//! `r13_analytics::scan::is_reply_shaped`) is written by result versions 2
//! and 3 at `b_port_scanning_bit_set.reply_shaped_drops` (and under
//! `scan_detector.reply_shape_rule`). It is a subset of every drop of the
//! phase, **not** of the port-scanning prevention's drops (a firewall rule
//! can drop a late reply too), and those drops were not fed to the detector
//! with the rule; the note says both. The reader still searches for it
//! rather than reading one path: it takes the first whole number ≥ 0 named
//! [`REPLY_SHAPED_KEY`] in this order: the bit-on section
//! ([`BIT_ON_SECTION`]) itself (where versions 2 and 3 put it), its child
//! objects, their child objects, then the same three levels of
//! `scan_detector`; siblings in key order (alphabetical: this workspace's
//! `serde_json` keeps maps sorted). A value of another type under that name
//! is skipped, not refused (it may be a breakdown), and the search goes on;
//! deeper levels are not searched. The older count
//! `fed_attempts_late_reply_shaped` follows another shape rule (any
//! protocol, remote port 0 included, no STUN ports) and is deliberately not
//! read.
//!
//! State, first match wins ([`inbound_row`]):
//!
//! | # | condition | row |
//! |---|---|---|
//! | 1 | a check failed | `failed` (a `pass` verdict is noted as contradicting) |
//! | 2 | `verdict` is `fail` | `failed`: the experiment failed for a reason outside its checks |
//! | 3 | no checks | `not_exercised` |
//! | 4 | the bit-on phase recorded 0 inbound drops of the port-scanning prevention | `not_observed`: the source was never seen delivering (also when the verdict is absent) |
//! | 5 | `verdict` absent or another value | `partial`: the file predates the verdict or is not the experiment's |
//! | 6 | no bit-on phase, or it has no drops by origin and direction | `partial`: the deciding count is unknown |
//! | 7 | checks beyond [`MAX_MERGED_CHECKS`] | `partial` |
//! | 8 | otherwise: `verdict` `pass`, every check passed, at least one such drop | `verified` |
//!
//! The note gives the counts read: drops of the bit-on phase with the
//! reply-shaped ones among them (when present), its inbound drops of the
//! port-scanning prevention, and the alerts of each detector read, named by
//! its variant (all, internet, LAN).
//!
//! Ladder ([`INBOUND_STEPS`]): step 2 (the drops occur), step 3 (they reach an
//! administrator's net-event subscription without a driver), step 5 (their
//! origin is told apart and the detector judges them). Step 4 is not
//! applicable: the transport-layer discards of the port-scanning prevention
//! name no application.
//!
//! What this row does NOT prove: the counts come from one watch window on one
//! computer and depend on how exposed it is, so 0 alerts in a quiet window is
//! not a failure and an alert is not a measured attack; the detector's
//! thresholds are not calibrated by it; the alerts are those of the
//! experiment's bare detectors (no gateway allowlist, no rate cap), not
//! records the service journaled. The service's own routing (which drops it
//! feeds, reply-shaped drops left out, the hourly caps, the minute
//! summaries) is covered **only by its unit and scenario tests**: the
//! service has not run live with the reply-shape rule, the caps have never
//! been reached live, and `e2e-service.json` (written under model v4,
//! before the rule) covers the source's health and `ctl scan-events`, not
//! the routing. Whether the keyword survives a BFE restart or a reboot is
//! not measured.
//!
//! # Limits
//!
//! Files over [`MAX_RESULT_FILE_BYTES`] are refused; at most
//! [`MAX_MERGED_CHECKS`] checks are read, the rest is counted and makes the
//! affected rows `partial`. Count sums saturate at `u64::MAX`.

use serde_json::Value;

use crate::rows::{Area, Expect, Ladder, Mark, Range, Repetitions, RowResult, State};

/// Largest result file read.
pub const MAX_RESULT_FILE_BYTES: u64 = 8 << 20;

/// Largest number of checks read from one file.
pub const MAX_MERGED_CHECKS: usize = 1024;

/// File name of the WFP experiment result.
pub const WFP_FILE: &str = "wfp-deny-retry.json";

/// File name of the service end-to-end result.
pub const E2E_FILE: &str = "e2e-service.json";

/// File name of the inbound-drop watch result.
pub const INBOUND_FILE: &str = "wfp-inbound-watch.json";

/// `schema` of the inbound-drop watch result.
pub const INBOUND_SCHEMA: &str = "radar13.lab.wfp_inbound_watch";

/// Id of the row made from [`INBOUND_FILE`].
pub const INBOUND_ROW: &str = "net.wfp.inbound_scan";

/// Russian title of [`INBOUND_ROW`].
pub const INBOUND_TITLE: &str = "Входящие пакеты, тихо сброшенные защитой Windows от сканирования портов \
                                 при включённом бите 0x20 → сетевые события и детектор сканов";

/// Ladder steps 2..=5 the inbound-drop watch covers (step 4 is not
/// applicable: these drops name no application).
pub const INBOUND_STEPS: [bool; 4] = [true, true, false, true];

/// Section of the inbound-drop watch result with the bit-on phase.
pub const BIT_ON_SECTION: &str = "b_port_scanning_bit_set";

/// Key, in the bit-on phase's `passive.by_origin_direction`, of the inbound
/// drops of Windows' port-scanning prevention.
pub const SCAN_PREVENTION_INBOUND: &str = "port_scan_prevention/inbound";

/// Name of the reply-shaped drop count in the inbound-drop watch result.
pub const REPLY_SHAPED_KEY: &str = "reply_shaped_drops";

/// A group of WFP checks that becomes one row.
#[derive(Clone, Copy, Debug)]
pub struct WfpGroup {
    /// Row id.
    pub id: &'static str,
    /// Russian title.
    pub title: &'static str,
    /// Check id prefixes of the group.
    pub prefixes: &'static [&'static str],
    /// Ladder steps 2..=5 the checks cover.
    pub steps: [bool; 4],
    /// Whether the delivery times belong to this row.
    pub delivery: bool,
}

/// The WFP rows.
pub const WFP_GROUPS: &[WfpGroup] = &[
    WfpGroup {
        id: "net.wfp.block",
        title: "Блокировка соединения фильтром динамического сеанса → 10013 и сетевое событие с программой, фильтром, адресом",
        prefixes: &["A.", "B.", "G."],
        steps: [true, true, true, true],
        delivery: true,
    },
    WfpGroup {
        id: "net.wfp.existing",
        title: "Установленные соединения при новой блокировке",
        prefixes: &["D."],
        steps: [false, false, false, true],
        delivery: false,
    },
    WfpGroup {
        id: "net.wfp.retry",
        title: "Повтор после снятия блокировки проходит",
        prefixes: &["C."],
        steps: [false, false, false, true],
        delivery: false,
    },
    WfpGroup {
        id: "net.wfp.cleanup",
        title: "Объекты динамического сеанса исчезают при закрытии и при гибели владельца",
        prefixes: &["setup.", "E.", "F."],
        steps: [false, false, false, true],
        delivery: false,
    },
    WfpGroup {
        id: "net.wfp.block_set",
        title: "Набор блокировок программы (исходящие и входящие) и его снятие",
        prefixes: &["H."],
        steps: [true, true, true, true],
        delivery: false,
    },
    WfpGroup {
        id: "net.wfp.model",
        title: "Сетевые наблюдения модели: оборванные и отклонённые попытки",
        prefixes: &["model."],
        steps: [false, false, false, true],
        delivery: false,
    },
    WfpGroup {
        id: "net.wfp.user_scope",
        title: "Набор блокировок для одного пользователя: его процессы отклоняются, при другой учётной записи — нет",
        prefixes: &["I."],
        steps: [true, true, false, true],
        delivery: false,
    },
];

/// The facts read from one result file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultFile {
    /// `experiment`.
    pub experiment: Option<String>,
    /// `verdict`.
    pub verdict: Option<String>,
    /// `(check id, passed)`, at most [`MAX_MERGED_CHECKS`].
    pub checks: Vec<(String, bool)>,
    /// Checks beyond the cap.
    pub checks_dropped: usize,
    /// Delivery range in milliseconds, if the file has one.
    pub delivery_ms: Option<Range>,
    /// Live runtime layer ids the experiment recorded, per `r13_wfp::Layer`
    /// (empty when the file has no such record).
    pub layer_ids: Vec<(r13_wfp::Layer, Option<i64>)>,
}

/// Id of the WFP check that records the layers' runtime ids.
pub const LAYER_CHECK: &str = "setup.layer_runtime_ids_match_constants";

/// Whether the layer ids an experiment recorded equal the constants of the
/// current `r13-wfp` (`None` when the file recorded none). A mismatch means
/// the experiment ran against other constants and its result may be stale.
pub fn layers_match(file: &ResultFile) -> Option<bool> {
    if file.layer_ids.is_empty() {
        return None;
    }
    Some(file.layer_ids.iter().all(|(layer, live)| *live == Some(i64::from(layer.runtime_id()))))
}

fn parse_json(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("не разбирается как JSON: {e}"))
}

/// Parses a result file's text.
pub fn parse(text: &str) -> Result<ResultFile, String> {
    parse_value(&parse_json(text)?)
}

fn parse_value(value: &Value) -> Result<ResultFile, String> {
    let checks = value.get("checks").and_then(Value::as_array).ok_or_else(|| "нет массива checks".to_string())?;
    let mut out = ResultFile {
        experiment: value.get("experiment").and_then(Value::as_str).map(str::to_string),
        verdict: value.get("verdict").and_then(Value::as_str).map(str::to_string),
        ..ResultFile::default()
    };
    for check in checks {
        if out.checks.len() >= MAX_MERGED_CHECKS {
            out.checks_dropped += 1;
            continue;
        }
        let id = check.get("check").and_then(Value::as_str);
        let pass = check.get("pass").and_then(Value::as_bool);
        match (id, pass) {
            (Some(id), Some(pass)) => out.checks.push((id.to_string(), pass)),
            _ => return Err("элемент checks без check/pass".to_string()),
        }
        if id == Some(LAYER_CHECK) {
            let detail = check.get("detail");
            out.layer_ids = r13_wfp::Layer::ALL
                .iter()
                .map(|layer| {
                    let live = detail.and_then(|d| d.get(layer.sdk_name())).and_then(|l| l.get("live"));
                    (*layer, live.and_then(Value::as_i64))
                })
                .collect();
        }
    }
    let us = value.pointer("/event_delivery/delivery_after_engine_timestamp_us");
    let min = us.and_then(|v| v.get("min")).and_then(Value::as_i64);
    let max = us.and_then(|v| v.get("max")).and_then(Value::as_i64);
    if let (Some(min), Some(max)) = (min, max) {
        out.delivery_ms = Some(Range { min: min / 1000, max: max / 1000 });
    }
    Ok(out)
}

fn mark(covered: bool, state: State) -> Mark {
    match (covered, state) {
        (false, _) | (_, State::NotExercised) => Mark::NotApplicable,
        (true, State::Verified) => Mark::Pass,
        (true, State::Failed) => Mark::Fail,
        (true, _) => Mark::Partial,
    }
}

/// What a merged row is, before its checks are judged.
#[derive(Clone, Copy, Debug)]
struct Head<'a> {
    id: &'a str,
    area: Area,
    title: &'a str,
    file: &'a str,
    /// Ladder steps 2..=5 the checks cover.
    steps: [bool; 4],
}

fn merged_row(head: Head<'_>, checks: &[&(String, bool)], truncated: bool, delivery: Option<Range>) -> RowResult {
    let Head { id, area, title, file, steps } = head;
    let passed = checks.iter().filter(|(_, p)| *p).count();
    let failed: Vec<&str> = checks.iter().filter(|(_, p)| !*p).map(|(c, _)| c.as_str()).collect();
    let state = if !failed.is_empty() {
        State::Failed
    } else if checks.is_empty() {
        State::NotExercised
    } else if truncated {
        State::Partial
    } else {
        State::Verified
    };
    let mut notes = vec![format!("из {file}: проверок пройдено {passed} из {}", checks.len())];
    if !failed.is_empty() {
        notes.push(format!("не пройдены: {}", failed.join(", ")));
    }
    if truncated {
        notes.push(format!("файл содержит больше {MAX_MERGED_CHECKS} проверок; лишние не прочитаны"));
    }
    RowResult {
        id: id.to_string(),
        area,
        title: title.to_string(),
        scenarios: vec![file.to_string()],
        expect: Expect::Verified,
        state,
        ladder: Ladder {
            schema: Mark::NotApplicable,
            occurs: mark(steps[0], state),
            received: mark(steps[1], state),
            process: mark(steps[2], state),
            semantics: mark(steps[3], state),
        },
        repetitions: Repetitions::default(),
        events: 0,
        step_to_event_ms: None,
        delivery_ms: delivery,
        notes,
    }
}

/// The WFP rows from a parsed `wfp-deny-retry.json`.
pub fn wfp_rows(file: &ResultFile) -> Vec<RowResult> {
    let truncated = file.checks_dropped > 0;
    let in_group = |g: &WfpGroup, id: &str| g.prefixes.iter().any(|p| id.starts_with(p));
    let mut rows: Vec<RowResult> = WFP_GROUPS
        .iter()
        .map(|g| {
            let checks: Vec<&(String, bool)> = file.checks.iter().filter(|(id, _)| in_group(g, id)).collect();
            let delivery = if g.delivery { file.delivery_ms } else { None };
            let head = Head { id: g.id, area: Area::Network, title: g.title, file: WFP_FILE, steps: g.steps };
            merged_row(head, &checks, truncated, delivery)
        })
        .collect();
    let other: Vec<&(String, bool)> =
        file.checks.iter().filter(|(id, _)| !WFP_GROUPS.iter().any(|g| in_group(g, id))).collect();
    if !other.is_empty() {
        let head = Head {
            id: "net.wfp.other",
            area: Area::Network,
            title: "Прочие проверки опыта WFP",
            file: WFP_FILE,
            steps: [false, false, false, true],
        };
        rows.push(merged_row(head, &other, truncated, None));
    }
    if file.verdict.as_deref() != Some("pass") {
        for row in &mut rows {
            row.notes.push(format!("общий вердикт опыта: {}", file.verdict.as_deref().unwrap_or("нет")));
        }
    }
    if let Some(block) = rows.first_mut() {
        match layers_match(file) {
            Some(true) => {}
            Some(false) => {
                block
                    .notes
                    .push("идентификаторы слоёв в опыте не совпадают с постоянными r13-wfp: опыт устарел".into());
                if block.state == State::Verified {
                    block.state = State::Partial;
                    block.ladder.semantics = Mark::Partial;
                }
            }
            None => block.notes.push("опыт не записал идентификаторы слоёв".into()),
        }
    }
    rows
}

/// A row for a result file that is absent or unreadable.
pub fn unavailable_row(id: &str, area: Area, title: &str, file: &str, problem: Option<String>) -> RowResult {
    let mut row = merged_row(Head { id, area, title, file, steps: [true; 4] }, &[], false, None);
    row.notes = match problem {
        None => {
            row.expect = Expect::Optional;
            vec![format!("файла {file} нет: опыт не проводился")]
        }
        Some(p) => {
            row.state = State::Failed;
            vec![format!("файл {file} не прочитан: {p}")]
        }
    };
    row
}

/// The `service.e2e` row from a parsed `e2e-service.json`, in agreement with
/// the file's top-level verdict (table in the [module documentation](self)).
pub fn e2e_row(file: &ResultFile) -> RowResult {
    let checks: Vec<&(String, bool)> = file.checks.iter().collect();
    let steps = [true; 4];
    let head = Head {
        id: "service.e2e",
        area: Area::Service,
        title: "Служба целиком: событие от датчика до журнала и интерфейса",
        file: E2E_FILE,
        steps,
    };
    let mut row = merged_row(head, &checks, file.checks_dropped > 0, file.delivery_ms);
    let verdict = file.verdict.as_deref();
    let downgrade = match (row.state, verdict) {
        (State::Failed, Some("pass")) => {
            row.notes.push("общий вердикт «pass» противоречит непройденным проверкам".into());
            None
        }
        (State::Failed, _) | (_, Some("pass")) => None,
        (_, Some("fail")) => Some(State::Failed),
        (State::Verified, _) => Some(State::Partial),
        _ => None,
    };
    if verdict != Some("pass") {
        row.notes.push(format!("общий вердикт опыта: {}", verdict.unwrap_or("нет")));
    }
    if let Some(state) = downgrade {
        set_state(&mut row, steps, state);
    }
    row
}

/// Sets a merged row's state and the marks of the ladder steps 2..=5 it covers.
fn set_state(row: &mut RowResult, steps: [bool; 4], state: State) {
    row.state = state;
    row.ladder.occurs = mark(steps[0], state);
    row.ladder.received = mark(steps[1], state);
    row.ladder.process = mark(steps[2], state);
    row.ladder.semantics = mark(steps[3], state);
}

/// Counts of the bit-on phase of the inbound-drop watch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BitOnPhase {
    /// Every drop of the phase (`passive.drops`).
    pub drops: Option<u64>,
    /// Inbound drops of the port-scanning prevention ([`SCAN_PREVENTION_INBOUND`]);
    /// `None` when the phase has no `passive.by_origin_direction`.
    pub scan_prevention_drops: Option<u64>,
    /// Reply-shaped drops, when the file has a count named [`REPLY_SHAPED_KEY`].
    pub reply_shaped_drops: Option<u64>,
    /// Smallest and largest delivery delay, milliseconds.
    pub delivery_ms: Option<Range>,
}

/// Alerts of the port-scan detector fed by the bit-on phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlertCounts {
    /// Every alert.
    pub total: u64,
    /// Alerts whose key starts with `internet/`.
    pub internet: u64,
    /// Alerts whose key starts with `lan/`.
    pub lan: u64,
}

/// Which of the experiment's detectors an alert map belongs to (module
/// documentation, the `version` table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplyRule {
    /// Fed only the drops that are not reply-shaped.
    With,
    /// Fed every eligible drop.
    Without,
    /// The file does not say.
    Unstated,
}

impl ReplyRule {
    /// The detector `scan_detector.alerts_by_scope_kind` belongs to in a
    /// result of this `version`.
    pub fn of_version(version: Option<u64>) -> Self {
        match version {
            Some(1) => Self::Without,
            Some(2 | 3) => Self::With,
            _ => Self::Unstated,
        }
    }
}

/// The alerts of one detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectorAlerts {
    /// Which detector.
    pub rule: ReplyRule,
    /// Its alerts.
    pub counts: AlertCounts,
}

/// The facts read from `wfp-inbound-watch.json` ([`parse_inbound`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InboundFile {
    /// `verdict` and `checks`, read as for the other files.
    pub result: ResultFile,
    /// `version`, when present.
    pub version: Option<u64>,
    /// The bit-on phase; `None` when the file has no [`BIT_ON_SECTION`].
    pub bit_on: Option<BitOnPhase>,
    /// The alerts of each detector the file records, at most one entry per
    /// [`ReplyRule`] (so at most three), ordered by it; empty when it records
    /// none.
    pub alerts: Vec<DetectorAlerts>,
}

/// `value`, unless it is absent or `null`.
fn present(value: Option<&Value>) -> Option<&Value> {
    value.filter(|v| !v.is_null())
}

/// A count: absent → `None`; a whole number ≥ 0 → its value; else an error.
fn count(value: Option<&Value>, name: &str) -> Result<Option<u64>, String> {
    match present(value) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("{name}: не целое неотрицательное число")),
    }
}

/// A whole number of milliseconds: absent → `None`; else as [`count`], sign allowed.
fn whole_ms(value: Option<&Value>, name: &str) -> Result<Option<i64>, String> {
    match present(value) {
        None => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| format!("{name}: не целое число")),
    }
}

/// A section: absent → `None`; an object → it; else an error.
fn section<'a>(value: Option<&'a Value>, name: &str) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
    match present(value) {
        None => Ok(None),
        Some(v) => v.as_object().map(Some).ok_or_else(|| format!("{name}: не объект")),
    }
}

/// The first whole number ≥ 0 named `key` in `root`, then in its child
/// objects, then in their child objects; siblings in key order. A value of
/// another type under that name is skipped (it may be a breakdown).
fn find_count(root: &Value, key: &str) -> Option<u64> {
    let own = |v: &Value| v.get(key).and_then(Value::as_u64);
    let children = || root.as_object().into_iter().flat_map(serde_json::Map::values);
    own(root).or_else(|| children().find_map(own)).or_else(|| {
        children().flat_map(|child| child.as_object().into_iter().flat_map(serde_json::Map::values)).find_map(own)
    })
}

fn bit_on_phase(phase: &Value, scan_detector: &Value) -> Result<BitOnPhase, String> {
    let passive = section(phase.get("passive"), "passive")?;
    let field = |name: &str| passive.and_then(|p| p.get(name));
    let drops = count(field("drops"), "passive.drops")?;
    let scan_prevention_drops = match section(field("by_origin_direction"), "passive.by_origin_direction")? {
        // The experiment writes no zero entries: a missing key is 0.
        Some(by) => Some(count(by.get(SCAN_PREVENTION_INBOUND), SCAN_PREVENTION_INBOUND)?.unwrap_or(0)),
        None => None,
    };
    let latency = section(field("delivery_latency"), "passive.delivery_latency")?;
    let min = whole_ms(latency.and_then(|l| l.get("min_ms")), "delivery_latency.min_ms")?;
    let max = whole_ms(latency.and_then(|l| l.get("max_ms")), "delivery_latency.max_ms")?;
    let delivery_ms = match (min, max) {
        (Some(min), Some(max)) => Range::of([min, max]),
        _ => None,
    };
    let reply_shaped_drops =
        find_count(phase, REPLY_SHAPED_KEY).or_else(|| find_count(scan_detector, REPLY_SHAPED_KEY));
    Ok(BitOnPhase { drops, scan_prevention_drops, reply_shaped_drops, delivery_ms })
}

/// The alert map `alerts_by_scope_kind` of `record` (a detector record, or
/// `null`), named `name` in errors.
fn alert_counts(record: &Value, name: &str) -> Result<Option<AlertCounts>, String> {
    let Some(alerts) = section(record.get("alerts_by_scope_kind"), name)? else {
        return Ok(None);
    };
    let mut out = AlertCounts::default();
    for (key, value) in alerts {
        let n = count(Some(value), name)?.unwrap_or(0);
        out.total = out.total.saturating_add(n);
        if key.starts_with("internet/") {
            out.internet = out.internet.saturating_add(n);
        } else if key.starts_with("lan/") {
            out.lan = out.lan.saturating_add(n);
        }
    }
    Ok(Some(out))
}

/// The alerts of every detector the file records (module documentation,
/// the field table and the `version` table): the two explicit maps first,
/// then the top-level map for the detector `version` names, unless that
/// detector already has its own map.
fn detector_alerts(scan_detector: &Value, version: Option<u64>) -> Result<Vec<DetectorAlerts>, String> {
    let mut out = Vec::new();
    for (rule, key) in [(ReplyRule::With, "with_reply_rule"), (ReplyRule::Without, "without_reply_rule")] {
        let name = format!("scan_detector.{key}");
        if section(scan_detector.get(key), &name)?.is_some()
            && let Some(counts) = alert_counts(&scan_detector[key], &format!("{name}.alerts_by_scope_kind"))?
        {
            out.push(DetectorAlerts { rule, counts });
        }
    }
    let top = alert_counts(scan_detector, "scan_detector.alerts_by_scope_kind")?;
    let rule = ReplyRule::of_version(version);
    if let Some(counts) = top
        && !out.iter().any(|a| a.rule == rule)
    {
        out.push(DetectorAlerts { rule, counts });
    }
    out.sort_by_key(|a| a.rule);
    Ok(out)
}

/// Parses `wfp-inbound-watch.json`: the fields of the table in the
/// [module documentation](self), nothing else.
pub fn parse_inbound(text: &str) -> Result<InboundFile, String> {
    let value = parse_json(text)?;
    if present(value.get("schema")).is_some_and(|s| s.as_str() != Some(INBOUND_SCHEMA)) {
        return Err(format!("schema не {INBOUND_SCHEMA}"));
    }
    let result = parse_value(&value)?;
    let version = count(value.get("version"), "version")?;
    section(value.get("scan_detector"), "scan_detector")?;
    // An object or `null` now (indexing gives `null` for a missing key).
    let scan_detector = &value["scan_detector"];
    let bit_on = match section(value.get(BIT_ON_SECTION), BIT_ON_SECTION)? {
        Some(_) => Some(bit_on_phase(&value[BIT_ON_SECTION], scan_detector)?),
        None => None,
    };
    let alerts = detector_alerts(scan_detector, version)?;
    Ok(InboundFile { result, version, bit_on, alerts })
}

/// The alerts part of the note: every detector named by its variant.
fn alerts_note(alerts: &[DetectorAlerts]) -> Option<String> {
    let items: Vec<String> = alerts
        .iter()
        .map(|a| {
            let label = match a.rule {
                ReplyRule::With => "с правилом ответов ",
                ReplyRule::Without => "без правила ответов ",
                ReplyRule::Unstated => "",
            };
            let c = a.counts;
            format!("{label}{} (internet {}, LAN {})", c.total, c.internet, c.lan)
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    let mut note = format!("тревог детектора сканов {}", items.join(", "));
    if alerts.iter().any(|a| a.rule == ReplyRule::Unstated) {
        note.push_str("; с правилом ответов или без него, файл не говорит");
    }
    Some(note)
}

/// The counts note of the inbound row.
fn inbound_counts_note(file: &InboundFile) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(phase) = file.bit_on {
        let not_fed = "детектору с правилом ответов не переданы";
        let drops = match (phase.drops, phase.reply_shaped_drops) {
            (Some(n), Some(r)) => Some(format!("сбросов {n} (из них похожих на запоздалые ответы {r}: {not_fed})")),
            (Some(n), None) => Some(format!("сбросов {n}")),
            (None, Some(r)) => Some(format!("сбросов, похожих на запоздалые ответы, {r} ({not_fed})")),
            (None, None) => None,
        };
        let counts: Vec<String> =
            [drops, phase.scan_prevention_drops.map(|n| format!("входящих сбросов защиты от сканирования портов {n}"))]
                .into_iter()
                .flatten()
                .collect();
        if !counts.is_empty() {
            parts.push(format!("фаза с включённым битом: {}", counts.join(", ")));
        }
    }
    parts.extend(alerts_note(&file.alerts));
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// The [`INBOUND_ROW`] row from a parsed `wfp-inbound-watch.json` (state
/// table in the [module documentation](self)).
pub fn inbound_row(file: &InboundFile) -> RowResult {
    let checks: Vec<&(String, bool)> = file.result.checks.iter().collect();
    let head =
        Head { id: INBOUND_ROW, area: Area::Network, title: INBOUND_TITLE, file: INBOUND_FILE, steps: INBOUND_STEPS };
    let delivery = file.bit_on.and_then(|phase| phase.delivery_ms);
    let mut row = merged_row(head, &checks, file.result.checks_dropped > 0, delivery);
    let verdict = file.result.verdict.as_deref();
    let scan_drops = file.bit_on.and_then(|phase| phase.scan_prevention_drops);
    if row.state == State::Failed && verdict == Some("pass") {
        row.notes.push("общий вердикт «pass» противоречит непройденным проверкам".into());
    }
    if verdict != Some("pass") {
        row.notes.push(format!("общий вердикт опыта: {}", verdict.unwrap_or("нет")));
    }
    if let Some(note) = inbound_counts_note(file) {
        row.notes.push(note);
    }
    let state = match (row.state, verdict, scan_drops) {
        (State::Failed, ..) | (_, Some("fail"), _) => State::Failed,
        (State::NotExercised, ..) => State::NotExercised,
        (_, _, Some(0)) => {
            row.notes
                .push("в фазе с включённым битом нет ни одного входящего сброса защиты от сканирования портов".into());
            State::NotObserved
        }
        (checked, _, _) => {
            if scan_drops.is_none() {
                row.notes.push(if file.bit_on.is_none() {
                    format!("в файле нет фазы с включённым битом ({BIT_ON_SECTION})")
                } else {
                    "фаза с включённым битом не записала сбросы по происхождению и направлению".to_string()
                });
            }
            if verdict == Some("pass") && scan_drops.is_some() { checked } else { State::Partial }
        }
    };
    set_state(&mut row, INBOUND_STEPS, state);
    row
}

/// Reads a result file with the size cap. `Ok(None)` when it does not exist.
pub fn read_file(path: &std::path::Path) -> Result<Option<String>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if meta.len() > MAX_RESULT_FILE_BYTES {
        return Err(format!("больше {MAX_RESULT_FILE_BYTES} байт"));
    }
    std::fs::read_to_string(path).map(Some).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
        "experiment": "wfp-deny-retry",
        "executable": "C:\\Users\\someone\\x.exe",
        "verdict": "pass",
        "event_delivery": {"delivery_after_engine_timestamp_us": {"min": 694502, "max": 1015103}},
        "checks": [
            {"check": "setup.no_radar13_objects_before_the_run", "pass": true},
            {"check": "setup.layer_runtime_ids_match_constants", "pass": true, "detail": {
                "FWPM_LAYER_ALE_AUTH_CONNECT_V4": {"constant": 48, "live": 48},
                "FWPM_LAYER_ALE_AUTH_CONNECT_V6": {"constant": 50, "live": 50},
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4": {"constant": 44, "live": 44},
                "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6": {"constant": 46, "live": 46}}},
            {"check": "A.v4.baseline_connect_ok", "pass": true},
            {"check": "B.v4.client_connect_blocked_10013", "pass": true},
            {"check": "D.conn0.v4.works_before_the_block", "pass": true},
            {"check": "H.set.first_call_adds_four_filters_for_the_application", "pass": true},
            {"check": "model.refused_attempts_are_not_existing_connection", "pass": true}
        ]
    }"#;

    #[test]
    fn groups_become_rows_and_paths_are_not_copied() {
        let file = parse(SAMPLE).unwrap_or_default();
        assert_eq!(file.checks.len(), 7);
        assert_eq!(layers_match(&file), Some(true));
        let rows = wfp_rows(&file);
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "net.wfp.block",
                "net.wfp.existing",
                "net.wfp.retry",
                "net.wfp.cleanup",
                "net.wfp.block_set",
                "net.wfp.model",
                "net.wfp.user_scope"
            ]
        );
        assert_eq!(rows[6].state, State::NotExercised, "no I. checks in the sample");
        let block = &rows[0];
        assert_eq!(block.state, State::Verified);
        assert_eq!(block.delivery_ms, Some(Range { min: 694, max: 1015 }));
        assert_eq!(block.ladder.process, Mark::Pass);
        assert_eq!(rows[2].state, State::NotExercised, "no C. checks in the sample");
        let all = serde_json::to_string(&rows).unwrap_or_default();
        assert!(!all.contains("someone") && !all.contains("x.exe"));
    }

    #[test]
    fn a_failed_check_fails_its_row_and_unknown_checks_get_their_own_row() {
        let text = SAMPLE
            .replace(
                r#""B.v4.client_connect_blocked_10013", "pass": true"#,
                r#""B.v4.client_connect_blocked_10013", "pass": false"#,
            )
            .replace(r#""model.refused_attempts_are_not_existing_connection""#, r#""Z.new_check""#)
            .replace(r#""verdict": "pass""#, r#""verdict": "fail""#);
        let rows = wfp_rows(&parse(&text).unwrap_or_default());
        assert_eq!(rows[0].state, State::Failed);
        assert!(rows[0].notes.iter().any(|n| n.contains("B.v4.client_connect_blocked_10013")));
        assert!(rows.iter().any(|r| r.id == "net.wfp.other" && r.state == State::Verified));
        assert!(rows.iter().all(|r| r.notes.iter().any(|n| n.contains("fail"))));
    }

    #[test]
    fn stale_layer_ids_downgrade_the_blocking_row() {
        let stale = SAMPLE.replace(r#""constant": 48, "live": 48"#, r#""constant": 48, "live": 47"#);
        let file = parse(&stale).unwrap_or_default();
        assert_eq!(layers_match(&file), Some(false));
        let rows = wfp_rows(&file);
        assert_eq!(rows[0].state, State::Partial);
        assert!(rows[0].notes.iter().any(|n| n.contains("устарел")));
        let none = parse(r#"{"verdict":"pass","checks":[{"check":"B.x","pass":true}]}"#).unwrap_or_default();
        assert_eq!(layers_match(&none), None);
        assert_eq!(wfp_rows(&none)[0].state, State::Verified);
    }

    #[test]
    fn malformed_files_are_refused() {
        assert!(parse("{").is_err());
        assert!(parse(r#"{"checks": 3}"#).is_err());
        assert!(parse(r#"{"checks": [{"check": "a"}]}"#).is_err());
    }

    #[test]
    fn checks_beyond_the_cap_are_counted() {
        let many: Vec<String> =
            (0..MAX_MERGED_CHECKS + 2).map(|i| format!(r#"{{"check":"B.{i}","pass":true}}"#)).collect();
        let text = format!(r#"{{"verdict":"pass","checks":[{}]}}"#, many.join(","));
        let file = parse(&text).unwrap_or_default();
        assert_eq!((file.checks.len(), file.checks_dropped), (MAX_MERGED_CHECKS, 2));
        assert_eq!(wfp_rows(&file)[0].state, State::Partial);
    }

    #[test]
    fn the_e2e_row_agrees_with_the_verdict() {
        let row = |verdict: &str, pass: bool| {
            let text =
                format!(r#"{{{verdict}"checks":[{{"check":"a.x","pass":true}},{{"check":"b.y","pass":{pass}}}]}}"#);
            e2e_row(&parse(&text).unwrap_or_default())
        };
        let passed = row(r#""verdict":"pass","#, true);
        assert_eq!((passed.state, passed.ladder.semantics), (State::Verified, Mark::Pass));
        assert!(!passed.notes.iter().any(|n| n.contains("вердикт")));

        let failed_outside_the_checks = row(r#""verdict":"fail","#, true);
        assert_eq!(
            (failed_outside_the_checks.state, failed_outside_the_checks.ladder.occurs),
            (State::Failed, Mark::Fail)
        );
        assert!(failed_outside_the_checks.notes.iter().any(|n| n.contains("fail")));

        let without_verdict = row("", true);
        assert_eq!((without_verdict.state, without_verdict.ladder.semantics), (State::Partial, Mark::Partial));
        assert!(without_verdict.notes.iter().any(|n| n.ends_with("нет")));

        let contradicting = row(r#""verdict":"pass","#, false);
        assert_eq!(contradicting.state, State::Failed);
        assert!(contradicting.notes.iter().any(|n| n.contains("противоречит")));

        let failed_both = row(r#""verdict":"fail","#, false);
        assert_eq!(failed_both.state, State::Failed);
    }

    #[test]
    fn absent_and_unreadable_files() {
        let absent = unavailable_row("service.e2e", Area::Service, "t", E2E_FILE, None);
        assert_eq!((absent.state, absent.expect), (State::NotExercised, Expect::Optional));
        assert!(!absent.is_shortfall());
        let broken = unavailable_row("service.e2e", Area::Service, "t", E2E_FILE, Some("x".into()));
        assert_eq!(broken.state, State::Failed);
        assert!(broken.is_shortfall());
        assert_eq!(read_file(std::path::Path::new("target/no/such/file.json")), Ok(None));
    }

    /// A copy of the experiment's result version 1 (phases A, B, C; one
    /// detector, without the reply-shape rule), reduced to the fields the
    /// reader uses, with neutral numbers.
    const INBOUND_V1: &str = include_str!("../tests/data/wfp-inbound-watch.v1.json");

    /// A copy of the experiment's result version 3 (bit-on phase only; the
    /// reply-shaped count and both detectors), reduced to the fields the
    /// reader uses plus a few it must ignore, with neutral numbers.
    const INBOUND_V3: &str = include_str!("../tests/data/wfp-inbound-watch.v3.json");

    /// The bit-on section with 30 inbound drops of the port-scanning prevention.
    const BIT_ON: &str = r#""b_port_scanning_bit_set": {"passive": {"drops": 40,
        "by_origin_direction": {"other_filter/inbound": 5, "port_scan_prevention/inbound": 30,
                                "port_scan_prevention/outbound": 5},
        "delivery_latency": {"count": 40, "min_ms": 2, "max_ms": 1000}}},"#;

    const ALERTS: &str = r#""scan_detector": {"alerts_by_scope_kind":
        {"internet/scanner": 3, "internet/port_sweep": 1, "lan/scanner": 2}}"#;

    /// A synthetic inbound file: `verdict` is a whole member with its comma
    /// (or empty), `bit_on` likewise; the second check passes or not.
    fn inbound(verdict: &str, second_passes: bool, bit_on: &str) -> String {
        format!(
            r#"{{"schema": "radar13.lab.wfp_inbound_watch", {verdict}
                "checks": [{{"check": "A.x", "pass": true}}, {{"check": "B.y", "pass": {second_passes}}}],
                {bit_on} {ALERTS}}}"#
        )
    }

    fn inbound_row_of(text: &str) -> RowResult {
        match parse_inbound(text) {
            Ok(file) => inbound_row(&file),
            Err(e) => unavailable_row(INBOUND_ROW, Area::Network, INBOUND_TITLE, INBOUND_FILE, Some(e)),
        }
    }

    #[test]
    fn the_inbound_row_is_verified_with_a_pass_verdict_and_scan_prevention_drops() {
        let row = inbound_row_of(&inbound(r#""verdict": "pass","#, true, BIT_ON));
        assert_eq!((row.id.as_str(), row.area, row.expect), (INBOUND_ROW, Area::Network, Expect::Verified));
        assert_eq!(row.state, State::Verified, "{:?}", row.notes);
        assert!(!row.is_shortfall());
        let ladder = row.ladder;
        assert_eq!(
            [ladder.schema, ladder.occurs, ladder.received, ladder.process, ladder.semantics],
            [Mark::NotApplicable, Mark::Pass, Mark::Pass, Mark::NotApplicable, Mark::Pass]
        );
        assert_eq!(row.delivery_ms, Some(Range { min: 2, max: 1000 }));
        assert_eq!(row.scenarios, vec![INBOUND_FILE.to_string()]);
        assert_eq!(
            row.notes,
            vec![
                "из wfp-inbound-watch.json: проверок пройдено 2 из 2".to_string(),
                "фаза с включённым битом: сбросов 40, входящих сбросов защиты от сканирования портов 30; \
                 тревог детектора сканов 6 (internet 4, LAN 2); с правилом ответов или без него, файл не говорит"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn the_version_1_structure_is_read_and_its_detector_named() {
        let file = parse_inbound(INBOUND_V1);
        let Ok(file) = file else {
            panic!("{file:?}");
        };
        assert_eq!((file.result.checks.len(), file.result.verdict.as_deref()), (34, Some("pass")));
        assert_eq!(file.version, Some(1));
        let expected = BitOnPhase {
            drops: Some(115),
            scan_prevention_drops: Some(100),
            reply_shaped_drops: None,
            delivery_ms: None,
        };
        assert_eq!(file.bit_on.map(|b| BitOnPhase { delivery_ms: None, ..b }), Some(expected));
        assert_eq!(file.bit_on.and_then(|b| b.delivery_ms), Some(Range { min: 1, max: 1000 }));
        let without = AlertCounts { total: 3, internet: 3, lan: 0 };
        assert_eq!(file.alerts, vec![DetectorAlerts { rule: ReplyRule::Without, counts: without }]);
        let row = inbound_row(&file);
        assert_eq!(row.state, State::Verified);
        assert!(row.notes.iter().any(|n| n.contains("проверок пройдено 34 из 34")));
        assert!(row.notes.iter().any(|n| n.contains("защиты от сканирования портов 100")));
        assert!(!row.notes.iter().any(|n| n.contains("запоздалые")), "absent count is not shown");
        assert!(
            row.notes.iter().any(|n| n.ends_with("тревог детектора сканов без правила ответов 3 (internet 3, LAN 0)"))
        );
    }

    #[test]
    fn the_version_3_structure_is_read_with_both_detectors_and_the_reply_shaped_drops() {
        let file = parse_inbound(INBOUND_V3);
        let Ok(file) = file else {
            panic!("{file:?}");
        };
        assert_eq!((file.result.checks.len(), file.result.verdict.as_deref()), (15, Some("pass")));
        assert_eq!(file.version, Some(3));
        let expected = BitOnPhase {
            drops: Some(100),
            scan_prevention_drops: Some(90),
            reply_shaped_drops: Some(15),
            delivery_ms: Range::of([30, 1000]),
        };
        assert_eq!(file.bit_on, Some(expected));
        assert_eq!(
            file.alerts,
            vec![
                DetectorAlerts { rule: ReplyRule::With, counts: AlertCounts { total: 2, internet: 2, lan: 0 } },
                DetectorAlerts { rule: ReplyRule::Without, counts: AlertCounts { total: 4, internet: 4, lan: 0 } },
            ]
        );
        let row = inbound_row(&file);
        assert_eq!(row.state, State::Verified, "{:?}", row.notes);
        assert_eq!(
            row.notes,
            vec![
                "из wfp-inbound-watch.json: проверок пройдено 15 из 15".to_string(),
                "фаза с включённым битом: сбросов 100 (из них похожих на запоздалые ответы 15: детектору с правилом \
                 ответов не переданы), входящих сбросов защиты от сканирования портов 90; тревог детектора сканов \
                 с правилом ответов 2 (internet 2, LAN 0), без правила ответов 4 (internet 4, LAN 0)"
                    .to_string(),
            ]
        );
        // The internal consistency assertions are not checks.
        assert!(!file.result.checks.iter().any(|(id, _)| id.contains("reply_rule_counts")));
    }

    #[test]
    fn the_top_level_alerts_follow_the_version_and_explicit_maps_win() {
        let alerts = |version: &str, detector: &str| {
            let text = format!(
                r#"{{"verdict": "pass", "checks": [{{"check": "B.x", "pass": true}}], {version}
                    "scan_detector": {{{detector}}}}}"#
            );
            parse_inbound(&text).map(|f| f.alerts.iter().map(|a| (a.rule, a.counts.total)).collect::<Vec<_>>())
        };
        let top = r#""alerts_by_scope_kind": {"internet/scanner": 4}"#;
        assert_eq!(alerts(r#""version": 1,"#, top), Ok(vec![(ReplyRule::Without, 4)]));
        assert_eq!(alerts(r#""version": 2,"#, top), Ok(vec![(ReplyRule::With, 4)]));
        assert_eq!(alerts(r#""version": 3,"#, top), Ok(vec![(ReplyRule::With, 4)]));
        assert_eq!(alerts(r#""version": 9,"#, top), Ok(vec![(ReplyRule::Unstated, 4)]));
        assert_eq!(alerts("", top), Ok(vec![(ReplyRule::Unstated, 4)]));
        let explicit = format!(r#"{top}, "with_reply_rule": {{"alerts_by_scope_kind": {{"lan/scanner": 3}}}}"#);
        assert_eq!(alerts(r#""version": 2,"#, &explicit), Ok(vec![(ReplyRule::With, 3)]), "the explicit map wins");
        let without = r#""without_reply_rule": {"alerts_by_scope_kind": {"internet/scanner": 5}}"#;
        assert_eq!(
            alerts(r#""version": 1,"#, &format!(r#"{top}, {without}"#)),
            Ok(vec![(ReplyRule::Without, 5)]),
            "version 1 names the detector without the rule, whose own map is present"
        );
        assert_eq!(
            alerts(r#""version": 3,"#, &format!(r#"{top}, {without}"#)),
            Ok(vec![(ReplyRule::With, 4), (ReplyRule::Without, 5)])
        );
        assert_eq!(alerts(r#""version": 3,"#, r#""with_reply_rule": {"attempts_fed": 3}"#), Ok(Vec::new()));
        assert!(alerts(r#""version": "3","#, top).is_err());
        assert!(alerts(r#""version": -1,"#, top).is_err());
        assert!(alerts(r#""version": 3,"#, r#""with_reply_rule": 3"#).is_err());
        assert!(alerts(r#""version": 3,"#, r#""without_reply_rule": {"alerts_by_scope_kind": [1]}"#).is_err());
    }

    #[test]
    fn reply_shaped_drops_are_found_where_the_experiment_puts_them() {
        let with = |bit_on_extra: &str, detector_extra: &str| {
            let text = format!(
                r#"{{"verdict": "pass", "checks": [{{"check": "B.x", "pass": true}}],
                    "b_port_scanning_bit_set": {{{bit_on_extra}
                        "passive": {{"by_origin_direction": {{"port_scan_prevention/inbound": 9}}}}}},
                    "scan_detector": {{{detector_extra} "alerts_by_scope_kind": {{}}}}}}"#
            );
            // Outer `None`: the file was refused; inner: the count.
            parse_inbound(&text).ok().map(|f| f.bit_on.and_then(|b| b.reply_shaped_drops))
        };
        assert_eq!(with("", ""), Some(None));
        assert_eq!(with(r#""reply_shaped_drops": 7,"#, ""), Some(Some(7)), "in the section");
        assert_eq!(with(r#""watch": {"reply_shaped_drops": 6},"#, ""), Some(Some(6)), "one level down");
        assert_eq!(with(r#""watch": {"rule": {"reply_shaped_drops": 5}},"#, ""), Some(Some(5)), "two levels down");
        assert_eq!(with(r#""watch": {"rule": {"deep": {"reply_shaped_drops": 4}}},"#, ""), Some(None), "too deep");
        assert_eq!(with("", r#""reply_shaped_drops": 3,"#), Some(Some(3)), "in the detector record");
        assert_eq!(with("", r#""reply_rule": {"reply_shaped_drops": 2},"#), Some(Some(2)));
        assert_eq!(with(r#""reply_shaped_drops": 1,"#, r#""reply_shaped_drops": 3,"#), Some(Some(1)), "bit-on first");
        let breakdown = r#""reply_shaped_drops": {"internet": 8}, "x": {"reply_shaped_drops": 8},"#;
        assert_eq!(with(breakdown, ""), Some(Some(8)), "a breakdown under the name is skipped");
        assert_eq!(with(r#""reply_shaped_drops": -1,"#, ""), Some(None), "not a count: skipped, the file is read");

        let text = inbound(
            r#""verdict": "pass","#,
            true,
            &BIT_ON.replace(r#""drops": 40,"#, r#""drops": 40, "reply_shaped_drops": 12,"#),
        );
        let row = inbound_row_of(&text);
        assert_eq!(row.state, State::Verified);
        let among_all_drops = "сбросов 40 (из них похожих на запоздалые ответы 12: детектору с правилом ответов не \
                               переданы), входящих сбросов защиты от сканирования портов 30;";
        assert!(row.notes.iter().any(|n| n.contains(among_all_drops)), "{:?}", row.notes);

        let only_reply = r#""b_port_scanning_bit_set": {"reply_shaped_drops": 4,
            "passive": {"by_origin_direction": {"port_scan_prevention/inbound": 9}}},"#;
        let row = inbound_row_of(&inbound(r#""verdict": "pass","#, true, only_reply));
        let expected = "фаза с включённым битом: сбросов, похожих на запоздалые ответы, 4 (детектору с правилом \
                        ответов не переданы), входящих сбросов защиты от сканирования портов 9;";
        assert!(row.notes.iter().any(|n| n.starts_with(expected)), "{:?}", row.notes);
    }

    #[test]
    fn zero_scan_prevention_drops_are_not_observed() {
        let none = BIT_ON.replace(r#""port_scan_prevention/inbound": 30,"#, "");
        let row = inbound_row_of(&inbound(r#""verdict": "pass","#, true, &none));
        assert_eq!(row.state, State::NotObserved);
        assert_eq!((row.ladder.occurs, row.ladder.process), (Mark::Partial, Mark::NotApplicable));
        assert!(row.notes.iter().any(|n| n.contains("нет ни одного входящего сброса")));
        assert!(row.notes.iter().any(|n| n.contains("портов 0")), "{:?}", row.notes);
        assert!(row.is_shortfall());
        let zero = BIT_ON.replace(r#""port_scan_prevention/inbound": 30"#, r#""port_scan_prevention/inbound": 0"#);
        assert_eq!(inbound_row_of(&inbound(r#""verdict": "pass","#, true, &zero)).state, State::NotObserved);
        let null = BIT_ON.replace(r#""port_scan_prevention/inbound": 30"#, r#""port_scan_prevention/inbound": null"#);
        assert_eq!(inbound_row_of(&inbound("", true, &null)).state, State::NotObserved, "before the verdict rule");
    }

    #[test]
    fn failed_checks_or_a_fail_verdict_fail_the_inbound_row() {
        let contradicting = inbound_row_of(&inbound(r#""verdict": "pass","#, false, BIT_ON));
        assert_eq!((contradicting.state, contradicting.ladder.occurs), (State::Failed, Mark::Fail));
        assert_eq!(contradicting.ladder.process, Mark::NotApplicable);
        assert!(contradicting.notes.iter().any(|n| n.contains("не пройдены: B.y")));
        assert!(contradicting.notes.iter().any(|n| n.contains("противоречит")));

        let failed_outside = inbound_row_of(&inbound(r#""verdict": "fail","#, true, BIT_ON));
        assert_eq!((failed_outside.state, failed_outside.ladder.semantics), (State::Failed, Mark::Fail));
        assert!(failed_outside.notes.iter().any(|n| n.ends_with("опыта: fail")));

        let none = BIT_ON.replace(r#""port_scan_prevention/inbound": 30,"#, "");
        assert_eq!(inbound_row_of(&inbound(r#""verdict": "fail","#, true, &none)).state, State::Failed);
        assert_eq!(inbound_row_of(&inbound(r#""verdict": "pass","#, false, &none)).state, State::Failed);
    }

    #[test]
    fn a_missing_verdict_or_bit_on_phase_is_partial() {
        let without_verdict = inbound_row_of(&inbound("", true, BIT_ON));
        assert_eq!((without_verdict.state, without_verdict.ladder.received), (State::Partial, Mark::Partial));
        assert!(without_verdict.notes.iter().any(|n| n.ends_with("опыта: нет")));
        let other_verdict = inbound_row_of(&inbound(r#""verdict": "maybe","#, true, BIT_ON));
        assert_eq!(other_verdict.state, State::Partial);

        let without_phase = inbound_row_of(&inbound(r#""verdict": "pass","#, true, ""));
        assert_eq!(without_phase.state, State::Partial);
        assert!(without_phase.notes.iter().any(|n| n.contains(BIT_ON_SECTION)), "{:?}", without_phase.notes);
        assert_eq!(without_phase.delivery_ms, None);
        let null_phase = inbound_row_of(&inbound(r#""verdict": "pass","#, true, r#""b_port_scanning_bit_set": null,"#));
        assert_eq!(null_phase.state, State::Partial);

        let without_directions = BIT_ON.replace("by_origin_direction", "by_something_else");
        let row = inbound_row_of(&inbound(r#""verdict": "pass","#, true, &without_directions));
        assert_eq!(row.state, State::Partial);
        assert!(row.notes.iter().any(|n| n.contains("не записала")), "{:?}", row.notes);
        assert!(row.notes.iter().any(|n| n.contains("сбросов 40")), "{:?}", row.notes);
    }

    #[test]
    fn no_checks_is_not_exercised_and_too_many_checks_partial() {
        let empty = r#"{"verdict": "pass", "checks": [],
            "b_port_scanning_bit_set": {"passive": {"by_origin_direction": {"port_scan_prevention/inbound": 3}}}}"#;
        let row = inbound_row_of(empty);
        assert_eq!((row.state, row.expect), (State::NotExercised, Expect::Verified));
        assert!(row.is_shortfall());

        let many: Vec<String> =
            (0..MAX_MERGED_CHECKS + 1).map(|i| format!(r#"{{"check":"B.{i}","pass":true}}"#)).collect();
        let text = format!(r#"{{"verdict": "pass", "checks": [{}], {BIT_ON} {ALERTS}}}"#, many.join(","));
        let row = inbound_row_of(&text);
        assert_eq!((row.state, row.ladder.occurs), (State::Partial, Mark::Partial));
        assert!(row.notes.iter().any(|n| n.contains("лишние не прочитаны")));
    }

    #[test]
    fn malformed_inbound_files_are_refused_and_give_a_failed_row() {
        let pass = r#""verdict": "pass","#;
        let bad = [
            "{".to_string(),
            r#"{"schema": "radar13.lab.wfp_inbound_watch", "verdict": "pass"}"#.to_string(),
            inbound(pass, true, BIT_ON).replace("radar13.lab.wfp_inbound_watch", "radar13.lab.other"),
            inbound(pass, true, r#""b_port_scanning_bit_set": [1, 2],"#),
            inbound(pass, true, r#""b_port_scanning_bit_set": {"passive": 3},"#),
            inbound(pass, true, &BIT_ON.replace(r#""drops": 40"#, r#""drops": -40"#)),
            inbound(pass, true, &BIT_ON.replace(r#""drops": 40"#, r#""drops": "40""#)),
            inbound(pass, true, &BIT_ON.replace(r#"inbound": 30"#, r#"inbound": 30.5"#)),
            inbound(pass, true, r#""b_port_scanning_bit_set": {"passive": {"by_origin_direction": 30}},"#),
            inbound(pass, true, &BIT_ON.replace(r#""min_ms": 2"#, r#""min_ms": "2""#)),
            inbound(pass, true, &BIT_ON.replace(r#""delivery_latency": {"#, r#""delivery_latency": 0, "x": {"#)),
            inbound(pass, true, BIT_ON).replace(r#""lan/scanner": 2"#, r#""lan/scanner": -2"#),
            inbound(pass, true, BIT_ON).replace(r#""alerts_by_scope_kind":"#, r#""alerts_by_scope_kind": 6, "x":"#),
            inbound(pass, true, BIT_ON).replace(r#""scan_detector": {"#, r#""scan_detector": "none", "x": {"#),
            inbound(r#""verdict": "pass", "version": "2","#, true, BIT_ON),
            inbound(r#""verdict": "pass", "version": 2.5,"#, true, BIT_ON),
            inbound(pass, true, BIT_ON).replace(r#""scan_detector": {"#, r#""scan_detector": {"with_reply_rule": 1,"#),
            inbound(pass, true, BIT_ON).replace(
                r#""scan_detector": {"#,
                r#""scan_detector": {"without_reply_rule": {"alerts_by_scope_kind": {"lan/x": "2"}},"#,
            ),
        ];
        for text in &bad {
            assert!(parse_inbound(text).is_err(), "{text}");
            let row = inbound_row_of(text);
            assert_eq!((row.id.as_str(), row.state), (INBOUND_ROW, State::Failed), "{text}");
            assert!(row.notes.iter().any(|n| n.contains("не прочитан")), "{text}");
        }
    }

    #[test]
    fn unknown_fields_and_nulls_are_tolerated() {
        let plain = inbound_row_of(&inbound(r#""verdict": "pass","#, true, BIT_ON));
        let extended = inbound(
            r#""verdict": "pass", "version": 7, "findings": ["x"], "new_section": {"drops": "many"},
               "internal_consistency": [{"check": "z", "pass": false}],"#,
            true,
            &BIT_ON
                .replace(r#""drops": 40,"#, r#""drops": 40, "by_scope": {"lan": "x"}, "remotes": null,"#)
                .replace(r#""passive":"#, r#""classifier": {"hits": 1.5}, "passive":"#),
        )
        .replace(r#""check": "A.x", "pass": true"#, r#""check": "A.x", "pass": true, "detail": {"a": [1]}"#);
        assert_eq!(inbound_row_of(&extended), plain);

        let no_schema =
            inbound(r#""verdict": "pass","#, true, BIT_ON).replace(r#""schema": "radar13.lab.wfp_inbound_watch","#, "");
        assert_eq!(inbound_row_of(&no_schema), plain);
        let null_schema =
            inbound(r#""verdict": "pass","#, true, BIT_ON).replace(r#""radar13.lab.wfp_inbound_watch""#, "null");
        assert_eq!(inbound_row_of(&null_schema), plain);

        let no_alerts = inbound(r#""verdict": "pass","#, true, BIT_ON).replace(ALERTS, r#""scan_detector": null"#);
        let file = parse_inbound(&no_alerts).unwrap_or_default();
        assert!(file.alerts.is_empty());
        let row = inbound_row(&file);
        assert_eq!(row.state, State::Verified);
        assert!(!row.notes.iter().any(|n| n.contains("тревог")));
        let no_latency = BIT_ON.replace(r#""count": 40, "min_ms": 2, "max_ms": 1000"#, r#""count": 0"#);
        assert_eq!(inbound_row_of(&inbound(r#""verdict": "pass","#, true, &no_latency)).delivery_ms, None);
    }

    #[test]
    fn alert_keys_are_counted_never_copied_and_sums_saturate() {
        let text = inbound(r#""verdict": "pass","#, true, BIT_ON).replace(
            r#""lan/scanner": 2"#,
            &format!(r#""lan/198.51.100.7": 2, "internet/x": {}, "loopback/scanner": 4"#, u64::MAX),
        );
        let file = parse_inbound(&text).unwrap_or_default();
        let counts = AlertCounts { total: u64::MAX, internet: u64::MAX, lan: 2 };
        assert_eq!(file.alerts, vec![DetectorAlerts { rule: ReplyRule::Unstated, counts }]);
        let row = serde_json::to_string(&inbound_row(&file)).unwrap_or_default();
        assert!(row.contains(&format!("тревог детектора сканов {}", u64::MAX)), "{row}");
        assert!(!row.contains("198.51") && !row.contains("loopback/") && !row.contains("internet/x"), "{row}");
    }
}
