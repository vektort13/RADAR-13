//! Orchestration of `run` and `matrix`: repetitions, captures, row assembly,
//! result files.
//!
//! # Algorithm (`run` and `matrix`)
//!
//! 1. Environment check ([`crate::env`]); any problem ends the run with exit
//!    code 3 before anything is started. The simulator must exist (else 3).
//! 2. Read the interactive clipboard's sequence number (a change counter,
//!    not content).
//! 3. Schema check ([`crate::schema`]).
//! 4. For every selected scenario and every repetition: one capture
//!    ([`crate::capture`]) around one simulator run ([`crate::sim`]). The
//!    repetition is valid when the capture is valid, the simulator exited with
//!    0 within its time limit and its report parsed. Valid repetitions are
//!    evaluated ([`crate::evaluate`]). An ETW access-denied error ends the run
//!    with exit code 3; other capture errors make the repetition invalid.
//! 5. Rows ([`crate::rows::aggregate`]) for every live row whose scenarios
//!    were run (`matrix`: every row, also those without a scenario).
//! 6. `matrix` only: merge `wfp-deny-retry.json`, `wfp-inbound-watch.json`
//!    and `e2e-service.json` from `<results>/<build>/` (module
//!    [`crate::merge`]), and write `matrix.json` and `matrix.md` there.
//! 7. Read the sequence number again; check that none of the session names
//!    used still exists.
//! 8. Exit code: 1 when a schema is not verified or a row expected `verified`
//!    is not, else 0.

use std::io::Write;
use std::path::{Path, PathBuf};

use r13_etw::canary::{clipboard_sequence_number, current_process_key};
use r13_etw::session_exists;
use r13_model::ProcessKey;

use crate::capture::{self, CaptureError, SESSION_PREFIX};
use crate::cli::LiveOptions;
use crate::env::EnvFacts;
use crate::evaluate::{self, Item, Outcome, Sample, Trial};
use crate::matrix::{MATRIX_SCHEMA, MATRIX_VERSION, Matrix, MergedFile, Safety, ScenarioSummary};
use crate::merge;
use crate::rows::{self, Area, EVERY_SCENARIO, RepFacts, RowResult, Summary};
use crate::scenarios::Scenario;
use crate::schema::SchemaResult;
use crate::sim;

/// Exit code: every expected row verified.
pub const EXIT_OK: i32 = 0;
/// Exit code: some row not verified.
pub const EXIT_SHORTFALL: i32 = 1;
/// Exit code: usage error.
pub const EXIT_USAGE: i32 = 2;
/// Exit code: environment not suitable.
pub const EXIT_ENVIRONMENT: i32 = 3;

/// One repetition.
#[derive(Debug, Default)]
pub struct Rep {
    /// Whether it was evaluated.
    pub valid: bool,
    /// Why not (Russian).
    pub invalid_reason: Option<String>,
    /// Its samples.
    pub samples: Vec<Sample>,
}

/// All repetitions of one scenario.
#[derive(Debug)]
pub struct ScenarioRun {
    /// The scenario.
    pub scenario: &'static Scenario,
    /// Repetitions in order.
    pub reps: Vec<Rep>,
}

/// The result of the live part.
#[derive(Debug, Default)]
pub struct LiveRun {
    /// Per scenario.
    pub scenarios: Vec<ScenarioRun>,
    /// Every session name used.
    pub sessions: Vec<String>,
    /// Every simulator report that checked the interactive clipboard said unchanged.
    pub sim_clipboard_unchanged: bool,
}

/// A failure that ends the live run.
#[derive(Debug)]
pub enum Fatal {
    /// Exit code 3 with this message.
    Environment(String),
}

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fatal::Environment(m) => f.write_str(m),
        }
    }
}

fn describe_checks(sample: &Sample) -> String {
    let bad: Vec<String> = sample
        .checks
        .iter()
        .filter_map(|c| match &c.outcome {
            Outcome::Pass => None,
            Outcome::Fail(m) => Some(format!("[{}] FAIL {m}", c.step)),
            Outcome::Missing(m) => Some(format!("[{}] MISSING {m}", c.step)),
            Outcome::Undecided(m) => Some(format!("[{}] UNDECIDED {m}", c.step)),
        })
        .collect();
    if bad.is_empty() { "ok".to_string() } else { bad.join(" | ") }
}

/// Runs one repetition.
fn repetition(
    scenario: &'static Scenario,
    sim_path: &Path,
    probe: ProcessKey,
    session: &str,
    verbose: bool,
    log: &mut dyn Write,
    sim_clipboard_unchanged: &mut bool,
) -> Result<Rep, Fatal> {
    let captured = capture::capture(session, probe, || sim::run(sim_path, scenario.sim_args));
    let (cap, sim_result) = match captured {
        Ok(v) => v,
        Err(e) if e.is_access_denied() => return Err(Fatal::Environment(e.to_string())),
        Err(e @ (CaptureError::Session(_) | CaptureError::Consumer(_))) => {
            return Ok(Rep {
                valid: false,
                invalid_reason: Some(format!("запись не началась: {e}")),
                samples: Vec::new(),
            });
        }
    };
    let run = match sim_result {
        Ok(run) => run,
        Err(e) => return Err(Fatal::Environment(e.to_string())),
    };
    let mut reasons: Vec<String> = cap.invalid_reason().into_iter().collect();
    if run.timed_out {
        reasons.push("имитатор не уложился во время и был остановлен".into());
    } else if run.exit_code != Some(0) {
        reasons.push(format!("имитатор завершился с кодом {}", run.exit_code.map_or("?".into(), |c| c.to_string())));
    }
    let report = match &run.report {
        Ok(r) => Some(r),
        Err(e) => {
            reasons.push(format!("отчёт имитатора не прочитан: {e}"));
            None
        }
    };
    if report.and_then(|r| r.interactive_clipboard_unchanged) == Some(false) {
        *sim_clipboard_unchanged = false;
    }
    let undecoded: Vec<(u16, &str)> = cap
        .seen
        .iter()
        .filter_map(|e| match e.item {
            Item::Undecoded(reason) => Some((e.id, reason)),
            _ => None,
        })
        .collect();
    let valid = reasons.is_empty();
    let samples = match (valid, report) {
        (true, Some(report)) => evaluate::evaluate(&Trial {
            kind: scenario.kind,
            report,
            sim_exit: run.exit_code.unwrap_or(-1),
            seen: &cap.seen,
            probe,
            spawned_utc_ms: run.spawned_utc_ms,
        }),
        _ => Vec::new(),
    };
    let _ = writeln!(
        log,
        "  {} [{}]: {} events kept, marker {}, {} samples{}",
        scenario.name,
        session,
        cap.seen.len(),
        if cap.marker_natural {
            "on time"
        } else if cap.marker_seen {
            "after flush"
        } else {
            "MISSING"
        },
        samples.len(),
        if valid { String::new() } else { format!(", INVALID: {}", reasons.join(", ")) }
    );
    if !undecoded.is_empty() {
        let _ = writeln!(log, "    undecoded events (id, reason): {undecoded:?}");
    }
    if verbose {
        let _ = writeln!(
            log,
            "    simulator pid {} exit {:?}; stderr: {}",
            run.pid,
            run.exit_code,
            run.stderr.lines().next().unwrap_or("")
        );
        for s in &samples {
            let _ = writeln!(
                log,
                "    {:<24} events {:>2} step->event {:?} delivery {:?}: {}",
                s.row,
                s.events,
                s.step_to_event_ms,
                s.delivery_ms,
                describe_checks(s)
            );
        }
    }
    Ok(Rep { valid, invalid_reason: (!valid).then(|| reasons.join(", ")), samples })
}

/// Runs the selected scenarios (algorithm step 4).
pub fn run_live(
    selection: &[&'static Scenario],
    options: &LiveOptions,
    sim_path: &Path,
    log: &mut dyn Write,
) -> Result<LiveRun, Fatal> {
    let probe = current_process_key().map_err(|e| Fatal::Environment(format!("own process key: {e}")))?;
    let mut live = LiveRun { sim_clipboard_unchanged: true, ..LiveRun::default() };
    for scenario in selection {
        let mut reps = Vec::new();
        for _ in 0..options.repeat {
            let session = format!("{SESSION_PREFIX}-{}-{}", probe.pid, live.sessions.len() + 1);
            live.sessions.push(session.clone());
            let rep = repetition(
                scenario,
                sim_path,
                probe,
                &session,
                options.verbose,
                log,
                &mut live.sim_clipboard_unchanged,
            );
            match rep {
                Ok(rep) => reps.push(rep),
                Err(fatal) => {
                    live.scenarios.push(ScenarioRun { scenario, reps });
                    return Err(fatal);
                }
            }
        }
        live.scenarios.push(ScenarioRun { scenario, reps });
    }
    Ok(live)
}

/// Builds the live rows (algorithm step 5). `include_unrun`: also rows whose
/// scenarios were not run (the matrix shows every row).
pub fn build_rows(live: &LiveRun, schemas: &[SchemaResult], include_unrun: bool) -> Vec<RowResult> {
    let mut out = Vec::new();
    for spec in rows::ROWS {
        let feeding: Vec<&ScenarioRun> = live
            .scenarios
            .iter()
            .filter(|s| spec.scenarios.iter().any(|n| *n == EVERY_SCENARIO || *n == s.scenario.name))
            .collect();
        if feeding.is_empty() && !include_unrun {
            continue;
        }
        let mut facts = RepFacts::default();
        let mut samples: Vec<&Sample> = Vec::new();
        for run in &feeding {
            for rep in &run.reps {
                facts.run += 1;
                if rep.valid {
                    facts.valid += 1;
                    samples.extend(rep.samples.iter().filter(|s| s.row == spec.id));
                } else if let Some(reason) = &rep.invalid_reason
                    && !facts.invalid_reasons.contains(reason)
                    && facts.invalid_reasons.len() < rows::MAX_ROW_NOTES
                {
                    facts.invalid_reasons.push(reason.clone());
                }
            }
        }
        out.push(rows::aggregate(spec, &samples, &facts, schemas));
    }
    out
}

/// Scenario summaries for the matrix.
pub fn scenario_summaries(live: &LiveRun) -> Vec<ScenarioSummary> {
    live.scenarios
        .iter()
        .map(|s| {
            let mut invalid_reasons: Vec<String> = Vec::new();
            for reason in s.reps.iter().filter_map(|r| r.invalid_reason.as_ref()) {
                if !invalid_reasons.contains(reason) {
                    invalid_reasons.push(reason.clone());
                }
            }
            ScenarioSummary {
                name: s.scenario.name.to_string(),
                sim_args: s.scenario.sim_args.iter().map(|a| (*a).to_string()).collect(),
                repetitions: u32::try_from(s.reps.len()).unwrap_or(u32::MAX),
                valid: u32::try_from(s.reps.iter().filter(|r| r.valid).count()).unwrap_or(u32::MAX),
                invalid_reasons,
            }
        })
        .collect()
}

/// Merged rows and the merged-file records (algorithm step 6).
pub fn merged_rows(dir: &Path) -> (Vec<RowResult>, Vec<MergedFile>) {
    let mut rows = Vec::new();
    let mut files = Vec::new();
    match merge::read_file(&dir.join(merge::WFP_FILE)).and_then(|t| t.map(|t| merge::parse(&t)).transpose()) {
        Ok(Some(file)) => {
            files.push(MergedFile { file: merge::WFP_FILE.into(), present: true, verdict: file.verdict.clone() });
            rows.extend(merge::wfp_rows(&file));
        }
        Ok(None) => {
            files.push(MergedFile { file: merge::WFP_FILE.into(), present: false, verdict: None });
            rows.push(merge::unavailable_row("net.wfp", Area::Network, "Опыт WFP", merge::WFP_FILE, None));
        }
        Err(e) => {
            files.push(MergedFile { file: merge::WFP_FILE.into(), present: true, verdict: None });
            rows.push(merge::unavailable_row("net.wfp", Area::Network, "Опыт WFP", merge::WFP_FILE, Some(e)));
        }
    }
    let inbound_unavailable = |problem| {
        merge::unavailable_row(merge::INBOUND_ROW, Area::Network, merge::INBOUND_TITLE, merge::INBOUND_FILE, problem)
    };
    let inbound_path = dir.join(merge::INBOUND_FILE);
    match merge::read_file(&inbound_path).and_then(|t| t.map(|t| merge::parse_inbound(&t)).transpose()) {
        Ok(Some(file)) => {
            let verdict = file.result.verdict.clone();
            files.push(MergedFile { file: merge::INBOUND_FILE.into(), present: true, verdict });
            rows.push(merge::inbound_row(&file));
        }
        Ok(None) => {
            files.push(MergedFile { file: merge::INBOUND_FILE.into(), present: false, verdict: None });
            rows.push(inbound_unavailable(None));
        }
        Err(e) => {
            files.push(MergedFile { file: merge::INBOUND_FILE.into(), present: true, verdict: None });
            rows.push(inbound_unavailable(Some(e)));
        }
    }
    let title = "Служба целиком: событие от датчика до журнала и интерфейса";
    match merge::read_file(&dir.join(merge::E2E_FILE)).and_then(|t| t.map(|t| merge::parse(&t)).transpose()) {
        Ok(Some(file)) => {
            files.push(MergedFile { file: merge::E2E_FILE.into(), present: true, verdict: file.verdict.clone() });
            rows.push(merge::e2e_row(&file));
        }
        Ok(None) => {
            files.push(MergedFile { file: merge::E2E_FILE.into(), present: false, verdict: None });
            rows.push(merge::unavailable_row("service.e2e", Area::Service, title, merge::E2E_FILE, None));
        }
        Err(e) => {
            files.push(MergedFile { file: merge::E2E_FILE.into(), present: true, verdict: None });
            rows.push(merge::unavailable_row("service.e2e", Area::Service, title, merge::E2E_FILE, Some(e)));
        }
    }
    (rows, files)
}

/// Sessions of `names` that still exist (algorithm step 7).
pub fn sessions_left(names: &[String]) -> Vec<String> {
    names.iter().filter(|n| session_exists(n).unwrap_or(true)).cloned().collect()
}

/// The exit code of a finished run (algorithm step 8).
pub fn exit_code(schemas: &[SchemaResult], rows: &[RowResult]) -> i32 {
    if schemas.iter().all(|s| s.verified) && rows.iter().all(|r| !r.is_shortfall()) { EXIT_OK } else { EXIT_SHORTFALL }
}

/// Inputs of [`write_matrix`].
#[derive(Debug)]
pub struct MatrixInputs<'a> {
    /// Environment facts.
    pub env: &'a EnvFacts,
    /// Schema results.
    pub schemas: &'a [SchemaResult],
    /// The live run.
    pub live: &'a LiveRun,
    /// Every row, merged ones included.
    pub rows: Vec<RowResult>,
    /// Merged files.
    pub merged: Vec<MergedFile>,
    /// Repetitions per scenario.
    pub repeat: u32,
    /// Interactive clipboard unchanged over the run.
    pub clipboard_unchanged: bool,
    /// Sessions still present.
    pub sessions_left: u32,
}

/// Assembles the matrix document.
pub fn assemble(inputs: MatrixInputs<'_>) -> Matrix {
    let captures_valid = inputs.live.scenarios.iter().flat_map(|s| &s.reps).filter(|r| r.valid).count();
    let summary = Summary::of(&inputs.rows);
    Matrix {
        schema: MATRIX_SCHEMA.into(),
        version: MATRIX_VERSION,
        build: inputs.env.build_label(),
        generated_utc_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        probe_version: env!("CARGO_PKG_VERSION").into(),
        repetitions: inputs.repeat,
        environment: inputs.env.clone(),
        safety: Safety {
            interactive_clipboard_unchanged: inputs.clipboard_unchanged,
            simulator_reports_clipboard_unchanged: inputs.live.sim_clipboard_unchanged,
            sessions_started: u32::try_from(inputs.live.sessions.len()).unwrap_or(u32::MAX),
            sessions_left: inputs.sessions_left,
            captures_valid: u32::try_from(captures_valid).unwrap_or(u32::MAX),
        },
        scenarios: scenario_summaries(inputs.live),
        schemas: inputs.schemas.to_vec(),
        rows: inputs.rows,
        merged: inputs.merged,
        summary,
    }
}

/// Writes `matrix.json` and `matrix.md` into `dir`; returns their paths.
pub fn write_matrix(dir: &Path, matrix: &Matrix) -> std::io::Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(dir)?;
    let json = serde_json::to_string_pretty(matrix).map_err(std::io::Error::other)?;
    let json_path = dir.join("matrix.json");
    std::fs::write(&json_path, json + "\n")?;
    let md_path = dir.join("matrix.md");
    std::fs::write(&md_path, crate::matrix::render_markdown(matrix))?;
    Ok((json_path, md_path))
}

/// The interactive clipboard's sequence number (a counter, never content).
pub fn clipboard_counter() -> u32 {
    clipboard_sequence_number()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluate::Check;
    use crate::rows::State;
    use crate::scenarios;

    fn live_with(name: &str, reps: Vec<Rep>) -> LiveRun {
        let scenario = scenarios::find(name).unwrap_or(&scenarios::SCENARIOS[0]);
        LiveRun { scenarios: vec![ScenarioRun { scenario, reps }], sessions: Vec::new(), sim_clipboard_unchanged: true }
    }

    fn good(row: &'static str) -> Sample {
        Sample {
            row,
            checks: vec![Check { step: 2, outcome: Outcome::Pass }, Check { step: 3, outcome: Outcome::Pass }],
            events: 1,
            step_to_event_ms: vec![0],
            delivery_ms: vec![800],
            notes_dropped: 0,
        }
    }

    #[test]
    fn rows_of_a_partial_run_and_of_the_matrix() {
        let live = live_with(
            "kbd-raw",
            vec![
                Rep { valid: true, invalid_reason: None, samples: vec![good("kbd.raw"), good("proc.start")] },
                Rep { valid: false, invalid_reason: Some("потери".into()), samples: Vec::new() },
            ],
        );
        let rows = build_rows(&live, &[], false);
        let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["kbd.raw", "proc.rundown", "proc.start", "proc.exit"]);
        let raw = &rows[0];
        assert_eq!((raw.state, raw.repetitions.run, raw.repetitions.valid), (State::Verified, 2, 1));
        assert!(raw.notes.iter().any(|n| n.contains("потери")));
        let all = build_rows(&live, &[], true);
        assert_eq!(all.len(), rows::ROWS.len());
        assert!(all.iter().any(|r| r.id == "kbd.winevent" && r.state == State::NotExercised && !r.is_shortfall()));
        assert_eq!(exit_code(&[], &rows), EXIT_SHORTFALL, "proc.rundown has no sample");
    }

    #[test]
    fn merged_rows_from_the_lab_tree_or_absent_files() {
        let (rows, files) = merged_rows(Path::new("target/no/such/dir"));
        assert_eq!(files.iter().filter(|f| !f.present).count(), 3);
        assert!(rows.iter().all(|r| r.state == State::NotExercised));
        let inbound: Vec<&RowResult> = rows.iter().filter(|r| r.id == merge::INBOUND_ROW).collect();
        assert_eq!(inbound.len(), 1);
        assert!(!inbound[0].is_shortfall() && inbound[0].notes.iter().any(|n| n.contains(merge::INBOUND_FILE)));
        // The repository's own result for this build, when the crate is tested in place.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab/results/26200.9974");
        if dir.join(merge::WFP_FILE).is_file() {
            let (rows, _) = merged_rows(&dir);
            // The inbound watch's state is judged by the matrix run itself (a
            // later watch may legitimately fail or see nothing), so only its
            // presence is asserted here, plus that the reader still
            // understands the file's layout: a passing experiment never gives
            // a partial or failed row, and its detectors are always named.
            let mut deny_retry = rows.iter().filter(|r| r.area == Area::Network && r.id != merge::INBOUND_ROW);
            assert!(deny_retry.all(|r| r.state == State::Verified), "{rows:?}");
            assert_eq!(rows.iter().filter(|r| r.id == merge::INBOUND_ROW).count(), 1);
            if let Ok(Some(text)) = merge::read_file(&dir.join(merge::INBOUND_FILE)) {
                let file = merge::parse_inbound(&text);
                assert!(file.is_ok(), "{file:?}");
                if let Ok(file) = file
                    && file.result.verdict.as_deref() == Some("pass")
                {
                    let row = merge::inbound_row(&file);
                    assert!(matches!(row.state, State::Verified | State::NotObserved), "{:?}", row.notes);
                    assert!(!file.alerts.is_empty(), "{file:?}");
                    assert!(file.alerts.iter().all(|a| a.rule != merge::ReplyRule::Unstated), "{file:?}");
                    if file.version.is_some_and(|v| v >= 2) {
                        let reply_shaped = file.bit_on.as_ref().and_then(|phase| phase.reply_shaped_drops);
                        assert!(reply_shaped.is_some(), "{file:?}");
                    }
                }
            }
        }
    }

    /// Removes its directory when dropped, also when an assertion fails.
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_malformed_inbound_file_gives_a_failed_row_and_a_good_one_its_own_row() {
        let dir = TempDir(std::env::temp_dir().join(format!("r13-lab-merge-{}", std::process::id())));
        assert!(std::fs::create_dir_all(&dir.0).is_ok());
        let path = dir.0.join(merge::INBOUND_FILE);

        assert!(std::fs::write(&path, r#"{"checks": [], "b_port_scanning_bit_set": 7}"#).is_ok());
        let (rows, files) = merged_rows(&dir.0);
        let row = rows.iter().find(|r| r.id == merge::INBOUND_ROW);
        assert_eq!(row.map(|r| (r.state, r.is_shortfall())), Some((State::Failed, true)));
        let record = files.iter().find(|f| f.file == merge::INBOUND_FILE);
        assert_eq!(record.map(|f| (f.present, f.verdict.clone())), Some((true, None)));

        let good = r#"{"verdict": "pass", "checks": [{"check": "B.x", "pass": true}],
            "b_port_scanning_bit_set": {"passive": {"by_origin_direction": {"port_scan_prevention/inbound": 3}}}}"#;
        assert!(std::fs::write(&path, good).is_ok());
        let (rows, files) = merged_rows(&dir.0);
        let row = rows.iter().find(|r| r.id == merge::INBOUND_ROW);
        assert_eq!(row.map(|r| (r.state, r.area)), Some((State::Verified, Area::Network)));
        let record = files.iter().find(|f| f.file == merge::INBOUND_FILE);
        assert_eq!(record.and_then(|f| f.verdict.clone()).as_deref(), Some("pass"));
    }

    #[test]
    fn matrix_assembly_counts_captures_and_sessions() {
        let live = live_with("hotkey", vec![Rep { valid: true, invalid_reason: None, samples: Vec::new() }]);
        let env = crate::env::collect();
        let m = assemble(MatrixInputs {
            env: &env,
            schemas: &[],
            live: &live,
            rows: Vec::new(),
            merged: Vec::new(),
            repeat: 1,
            clipboard_unchanged: true,
            sessions_left: 0,
        });
        assert_eq!((m.safety.captures_valid, m.scenarios.len()), (1, 1));
        assert_eq!(m.build, env.build_label());
    }
}
