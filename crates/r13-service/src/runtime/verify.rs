//! `radar13-service verify-journal`: verifies the journal of a data
//! directory and prints one JSON object.
//!
//! # Places
//!
//! `--data-dir DIR` reads `DIR\journal` and `anchor.json` from
//! `--anchor-dir` (default `DIR`). `--installed` takes both from the
//! installed service's layout (`%ProgramData%\RADAR-13\data` and
//! `...\anchor`, [`super::installed`]); reading them needs an elevated
//! administrator (the installer gives Administrators read access only).
//!
//! # Steps
//!
//! 1. If `anchor.json` exists (the anchor exported at the last clean stop),
//!    it is read; an unreadable anchor is reported and verification goes on
//!    without it.
//! 2. `r13_journal::verify_dir(journal, anchor)`: the hash chain from the
//!    first stored record, record by record, without changing anything.
//! 3. One more pass, oldest first, through the forward reader
//!    ([`super::store::replay_forward`], which verifies as it reads and skips
//!    the records at which a break is reported), collects the service runs:
//!    every `ServiceStart` (with `previous_run_closed_cleanly`, the gap and
//!    the reason, `service.unclean_stop` after an unclean end), every
//!    `ServiceStop` (with its reason code) and every `JournalPruned` (the
//!    numbers retention removed and the first kept record), at most
//!    [`MAX_RUNS_REPORTED`] (the newest are kept), and counts the records by
//!    kind. The report's `forward` object says how many records and pages
//!    that pass read and how many breaks it met.
//! 4. With `--event-log` only (accepted with `--installed` only: the events
//!    witness the installed journal and no other): the checkpoint events of
//!    the Application log under the product source `RADAR-13` (event id
//!    1001) are read, newest
//!    first, at most `r13_journal::MAX_WITNESS_EVENTS` = 4096
//!    (`EventLogWitness::product().read`), and compared with the journal by
//!    `r13_journal::verify_witness` (one more verifying walk). The report's
//!    `witness` object carries the verdict word, the outcome counts, the
//!    journal's checkpoint counts and at most [`MAX_WITNESS_PROBLEMS`] = 64
//!    entries whose outcome is not `matches` (in the order read). Reading the
//!    log needs no administrator; it changes nothing.
//!
//! Exit code 0 when the chain is intact, the anchor, if any, matches, and,
//! with `--event-log`, the log could be read and its verdict does not alarm
//! (`contradicted`, `logged_out_of_window` and `no_witness_events` alarm —
//! the last also when the only entries are unreadable or older than the
//! retained journal; `inconclusive` and `nothing_to_compare` pass but do not
//! confirm, the report says which); 1 otherwise (or when the directory
//! cannot be read).
//!
//! What a clean result does NOT prove: that no record was removed after the
//! anchor was written, nor that the directory and the anchor were not
//! rolled back together; the hash is not keyed, so a rewrite that recomputes
//! every later hash is only detected against an anchor kept elsewhere (see
//! the `r13_journal` store documentation). A `consistent` witness verdict
//! does not prove that RADAR-13 wrote the events (any account that may
//! write the Application log can write under the source name), nor anything
//! about records after the newest witnessed checkpoint. The developer
//! console attaches no witness, and its journals cannot be compared with
//! the product's events (`--event-log` needs `--installed`).

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use r13_journal::store::read_anchor;
use r13_journal::witness::{MAX_WITNESS_EVENTS, PRODUCT_SOURCE};
use r13_journal::{
    AnchorStatus, EventLogWitness, Witness, WitnessOutcome, WitnessRead, WitnessReport, verify_dir, verify_witness,
};
use r13_model::RecordBody;
use serde_json::{Value, json};

use super::cli::{JournalPlace, VerifyOptions};
use super::installed::InstalledLayout;
use super::print_json_line;
use super::store::{DataDir, replay_forward};

/// Service runs listed in the report (the newest).
pub const MAX_RUNS_REPORTED: usize = 64;
/// Witness entries listed in the report whose outcome is not `matches`.
pub const MAX_WITNESS_PROBLEMS: usize = 64;
/// Exit code: intact.
pub const EXIT_OK: i32 = 0;
/// Exit code: broken, anchor mismatch, or unreadable.
pub const EXIT_FAILED: i32 = 1;

fn anchor_json(status: &AnchorStatus) -> Value {
    match status {
        AnchorStatus::NotProvided => json!({ "status": "not_provided" }),
        AnchorStatus::Matches => json!({ "status": "matches" }),
        AnchorStatus::TailTruncated { anchor_seq, last_seq } => {
            json!({ "status": "tail_truncated", "anchor_seq": anchor_seq, "last_seq": last_seq })
        }
        AnchorStatus::Diverged { anchor_seq } => json!({ "status": "diverged", "anchor_seq": anchor_seq }),
        AnchorStatus::BeforeRetained { anchor_seq, first_seq } => {
            json!({ "status": "before_retained", "anchor_seq": anchor_seq, "first_seq": first_seq })
        }
    }
}

fn body_kind(body: &RecordBody) -> &'static str {
    match body {
        RecordBody::Observation { .. } => "observation",
        RecordBody::Policy { .. } => "policy",
        RecordBody::ServiceStart { .. } => "service_start",
        RecordBody::ServiceStop { .. } => "service_stop",
        RecordBody::Checkpoint { .. } => "checkpoint",
        RecordBody::SystemSettingChanged { .. } => "system_setting_changed",
        RecordBody::JournalPruned { .. } => "journal_pruned",
        RecordBody::NetBlockChanged { .. } => "net_block_changed",
    }
}

/// The `witness` object of the report (module documentation, step 4), and
/// whether it lets the verification pass. Pure.
pub fn witness_json(report: &WitnessReport) -> (Value, bool) {
    let problems: Vec<Value> = report
        .checks
        .iter()
        .filter(|check| check.outcome != WitnessOutcome::Matches)
        .take(MAX_WITNESS_PROBLEMS)
        .map(|check| {
            json!({
                "record_id": check.record_id,
                "seq": check.seq,
                "outcome": check.outcome.word(),
                "logged_delay_ms": check.logged_delay_ms,
            })
        })
        .collect();
    let counts = &report.counts;
    let value = json!({
        "source": PRODUCT_SOURCE,
        "verdict": report.verdict.word(),
        "confirms": report.verdict.confirms(),
        "alarms": report.verdict.alarms(),
        "entries_checked": report.checks.len(),
        "counts": {
            "matches": counts.matches,
            "hash_mismatch": counts.hash_mismatch,
            "missing": counts.missing,
            "beyond_end": counts.beyond_end,
            "before_retained": counts.before_retained,
            "unreadable": counts.unreadable,
            "logged_out_of_window": counts.logged_out_of_window,
        },
        "ignored_beyond_cap": report.ignored_beyond_cap,
        "other_events": report.other_events,
        "witness_more": report.witness_more,
        "journal_checkpoints": report.journal_checkpoints,
        "journal_checkpoints_witnessed": report.journal_checkpoints_witnessed,
        "newest_journal_checkpoint": report.newest_journal_checkpoint,
        "highest_stated_seq": report.highest_stated_seq,
        "journal_last_seq": report.journal_last_seq,
        "problems": problems,
    });
    (value, !report.verdict.alarms())
}

/// Reads the product witness and compares it with `journal`; the `witness`
/// object and whether it passes. A read failure is reported and fails.
fn check_event_log(journal: &Path) -> (Value, bool) {
    let read: WitnessRead = match EventLogWitness::product().read(MAX_WITNESS_EVENTS) {
        Ok(read) => read,
        Err(error) => {
            return (json!({ "source": PRODUCT_SOURCE, "error": error.kind.word(), "detail": error.detail }), false);
        }
    };
    match verify_witness(journal, &read) {
        Ok(report) => witness_json(&report),
        Err(error) => (json!({ "source": PRODUCT_SOURCE, "error": error.code() }), false),
    }
}

/// The data directory and anchor directory of `place`.
fn locate(place: &JournalPlace) -> Result<DataDir, String> {
    Ok(match place {
        JournalPlace::Dir { data_dir, anchor_dir: None } => DataDir::new(data_dir),
        JournalPlace::Dir { data_dir, anchor_dir: Some(anchor) } => {
            DataDir::new(data_dir).with_anchor_dir(PathBuf::from(anchor))
        }
        JournalPlace::Installed => {
            let layout = InstalledLayout::locate()?;
            DataDir::new(layout.data).with_anchor_dir(layout.anchor)
        }
    })
}

/// Builds the report; `Err` when the directory cannot be read.
pub fn report(options: &VerifyOptions) -> Result<(Value, bool), String> {
    let data = locate(&options.place)?;
    let journal = data.journal();
    if !journal.is_dir() {
        return Err(format!("{} has no journal directory", data.root().display()));
    }
    let (anchor, anchor_error) = if data.anchor().exists() {
        match read_anchor(data.anchor()) {
            Ok(anchor) => (Some(anchor), None),
            Err(error) => (None, Some(error.code().to_string())),
        }
    } else {
        (None, None)
    };
    let verified = verify_dir(&journal, anchor.as_ref()).map_err(|error| format!("verify: {error}"))?;

    let mut runs: VecDeque<Value> = VecDeque::new();
    let mut kinds: BTreeMap<&'static str, u64> = BTreeMap::new();
    let forward = replay_forward(&journal, &mut |record| {
        let kind = body_kind(&record.body);
        *kinds.entry(kind).or_insert(0) += 1;
        let run = match &record.body {
            RecordBody::ServiceStart { version, previous_run_closed_cleanly, gap_from_utc_ms, reason } => Some(json!({
                "seq": record.seq,
                "kind": kind,
                "utc_ms": record.at.utc_ms,
                "generation": record.generation,
                "version": version,
                "previous_run_closed_cleanly": previous_run_closed_cleanly,
                "gap_from_utc_ms": gap_from_utc_ms,
                "reason": reason,
            })),
            RecordBody::JournalPruned { from_seq, to_seq, segments, first_kept_seq, .. } => Some(json!({
                "seq": record.seq,
                "kind": kind,
                "utc_ms": record.at.utc_ms,
                "generation": record.generation,
                "from_seq": from_seq,
                "to_seq": to_seq,
                "segments": segments,
                "first_kept_seq": first_kept_seq,
            })),
            RecordBody::ServiceStop { reason } => Some(json!({
                "seq": record.seq,
                "kind": kind,
                "utc_ms": record.at.utc_ms,
                "generation": record.generation,
                "reason": reason,
            })),
            _ => None,
        };
        if let Some(run) = run {
            if runs.len() >= MAX_RUNS_REPORTED {
                runs.pop_front();
            }
            runs.push_back(run);
        }
    })
    .map_err(|error| format!("read: {}", error.code))?;

    let anchor_ok = !matches!(verified.anchor, AnchorStatus::TailTruncated { .. } | AnchorStatus::Diverged { .. });
    let (witness, witness_ok) = if options.event_log { check_event_log(&journal) } else { (Value::Null, true) };
    let ok = verified.chain_intact() && anchor_ok && witness_ok;
    let breaks: Vec<Value> = verified
        .breaks
        .iter()
        .map(|b| json!({ "segment": b.segment, "line": b.line, "seq": b.seq, "code": b.kind.code() }))
        .collect();
    let anomalies: Vec<Value> = verified
        .anomalies
        .iter()
        .map(|a| json!({ "segment": a.segment, "line": a.line, "code": a.kind.code() }))
        .collect();
    let value = json!({
        "type": "journal_verification",
        "ok": ok,
        "chain_intact": verified.chain_intact(),
        "anchored": verified.anchored(),
        "records": verified.records,
        "first_seq": verified.first_seq,
        "last_seq": verified.last_seq,
        "head": verified.head,
        "segments": verified.segments,
        "torn_tail": verified.torn_tail,
        "pruned_prefix": verified.pruned_prefix,
        "breaks_total": verified.breaks_total,
        "breaks": breaks,
        "anomalies_total": verified.anomalies_total,
        "anomalies": anomalies,
        "anchor": anchor_json(&verified.anchor),
        "anchor_file_error": anchor_error,
        "kinds": kinds,
        "forward": {
            "records": forward.records,
            "pages": forward.pages,
            "breaks": forward.breaks,
            "anomalies": forward.anomalies,
            "torn_tail": forward.torn_tail,
        },
        "runs": runs,
        "witness": witness,
    });
    Ok((value, ok))
}

/// Runs `verify-journal` and returns the exit code.
pub fn run(options: &VerifyOptions) -> i32 {
    match report(options) {
        Ok((value, ok)) => {
            print_json_line(&value);
            if ok { EXIT_OK } else { EXIT_FAILED }
        }
        Err(error) => {
            print_json_line(&json!({ "type": "journal_verification", "ok": false, "error": error }));
            EXIT_FAILED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_directory_is_an_error_not_a_pass() {
        let dir = std::env::temp_dir().join(format!("r13-verify-missing-{}", std::process::id()));
        let options = VerifyOptions { place: JournalPlace::Dir { data_dir: dir, anchor_dir: None }, event_log: false };
        assert!(report(&options).is_err());
    }

    fn witness_report(verdict: r13_journal::WitnessVerdict, outcomes: &[WitnessOutcome]) -> WitnessReport {
        WitnessReport {
            verdict,
            checks: outcomes
                .iter()
                .enumerate()
                .map(|(index, outcome)| r13_journal::witness::WitnessCheck {
                    record_id: Some(index as u64 + 1),
                    seq: Some(1_000 * (index as u64 + 1)),
                    logged_delay_ms: Some(1),
                    outcome: *outcome,
                })
                .collect(),
            counts: r13_journal::witness::WitnessCounts::default(),
            ignored_beyond_cap: 0,
            other_events: 0,
            witness_more: false,
            journal_checkpoints: 2,
            journal_checkpoints_witnessed: 1,
            newest_journal_checkpoint: Some(2_000),
            highest_stated_seq: Some(2_000),
            journal_last_seq: 2_001,
        }
    }

    #[test]
    fn only_alarming_witness_verdicts_fail_and_problems_are_capped() {
        use r13_journal::WitnessVerdict;
        let (value, ok) = witness_json(&witness_report(WitnessVerdict::Consistent, &[WitnessOutcome::Matches]));
        assert!(ok);
        assert_eq!(value["verdict"], "consistent");
        assert_eq!(value["source"], "RADAR-13");
        assert_eq!(value["problems"], json!([]));
        for verdict in [WitnessVerdict::Inconclusive, WitnessVerdict::NothingToCompare] {
            let (value, ok) = witness_json(&witness_report(verdict, &[]));
            assert!(ok, "{verdict:?} passes");
            assert_eq!(value["confirms"], false);
        }
        for verdict in
            [WitnessVerdict::Contradicted, WitnessVerdict::NoWitnessEvents, WitnessVerdict::LoggedOutOfWindow]
        {
            assert!(!witness_json(&witness_report(verdict, &[])).1, "{verdict:?} fails");
        }
        let many = vec![WitnessOutcome::Missing; MAX_WITNESS_PROBLEMS + 3];
        let (value, _) = witness_json(&witness_report(WitnessVerdict::Contradicted, &many));
        let problems = value["problems"].as_array().expect("array");
        assert_eq!(problems.len(), MAX_WITNESS_PROBLEMS, "at the cap the rest is left out");
        assert_eq!(problems[0]["outcome"], "missing");
        assert_eq!(value["entries_checked"], MAX_WITNESS_PROBLEMS + 3);
    }

    #[test]
    fn anchor_statuses_have_stable_names() {
        assert_eq!(anchor_json(&AnchorStatus::Matches)["status"], "matches");
        assert_eq!(anchor_json(&AnchorStatus::Diverged { anchor_seq: 3 })["anchor_seq"], 3);
    }
}
