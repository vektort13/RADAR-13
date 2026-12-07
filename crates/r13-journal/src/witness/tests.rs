//! Tests of the witness: the checkpoint path with a fake witness, every
//! outcome and verdict of `verify_witness` against real journal files in
//! `<cargo target dir>/tmp`, the caps, and the Event Log conversions.

use std::fs;
use std::path::Path;

use r13_model::{BootId, GENESIS_HASH, RecordBody, Timestamp};
use r13_winsec::eventlog::{CheckpointEvent, ParsedCheckpoint};

use super::*;
use crate::store::testdir::TestDir;
use crate::store::{Config, JournalWriter, WriterState, prune, read_anchor, segment_file_name};

const BASE_UTC_MS: i64 = 1_796_515_200_000;
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn cfg() -> Config {
    let mut c = Config::new(BootId("boot-test".to_string()), 77);
    c.checkpoint_every_records = 0;
    c
}

fn ts(n: u64) -> Timestamp {
    Timestamp::new(BASE_UTC_MS + n as i64 * 10, n * 10_000_000)
}

fn body(tag: &str, n: u64) -> RecordBody {
    RecordBody::ServiceStop { reason: format!("{tag}-{n}") }
}

/// Writes `rounds` rounds of `per_round` records followed by an explicit
/// checkpoint, with `witness` attached, and returns the anchors of the
/// checkpoints in writing order. `tag` makes the bodies (and so the hashes)
/// of two journals differ.
fn witnessed_journal(dir: &Path, c: Config, witness: &MemoryWitness, tag: &str, rounds: u64) -> Vec<Anchor> {
    let (mut w, _) = JournalWriter::open(dir, c).unwrap();
    w.set_witness(Box::new(witness.clone()));
    let mut anchors = Vec::new();
    let mut n = 0;
    for _ in 0..rounds {
        for _ in 0..3 {
            n += 1;
            w.append(body(tag, n), ts(n), 1).unwrap();
        }
        n += 1;
        let written = w.checkpoint(ts(n), 1).unwrap();
        assert_eq!(written.witness, WitnessWrite::Recorded);
        anchors.push(written.anchor);
    }
    anchors
}

fn read_all(witness: &MemoryWitness) -> WitnessRead {
    witness.clone().read(MAX_WITNESS_EVENTS).unwrap()
}

fn entry(seq: u64, hash: &str, utc_ms: i64, logged_utc_ms: Option<i64>) -> WitnessEntry {
    WitnessEntry {
        record_id: None,
        logged_utc_ms,
        statement: WitnessStatement::Checkpoint(Anchor { seq, hash: hash.to_string(), utc_ms }),
    }
}

fn outcomes(report: &WitnessReport) -> Vec<WitnessOutcome> {
    report.checks.iter().map(|check| check.outcome).collect()
}

/// Rewrites the single segment of `dir`, keeping the lines for which `keep`
/// returns true (1-based line numbers).
fn keep_lines(dir: &Path, keep: impl Fn(usize) -> bool) {
    let path = dir.join(segment_file_name(1));
    let text = fs::read_to_string(&path).unwrap();
    let kept: String =
        text.lines().enumerate().filter(|(i, _)| keep(i + 1)).map(|(_, line)| format!("{line}\n")).collect();
    fs::write(&path, kept).unwrap();
}

// ------------------------------------------------------------ checkpoint path

#[test]
fn every_checkpoint_is_stated_after_the_anchor_file() {
    let dir = TestDir::new("witness_every_checkpoint");
    let witness = MemoryWitness::new();
    let mut c = cfg();
    c.checkpoint_every_records = 2;
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    w.set_witness(Box::new(witness.clone()));

    // Two automatic checkpoints (after records 2 and 4 of the caller).
    for n in 1..=4 {
        w.append(body("a", n), ts(n), 1).unwrap();
        if let Some(auto) = w.take_auto_checkpoint() {
            // The witness took exactly what checkpoint.json now says.
            let file = read_anchor(dir.path().join("checkpoint.json")).unwrap();
            assert_eq!(file.seq, auto.seq);
            let newest = witness.entries().into_iter().next().unwrap();
            assert_eq!(newest.statement, WitnessStatement::Checkpoint(file.clone()));
            assert_eq!(newest.logged_utc_ms, Some(file.utc_ms));
        }
    }
    assert_eq!(witness.recorded(), 2);
    // An explicit checkpoint reports the outcome.
    let written = w.checkpoint(ts(10), 1).unwrap();
    assert_eq!(written.witness, WitnessWrite::Recorded);
    assert_eq!(witness.entries()[0].statement, WitnessStatement::Checkpoint(written.anchor.clone()));
    assert_eq!(w.witness_stats(), WitnessStats { recorded: 3, failed: 0 });
    assert_eq!(w.witness_error(), None);
    // Closing states the closing checkpoint too.
    let closing = w.close(ts(11), 1).unwrap();
    assert_eq!(witness.entries()[0].statement, WitnessStatement::Checkpoint(closing));
    assert_eq!(witness.recorded(), 4);
}

#[test]
fn a_witness_failure_never_fails_the_journal() {
    let dir = TestDir::new("witness_failure");
    let witness = MemoryWitness::new();
    let failure =
        WitnessError::new(WitnessErrorKind::Unavailable, "ReportEventW: the Event Log service is unavailable");
    witness.set_record_failure(Some(failure.clone()));
    let mut c = cfg();
    c.checkpoint_every_records = 2;
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    w.set_witness(Box::new(witness.clone()));

    // Explicit checkpoint: Ok, the record is in the chain, the failure is reported.
    let written = w.checkpoint(ts(1), 1).unwrap();
    assert_eq!(written.witness, WitnessWrite::Failed(failure.clone()));
    assert!(written.anchor_file_error.is_none());
    assert_eq!(w.witness_error(), Some(&failure));
    assert_eq!(w.state(), WriterState::Active);
    // Automatic checkpoint: append succeeds, the failure is counted.
    w.append(body("a", 2), ts(2), 1).unwrap();
    w.append(body("a", 3), ts(3), 1).unwrap();
    assert!(w.take_auto_checkpoint().is_some());
    assert_eq!(w.witness_stats(), WitnessStats { recorded: 0, failed: 2 });
    assert!(witness.entries().is_empty());
    // The witness recovers: the error is cleared, counting goes on.
    witness.set_record_failure(None);
    let written = w.checkpoint(ts(4), 1).unwrap();
    assert_eq!(written.witness, WitnessWrite::Recorded);
    assert_eq!(w.witness_error(), None);
    assert_eq!(w.witness_stats(), WitnessStats { recorded: 1, failed: 2 });
    // The journal holds all three checkpoints.
    drop(w);
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(report.journal_checkpoints, 3);
    assert_eq!(report.journal_checkpoints_witnessed, 1);
    assert_eq!(report.verdict, WitnessVerdict::Consistent);
}

#[test]
fn the_witness_is_called_even_when_the_anchor_file_fails() {
    let dir = TestDir::new("witness_anchor_fails");
    // The anchor directory does not exist and the writer does not create it.
    let anchor_dir = dir.path().join("anchor-missing");
    let witness = MemoryWitness::new();
    let (mut w, _) = JournalWriter::open(dir.path().join("journal"), cfg().with_anchor_dir(&anchor_dir)).unwrap();
    w.set_witness(Box::new(witness.clone()));
    let written = w.checkpoint(ts(1), 1).unwrap();
    assert!(written.anchor_file_error.is_some());
    assert_eq!(written.witness, WitnessWrite::Recorded);
    assert_eq!(witness.recorded(), 1);
    assert!(!anchor_dir.exists());
}

#[test]
fn without_a_witness_nothing_is_stated() {
    let dir = TestDir::new("witness_none");
    let witness = MemoryWitness::new();
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(w.checkpoint(ts(1), 1).unwrap().witness, WitnessWrite::NotAttached);
    w.set_witness(Box::new(witness.clone()));
    assert_eq!(w.checkpoint(ts(2), 1).unwrap().witness, WitnessWrite::Recorded);
    let taken = w.take_witness().expect("attached");
    assert_eq!(taken.kind(), "memory");
    assert_eq!(w.checkpoint(ts(3), 1).unwrap().witness, WitnessWrite::NotAttached);
    assert_eq!(witness.recorded(), 1);
    assert_eq!(w.witness_stats(), WitnessStats { recorded: 1, failed: 0 });
}

// ------------------------------------------------------------- verification

#[test]
fn consistent_when_every_statement_matches() {
    let dir = TestDir::new("witness_consistent");
    let witness = MemoryWitness::new();
    let anchors = witnessed_journal(dir.path(), cfg(), &witness, "a", 3);
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::Consistent);
    assert!(report.verdict.confirms() && !report.verdict.alarms());
    assert_eq!(outcomes(&report), vec![WitnessOutcome::Matches; 3]);
    assert_eq!(report.counts, WitnessCounts { matches: 3, ..WitnessCounts::default() });
    // Newest first, as the witness holds them.
    let seqs: Vec<Option<u64>> = report.checks.iter().map(|c| c.seq).collect();
    assert_eq!(seqs, anchors.iter().rev().map(|a| Some(a.seq)).collect::<Vec<_>>());
    assert!(report.checks.iter().all(|c| c.logged_delay_ms == Some(0)));
    assert_eq!(report.journal_checkpoints, 3);
    assert_eq!(report.journal_checkpoints_witnessed, 3);
    // Three rounds of three records and a checkpoint: checkpoints 4, 8, 12.
    assert_eq!(report.newest_journal_checkpoint, Some(12));
    assert_eq!(report.highest_stated_seq, Some(12));
    assert_eq!(report.journal_last_seq, 12);
    assert_eq!(report.ignored_beyond_cap, 0);
}

#[test]
fn hash_mismatch_when_the_history_is_rewritten() {
    let witnessed = TestDir::new("witness_rewrite_original");
    let rewritten = TestDir::new("witness_rewrite_copy");
    let witness = MemoryWitness::new();
    witnessed_journal(witnessed.path(), cfg(), &witness, "original", 2);
    // Same structure and sequence numbers, other content: what a rewrite
    // that recomputes every hash leaves behind. It verifies on its own.
    witnessed_journal(rewritten.path(), cfg(), &MemoryWitness::new(), "rewritten", 2);
    assert!(crate::store::verify_dir(rewritten.path(), None).unwrap().chain_intact());

    let report = verify_witness(rewritten.path(), &read_all(&witness)).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::Contradicted);
    assert!(report.verdict.alarms());
    assert_eq!(outcomes(&report), vec![WitnessOutcome::HashMismatch; 2]);
    assert_eq!(report.journal_checkpoints, 2);
    assert_eq!(report.journal_checkpoints_witnessed, 0);
}

#[test]
fn beyond_end_when_the_tail_is_cut() {
    let dir = TestDir::new("witness_tail_cut");
    let witness = MemoryWitness::new();
    witnessed_journal(dir.path(), cfg(), &witness, "a", 3);
    // Records 1..=6 stay: the checkpoints 8 and 12 and everything after
    // record 6 are gone. The shorter chain verifies on its own.
    keep_lines(dir.path(), |line| line <= 6);
    assert!(crate::store::verify_dir(dir.path(), None).unwrap().chain_intact());

    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::Contradicted);
    assert_eq!(
        outcomes(&report),
        vec![
            WitnessOutcome::BeyondEnd { last_seq: 6 },
            WitnessOutcome::BeyondEnd { last_seq: 6 },
            WitnessOutcome::Matches
        ]
    );
    assert_eq!(report.journal_last_seq, 6);
    assert_eq!(report.newest_journal_checkpoint, Some(4));
}

#[test]
fn missing_when_records_are_removed_in_the_middle() {
    let dir = TestDir::new("witness_middle_removed");
    let witness = MemoryWitness::new();
    witnessed_journal(dir.path(), cfg(), &witness, "a", 3);
    // The checkpoint record 8 is removed; 1..=7 and 9..=12 stay.
    keep_lines(dir.path(), |line| line != 8);
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(outcomes(&report), vec![WitnessOutcome::Matches, WitnessOutcome::Missing, WitnessOutcome::Matches]);
    assert_eq!(report.verdict, WitnessVerdict::Contradicted);
}

#[test]
fn a_record_altered_without_recomputing_is_not_believed() {
    let dir = TestDir::new("witness_altered");
    let witness = MemoryWitness::new();
    witnessed_journal(dir.path(), cfg(), &witness, "a", 2);
    // Change the content of checkpoint record 4 but keep its stored hash:
    // its own hash no longer verifies, so it proves nothing about seq 4.
    let path = dir.path().join(segment_file_name(1));
    let text = fs::read_to_string(&path).unwrap();
    let altered: Vec<String> = text
        .lines()
        .enumerate()
        .map(|(i, line)| if i == 3 { line.replacen("\"records\":3", "\"records\":2", 1) } else { line.to_string() })
        .collect();
    assert_ne!(altered.join("\n"), text.trim_end());
    fs::write(&path, altered.join("\n") + "\n").unwrap();

    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(outcomes(&report), vec![WitnessOutcome::Matches, WitnessOutcome::Missing]);
    assert_eq!(report.journal_checkpoints, 1, "the altered checkpoint record is not counted");
}

#[test]
fn before_retained_after_retention() {
    let dir = TestDir::new("witness_pruned");
    let witness = MemoryWitness::new();
    let mut c = cfg();
    // Every segment closes after its first record: one record per segment.
    c.max_segment_bytes = 1;
    witnessed_journal(dir.path(), c, &witness, "a", 3);
    // Keep only the newest segments (about 4 records).
    let report = prune(dir.path(), 1).unwrap();
    assert!(report.deleted_segments > 0, "{report:?}");
    let first_retained = crate::store::verify_dir(dir.path(), None).unwrap().first_seq.unwrap();
    assert!(first_retained > 8, "checkpoints 4 and 8 must be pruned, first retained {first_retained}");

    let witness_read = read_all(&witness);
    let result = verify_witness(dir.path(), &witness_read).unwrap();
    assert_eq!(result.checks[0].outcome, WitnessOutcome::Matches, "checkpoint 12 is retained");
    for check in &result.checks[1..] {
        match check.outcome {
            WitnessOutcome::BeforeRetained { first_seq } => assert_eq!(first_seq, first_retained),
            // The prune anchor names the last removed record; a checkpoint
            // at exactly that position is compared with the anchor.
            WitnessOutcome::Matches => assert_eq!(check.seq.unwrap() + 1, first_retained),
            other => panic!("unexpected {other:?}"),
        }
    }
    // Retention removes evidence, it does not contradict the witness.
    assert_eq!(result.verdict, WitnessVerdict::Consistent);
    // Entries older than the retained journal alone confirm nothing of it,
    // which has a checkpoint of its own: an alarm (an old seq is easy to
    // forge after the log was cleared).
    let old_only = WitnessRead {
        entries: witness_read
            .entries
            .iter()
            .zip(&result.checks)
            .filter(|(_, check)| matches!(check.outcome, WitnessOutcome::BeforeRetained { .. }))
            .map(|(entry, _)| entry.clone())
            .collect(),
        ..WitnessRead::default()
    };
    assert!(!old_only.entries.is_empty());
    let report = verify_witness(dir.path(), &old_only).unwrap();
    assert_eq!((report.counts.matches, report.verdict), (0, WitnessVerdict::NoWitnessEvents));
}

#[test]
fn unreadable_entries_are_counted_and_never_compared() {
    let dir = TestDir::new("witness_unreadable");
    let witness = MemoryWitness::new();
    witnessed_journal(dir.path(), cfg(), &witness, "a", 1);
    let only_unreadable = WitnessRead {
        entries: vec![
            WitnessEntry {
                record_id: Some(9),
                logged_utc_ms: None,
                statement: WitnessStatement::Unreadable(UnreadableWitness::StringCount { found: 9 }),
            },
            entry(0, HASH_A, 0, None),
            entry(MAX_SEQ + 1, HASH_A, 0, None),
            entry(4, &HASH_A.to_uppercase(), 0, None),
            entry(4, "abc", 0, None),
        ],
        other_events: 2,
        more: false,
    };
    let report = verify_witness(dir.path(), &only_unreadable).unwrap();
    assert_eq!(
        outcomes(&report),
        vec![
            WitnessOutcome::Unreadable(UnreadableWitness::StringCount { found: 9 }),
            WitnessOutcome::Unreadable(UnreadableWitness::SeqOutOfRange),
            WitnessOutcome::Unreadable(UnreadableWitness::SeqOutOfRange),
            WitnessOutcome::Unreadable(UnreadableWitness::Hash),
            WitnessOutcome::Unreadable(UnreadableWitness::Hash),
        ]
    );
    assert!(report.checks.iter().all(|c| c.seq.is_none() && c.logged_delay_ms.is_none()));
    assert_eq!(report.checks[0].record_id, Some(9));
    assert_eq!(report.counts.unreadable, 5);
    assert_eq!(report.other_events, 2);
    assert_eq!(report.highest_stated_seq, None);
    // Anybody may write malformed entries under the source name after the
    // log was cleared: they never lift the alarm of a journal with
    // checkpoints.
    assert_eq!(report.verdict, WitnessVerdict::NoWitnessEvents);
    assert!(!report.verdict.confirms() && report.verdict.alarms());
    let one = WitnessRead { entries: only_unreadable.entries[..1].to_vec(), ..WitnessRead::default() };
    assert_eq!(verify_witness(dir.path(), &one).unwrap().verdict, WitnessVerdict::NoWitnessEvents, "one is enough");

    // Against a journal without checkpoints they prove nothing either way.
    let fresh = TestDir::new("witness_unreadable_fresh");
    let report = verify_witness(fresh.path(), &only_unreadable).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::Inconclusive);
    assert!(!report.verdict.confirms() && !report.verdict.alarms());

    // Next to a real statement they are counted but do not spoil it.
    let mut mixed = read_all(&witness);
    mixed.entries.extend(only_unreadable.entries);
    let report = verify_witness(dir.path(), &mixed).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::Consistent);
    assert_eq!(report.counts.matches, 1);
    assert_eq!(report.counts.unreadable, 5);
}

#[test]
fn no_witness_events_while_the_journal_has_checkpoints_is_never_ok() {
    let dir = TestDir::new("witness_cleared");
    let witness = MemoryWitness::new();
    witnessed_journal(dir.path(), cfg(), &witness, "a", 2);
    witness.clear();
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::NoWitnessEvents);
    assert!(report.verdict.alarms() && !report.verdict.confirms());
    assert_eq!(report.journal_checkpoints, 2);
    assert!(report.checks.is_empty());
    // Events of the source with other ids do not count as witness entries.
    let others = WitnessRead { entries: Vec::new(), other_events: 5, more: false };
    assert_eq!(verify_witness(dir.path(), &others).unwrap().verdict, WitnessVerdict::NoWitnessEvents);
}

#[test]
fn nothing_to_compare_without_checkpoints_and_entries() {
    let dir = TestDir::new("witness_nothing");
    let empty = WitnessRead::default();
    // An empty directory.
    let report = verify_witness(dir.path(), &empty).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::NothingToCompare);
    assert!(!report.verdict.confirms() && !report.verdict.alarms());
    // Records but no checkpoint yet.
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    w.append(body("a", 1), ts(1), 1).unwrap();
    drop(w);
    let report = verify_witness(dir.path(), &empty).unwrap();
    assert_eq!(report.verdict, WitnessVerdict::NothingToCompare);
    assert_eq!(report.journal_last_seq, 1);
    // A missing directory is an error, not a verdict.
    assert!(matches!(verify_witness(dir.path().join("none"), &empty), Err(JournalError::Io { .. })));
}

#[test]
fn entries_logged_far_from_their_time_are_not_consistent() {
    let dir = TestDir::new("witness_late");
    let witness = MemoryWitness::new();
    let anchors = witnessed_journal(dir.path(), cfg(), &witness, "a", 1);
    let a = &anchors[0];
    let verdict_for = |logged: Option<i64>| {
        let read = WitnessRead { entries: vec![entry(a.seq, &a.hash, a.utc_ms, logged)], ..WitnessRead::default() };
        let report = verify_witness(dir.path(), &read).unwrap();
        assert_eq!(report.checks[0].outcome, WitnessOutcome::Matches, "timing never changes the outcome");
        (report.verdict, report.counts.logged_out_of_window, report.checks[0].logged_delay_ms)
    };
    assert_eq!(verdict_for(Some(a.utc_ms)), (WitnessVerdict::Consistent, 0, Some(0)));
    assert_eq!(verdict_for(Some(a.utc_ms + MAX_LOGGED_DELAY_MS)), (WitnessVerdict::Consistent, 0, Some(60_000)));
    assert_eq!(verdict_for(Some(a.utc_ms - MAX_LOGGED_DELAY_MS)), (WitnessVerdict::Consistent, 0, Some(-60_000)));
    let late = (WitnessVerdict::LoggedOutOfWindow, 1, Some(60_001));
    assert_eq!(verdict_for(Some(a.utc_ms + MAX_LOGGED_DELAY_MS + 1)), late);
    assert_eq!(verdict_for(Some(a.utc_ms - MAX_LOGGED_DELAY_MS - 1)), (late.0, 1, Some(-60_001)));
    assert!(late.0.alarms() && !late.0.confirms(), "a matching entry written after the fact is an alarm");
    // A witness without a clock of its own is not judged by time.
    assert_eq!(verdict_for(None), (WitnessVerdict::Consistent, 0, None));
    // Extreme values saturate instead of overflowing.
    let read = WitnessRead { entries: vec![entry(a.seq, &a.hash, i64::MIN, Some(i64::MAX))], ..WitnessRead::default() };
    assert_eq!(verify_witness(dir.path(), &read).unwrap().checks[0].logged_delay_ms, Some(i64::MAX));
}

#[test]
fn a_false_entry_makes_a_correct_journal_look_contradicted() {
    let dir = TestDir::new("witness_false_entry");
    let witness = MemoryWitness::new();
    let anchors = witnessed_journal(dir.path(), cfg(), &witness, "a", 2);
    // Anybody who can write the log can add this.
    witness
        .push(WitnessStatement::Checkpoint(Anchor { seq: anchors[0].seq, hash: HASH_A.to_string(), utc_ms: 0 }), None);
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(outcomes(&report), vec![WitnessOutcome::HashMismatch, WitnessOutcome::Matches, WitnessOutcome::Matches]);
    assert_eq!(report.verdict, WitnessVerdict::Contradicted);
    // A false entry beyond the end looks like a cut tail.
    witness.clear();
    witness.push(WitnessStatement::Checkpoint(Anchor { seq: 1_000, hash: HASH_A.to_string(), utc_ms: 0 }), None);
    let report = verify_witness(dir.path(), &read_all(&witness)).unwrap();
    assert_eq!(outcomes(&report), vec![WitnessOutcome::BeyondEnd { last_seq: 8 }]);
}

#[test]
fn the_entry_cap_is_applied_before_anything_is_looked_up() {
    let dir = TestDir::new("witness_cap");
    let witness = MemoryWitness::new();
    let anchors = witnessed_journal(dir.path(), cfg(), &witness, "a", 1);
    let a = &anchors[0];
    for extra in [0usize, 1, 5] {
        let entries = vec![entry(a.seq, &a.hash, a.utc_ms, None); MAX_WITNESS_EVENTS + extra];
        let report = verify_witness(dir.path(), &WitnessRead { entries, ..WitnessRead::default() }).unwrap();
        assert_eq!(report.checks.len(), MAX_WITNESS_EVENTS);
        assert_eq!(report.ignored_beyond_cap, extra as u64);
        assert_eq!(report.counts.matches, MAX_WITNESS_EVENTS as u64);
        assert_eq!(report.verdict, WitnessVerdict::Consistent);
    }
}

#[test]
fn lookup_rules_follow_the_anchor_comparison() {
    let record = |seq: u64, hash: &str| {
        let mut rec = crate::chain::seal(
            None,
            crate::chain::RecordParts {
                boot: BootId("b".into()),
                generation: 1,
                at: ts(1),
                policy_version: 1,
                body: RecordBody::Checkpoint { records: 0, head: GENESIS_HASH.to_string() },
            },
        )
        .unwrap();
        rec.seq = seq;
        rec.hash = hash.to_string();
        rec
    };
    let stated = |seq: u64, hash: &str| Anchor { seq, hash: hash.to_string(), utc_ms: 0 };
    let hashes: Vec<String> = (0..=MAX_STORED_PER_SEQ).map(|i| format!("{i:064x}")).collect();

    // More distinct stored hashes than kept: treated as another hash.
    let mut lookup = SeqLookup::new([stated(5, &hashes[0])].iter());
    for hash in &hashes {
        lookup.observe(&record(5, hash), true);
    }
    lookup.finish(ChainPoint::genesis(), false, 9, Some(1));
    assert_eq!(lookup.outcome(&stated(5, &hashes[0])), WitnessOutcome::HashMismatch);

    // Exactly at the cap with the stated hash among them: still another hash.
    let mut lookup = SeqLookup::new([stated(5, &hashes[0])].iter());
    lookup.observe(&record(5, &hashes[0]), true);
    lookup.observe(&record(5, &hashes[0]), true);
    lookup.finish(ChainPoint::genesis(), false, 9, Some(1));
    assert_eq!(lookup.outcome(&stated(5, &hashes[0])), WitnessOutcome::Matches, "a duplicate line with the same hash");
    lookup.observe(&record(5, &hashes[1]), true);
    assert_eq!(lookup.outcome(&stated(5, &hashes[0])), WitnessOutcome::HashMismatch);

    // Records that are not believable are ignored.
    let mut lookup = SeqLookup::new([stated(5, &hashes[0])].iter());
    lookup.observe(&record(5, &hashes[1]), false);
    lookup.finish(ChainPoint::genesis(), false, 9, Some(1));
    assert_eq!(lookup.outcome(&stated(5, &hashes[0])), WitnessOutcome::Missing);
    assert_eq!(lookup.checkpoints, 0);

    // The prune anchor's position is compared with the prune anchor.
    let base = ChainPoint { seq: 7, hash: hashes[2].clone() };
    let mut lookup = SeqLookup::new([stated(7, &hashes[2])].iter());
    lookup.finish(base.clone(), true, 12, Some(8));
    assert_eq!(lookup.outcome(&stated(7, &hashes[2])), WitnessOutcome::Matches);
    assert_eq!(lookup.outcome(&stated(7, &hashes[3])), WitnessOutcome::HashMismatch);
    assert_eq!(lookup.outcome(&stated(6, &hashes[3])), WitnessOutcome::BeforeRetained { first_seq: 8 });
    assert_eq!(lookup.outcome(&stated(13, &hashes[3])), WitnessOutcome::BeyondEnd { last_seq: 12 });
    assert_eq!(lookup.outcome(&stated(10, &hashes[3])), WitnessOutcome::Missing);
    // Without a prune anchor a missing beginning is missing, not retention.
    let mut lookup = SeqLookup::new(std::iter::empty());
    lookup.finish(ChainPoint::genesis(), false, 12, Some(8));
    assert_eq!(lookup.outcome(&stated(3, &hashes[3])), WitnessOutcome::Missing);
    // An empty journal: everything is beyond its end (0).
    let mut lookup = SeqLookup::new(std::iter::empty());
    lookup.finish(ChainPoint::genesis(), false, 0, None);
    assert_eq!(lookup.outcome(&stated(1, &hashes[3])), WitnessOutcome::BeyondEnd { last_seq: 0 });
}

// --------------------------------------------------------- memory witness

#[test]
fn memory_witness_drops_the_oldest_beyond_the_cap() {
    let witness = MemoryWitness::new();
    for seq in 1..=(MAX_WITNESS_EVENTS as u64 + 2) {
        witness.push(WitnessStatement::Checkpoint(Anchor { seq, hash: HASH_A.to_string(), utc_ms: 0 }), Some(0));
    }
    let entries = witness.entries();
    assert_eq!(entries.len(), MAX_WITNESS_EVENTS);
    assert_eq!(witness.dropped(), 2);
    let seq_of = |e: &WitnessEntry| match &e.statement {
        WitnessStatement::Checkpoint(a) => a.seq,
        WitnessStatement::Unreadable(_) => 0,
    };
    assert_eq!(seq_of(&entries[0]), MAX_WITNESS_EVENTS as u64 + 2, "newest first");
    assert_eq!(seq_of(&entries[MAX_WITNESS_EVENTS - 1]), 3, "the two oldest were dropped");
    assert_eq!(entries[0].record_id, Some(MAX_WITNESS_EVENTS as u64 + 2));

    let mut reader = witness.clone();
    let all = reader.read(usize::MAX).unwrap();
    assert_eq!(all.entries.len(), MAX_WITNESS_EVENTS);
    assert!(!all.more);
    let some = reader.read(10).unwrap();
    assert_eq!(some.entries.len(), 10);
    assert!(some.more);
    assert!(reader.read(0).unwrap().entries.is_empty());

    let failure = WitnessError::new(WitnessErrorKind::AccessDenied, "EvtQuery: access denied");
    witness.set_read_failure(Some(failure.clone()));
    assert_eq!(reader.read(1), Err(failure));
    witness.set_read_failure(None);
    witness.clear();
    assert!(reader.read(1).unwrap().entries.is_empty());
}

// ------------------------------------------------------------- event log

#[test]
fn event_log_reads_convert_field_by_field() {
    let read = CheckpointRead {
        events: vec![
            CheckpointEvent {
                record_id: Some(20),
                logged_utc_ms: Some(BASE_UTC_MS + 3),
                content: Ok(ParsedCheckpoint { seq: 4, hash: HASH_A.to_string(), utc_ms: BASE_UTC_MS }),
            },
            CheckpointEvent { record_id: Some(19), logged_utc_ms: None, content: Err(Malformed::Hash) },
            CheckpointEvent { record_id: None, logged_utc_ms: None, content: Err(Malformed::Unrenderable) },
        ],
        examined: 5,
        other_events: 2,
        more: true,
    };
    let converted = from_event_log(read);
    assert_eq!(
        converted,
        WitnessRead {
            entries: vec![
                WitnessEntry {
                    record_id: Some(20),
                    logged_utc_ms: Some(BASE_UTC_MS + 3),
                    statement: WitnessStatement::Checkpoint(Anchor {
                        seq: 4,
                        hash: HASH_A.to_string(),
                        utc_ms: BASE_UTC_MS
                    }),
                },
                WitnessEntry {
                    record_id: Some(19),
                    logged_utc_ms: None,
                    statement: WitnessStatement::Unreadable(UnreadableWitness::Hash),
                },
                WitnessEntry {
                    record_id: None,
                    logged_utc_ms: None,
                    statement: WitnessStatement::Unreadable(UnreadableWitness::Unrenderable),
                },
            ],
            other_events: 2,
            more: true,
        }
    );
    for (malformed, unreadable) in [
        (Malformed::Unrenderable, UnreadableWitness::Unrenderable),
        (Malformed::StringCount { found: 2 }, UnreadableWitness::StringCount { found: 2 }),
        (Malformed::NotText, UnreadableWitness::NotText),
        (Malformed::Seq, UnreadableWitness::Seq),
        (Malformed::Hash, UnreadableWitness::Hash),
        (Malformed::UtcMs, UnreadableWitness::UtcMs),
    ] {
        assert_eq!(UnreadableWitness::from(malformed), unreadable);
        assert_eq!(malformed.word(), unreadable.word());
    }
}

#[test]
fn event_log_errors_map_to_witness_error_kinds() {
    let cases = [
        (EventLogError::InvalidSource, WitnessErrorKind::InvalidArgument),
        (EventLogError::InvalidStrings { what: "x" }, WitnessErrorKind::InvalidArgument),
        (EventLogError::AccessDenied { api: "ReportEventW" }, WitnessErrorKind::AccessDenied),
        (EventLogError::ChannelNotFound, WitnessErrorKind::ChannelNotFound),
        (EventLogError::Unavailable { api: "ReportEventW", code: 1722 }, WitnessErrorKind::Unavailable),
        (EventLogError::WriteFailed { api: "ReportEventW", code: 87 }, WitnessErrorKind::WriteFailed),
        (EventLogError::QueryFailed { api: "EvtNext", code: 87 }, WitnessErrorKind::QueryFailed),
        (EventLogError::TimedOut, WitnessErrorKind::TimedOut),
    ];
    for (error, kind) in cases {
        let detail = error.to_string();
        let converted = WitnessError::from(error);
        assert_eq!(converted.kind, kind);
        assert_eq!(converted.detail, detail);
        assert!(converted.to_string().contains(kind.word()));
    }
}

#[test]
fn event_log_witness_names() {
    assert_eq!(EventLogWitness::product().source(), "RADAR-13");
    assert_eq!(EventLogWitness::lab().source(), "RADAR-13-Lab");
    assert_eq!(EventLogWitness::new("RADAR-13-Lab").unwrap(), EventLogWitness::lab());
    assert_eq!(EventLogWitness::lab().kind(), "event_log");
    let refused = EventLogWitness::new("x'] or 1=1").unwrap_err();
    assert_eq!(refused.kind, WitnessErrorKind::InvalidArgument);
    // A statement that cannot be written is refused before the Event Log is
    // called: nothing is written by this test.
    let mut witness = EventLogWitness::lab();
    let bad = Anchor { seq: 1, hash: "not a hash".to_string(), utc_ms: 0 };
    assert_eq!(witness.record(&bad).unwrap_err().kind, WitnessErrorKind::InvalidArgument);
}

#[test]
fn words_are_stable() {
    let outcomes = [
        WitnessOutcome::Matches,
        WitnessOutcome::HashMismatch,
        WitnessOutcome::Missing,
        WitnessOutcome::BeyondEnd { last_seq: 1 },
        WitnessOutcome::BeforeRetained { first_seq: 1 },
        WitnessOutcome::Unreadable(UnreadableWitness::Seq),
    ];
    let words: Vec<&str> = outcomes.iter().map(WitnessOutcome::word).collect();
    assert_eq!(words, ["matches", "hash_mismatch", "missing", "beyond_end", "before_retained", "unreadable"]);
    let contradicting: Vec<bool> = outcomes.iter().map(WitnessOutcome::contradicts).collect();
    assert_eq!(contradicting, [false, true, true, true, false, false]);

    let verdicts = [
        WitnessVerdict::Consistent,
        WitnessVerdict::Contradicted,
        WitnessVerdict::LoggedOutOfWindow,
        WitnessVerdict::NoWitnessEvents,
        WitnessVerdict::NothingToCompare,
        WitnessVerdict::Inconclusive,
    ];
    let words: Vec<&str> = verdicts.iter().map(|v| v.word()).collect();
    assert_eq!(
        words,
        [
            "consistent",
            "contradicted",
            "logged_out_of_window",
            "no_witness_events",
            "nothing_to_compare",
            "inconclusive"
        ]
    );
    let confirms: Vec<bool> = verdicts.iter().map(|v| v.confirms()).collect();
    assert_eq!(confirms, [true, false, false, false, false, false]);
    let alarms: Vec<bool> = verdicts.iter().map(|v| v.alarms()).collect();
    assert_eq!(alarms, [false, true, true, true, false, false]);

    let reasons = [
        UnreadableWitness::Unrenderable,
        UnreadableWitness::StringCount { found: 1 },
        UnreadableWitness::NotText,
        UnreadableWitness::Seq,
        UnreadableWitness::SeqOutOfRange,
        UnreadableWitness::Hash,
        UnreadableWitness::UtcMs,
    ];
    let words: Vec<&str> = reasons.iter().map(|r| r.word()).collect();
    assert_eq!(words, ["unrenderable", "string_count", "not_text", "seq", "seq_out_of_range", "hash", "utc_ms"]);

    let kinds = [
        WitnessErrorKind::InvalidArgument,
        WitnessErrorKind::AccessDenied,
        WitnessErrorKind::ChannelNotFound,
        WitnessErrorKind::Unavailable,
        WitnessErrorKind::WriteFailed,
        WitnessErrorKind::QueryFailed,
        WitnessErrorKind::TimedOut,
    ];
    let words: Vec<&str> = kinds.iter().map(|k| k.word()).collect();
    assert_eq!(
        words,
        [
            "invalid_argument",
            "access_denied",
            "channel_not_found",
            "unavailable",
            "write_failed",
            "query_failed",
            "timed_out"
        ]
    );
}

/// Reads the lab source's events from the live Application log through the
/// Event Log witness and judges them against an empty journal. Read-only:
/// writing is left to `examples/eventlog_witness_lab.rs`, which keeps the
/// lab's budget of events.
#[test]
#[ignore = "reads the live Application log (read-only)"]
fn live_lab_events_are_read_and_judged() {
    let dir = TestDir::new("witness_live_read");
    let read = EventLogWitness::lab().read(MAX_WITNESS_EVENTS).unwrap();
    assert!(read.entries.len() <= MAX_WITNESS_EVENTS);
    let report = verify_witness(dir.path(), &read).unwrap();
    // Against an empty journal every readable entry is beyond its end and
    // every other one is unreadable.
    for check in &report.checks {
        match check.outcome {
            WitnessOutcome::BeyondEnd { last_seq: 0 } => assert!(check.seq.is_some()),
            WitnessOutcome::Unreadable(_) => assert!(check.seq.is_none()),
            other => panic!("unexpected {other:?}"),
        }
    }
    let expected = if report.counts.beyond_end > 0 {
        WitnessVerdict::Contradicted
    } else if report.checks.is_empty() {
        WitnessVerdict::NothingToCompare
    } else {
        WitnessVerdict::Inconclusive
    };
    assert_eq!(report.verdict, expected);
    println!(
        "lab entries={} readable={} unreadable={} other={} more={} verdict={}",
        report.checks.len(),
        report.counts.beyond_end,
        report.counts.unreadable,
        report.other_events,
        report.witness_more,
        report.verdict.word()
    );
}
