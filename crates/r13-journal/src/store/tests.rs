//! Tests of the file store against real files in
//! `<cargo target dir>/tmp`, plus injected I/O failures.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use r13_model::{
    BootId, Evidence, GENESIS_HASH, JournalRecord, MAX_EVENTS_PER_REPLY, MAX_FRAME_BYTES, Observation, ObservationKind,
    PolicyChange, ProcessKey, RecordBody, RuleId, ServerMessage, SourceId, Timestamp,
};

use crate::chain::{self, ChainAnomaly, ChainBreak, MAX_SEQ, RecordParts};
use crate::error::JournalError;
use crate::store::segment::parse_segment_name;
use crate::store::testdir::TestDir;
use crate::store::writer::{RealIo, SegmentFile, SegmentIo};
use crate::store::{
    Anchor, AnchorStatus, AnomalyAt, AnomalyKind, BreakAt, BreakKind, CHECKPOINT_FILE, Config,
    EVENTS_REPLY_ENVELOPE_BYTES, ForwardPage, ForwardStart, Integrity, JournalWriter, LOCK_FILE, MAX_PAGE_LIMIT,
    MAX_RECORD_BYTES, MAX_REPORTED, MIN_GUARANTEED_PAGE_BYTES, PRUNE_ANCHOR_FILE, PageLimit, WriterState, prune,
    read_anchor, read_forward, read_page, segment_file_name, verify_dir, write_anchor,
};

// ---------------------------------------------------------------- helpers

const BASE_UTC_MS: i64 = 1_796_515_200_000;

/// Test configuration: no periodic checkpoints unless a test asks for them.
fn cfg() -> Config {
    let mut c = Config::new(BootId("boot-test".to_string()), 77);
    c.checkpoint_every_records = 0;
    c
}

/// The n-th test instant: 10 ms apart on both clocks.
fn ts(n: u64) -> Timestamp {
    Timestamp::new(BASE_UTC_MS + n as i64 * 10, n * 10_000_000)
}

/// An instant `ms` milliseconds after the base on both clocks.
fn at_ms(ms: u64) -> Timestamp {
    Timestamp::new(BASE_UTC_MS + ms as i64, ms * 1_000_000)
}

fn obs(n: u32) -> RecordBody {
    RecordBody::Observation {
        observation: Observation {
            at: Timestamp::new(BASE_UTC_MS, 1_000),
            source: SourceId::Win32kClipboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::ClipboardRead {
                caller: ProcessKey::new(100 + n, 134_000_000_000_000_000),
                owner: None,
                sequence: n,
                calls: 1,
            },
        },
        app: None,
        session: None,
        verdict: None,
        risk: None,
    }
}

fn start() -> RecordBody {
    RecordBody::ServiceStart {
        version: "0.1.0".to_string(),
        previous_run_closed_cleanly: true,
        gap_from_utc_ms: None,
        reason: None,
    }
}

fn stop() -> RecordBody {
    RecordBody::ServiceStop { reason: "test".to_string() }
}

fn policy() -> RecordBody {
    RecordBody::Policy { change: PolicyChange::RuleExpired { id: RuleId(1) } }
}

/// Opens the journal, appends observations `1..=n` and drops the writer.
fn write_observations(dir: &Path, c: Config, n: u32) -> Vec<JournalRecord> {
    let (mut w, _) = JournalWriter::open(dir, c).unwrap();
    (1..=n).map(|i| w.append(obs(i), ts(u64::from(i)), 1).unwrap()).collect()
}

/// Size in bytes of the stored line (with line feed) of observations 1..=9.
fn obs_line_len() -> u64 {
    let c = cfg();
    let rec = chain::seal(
        None,
        RecordParts { boot: c.boot, generation: c.generation, at: ts(1), policy_version: 1, body: obs(1) },
    )
    .unwrap();
    serde_json::to_vec(&rec).unwrap().len() as u64 + 1
}

/// A configuration under which every segment receives exactly two
/// observation records.
fn two_per_segment() -> Config {
    let mut c = cfg();
    c.max_segment_bytes = obs_line_len() + 16;
    c
}

fn segment_seqs(dir: &Path) -> Vec<u64> {
    let mut seqs: Vec<u64> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| parse_segment_name(e.unwrap().file_name().to_str().unwrap()))
        .collect();
    seqs.sort_unstable();
    seqs
}

fn seg(dir: &Path, first_seq: u64) -> PathBuf {
    dir.join(segment_file_name(first_seq))
}

fn lines_of(path: &Path) -> Vec<String> {
    fs::read_to_string(path).unwrap().lines().map(str::to_string).collect()
}

fn put_lines(path: &Path, lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    fs::write(path, text).unwrap();
}

fn seqs_of(records: &[JournalRecord]) -> Vec<u64> {
    records.iter().map(|r| r.seq).collect()
}

fn chain_break(first_seq: u64, line: u64, seq: u64, kind: ChainBreak) -> BreakAt {
    BreakAt { segment: segment_file_name(first_seq), line, seq: Some(seq), kind: BreakKind::Chain(kind) }
}

fn broken(report: &crate::store::OpenReport) -> (&[BreakAt], u64) {
    match &report.integrity {
        Integrity::Broken { breaks, total } => (breaks.as_slice(), *total),
        Integrity::Verified => panic!("expected a broken journal, got Verified"),
    }
}

// ------------------------------------------------------- fault injection

#[derive(Clone, Default)]
struct Faults {
    fail_writes: Arc<AtomicBool>,
    /// When a write is made to fail, this many bytes of it reach the file first.
    partial_bytes: Arc<AtomicUsize>,
    fail_syncs: Arc<AtomicBool>,
    fail_creates: Arc<AtomicBool>,
    writes: Arc<AtomicUsize>,
    syncs: Arc<AtomicUsize>,
}

impl Faults {
    fn syncs(&self) -> usize {
        self.syncs.load(Ordering::SeqCst)
    }

    fn writes(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

struct FaultyIo {
    real: RealIo,
    faults: Faults,
}

struct FaultyFile {
    inner: Box<dyn SegmentFile>,
    faults: Faults,
}

impl SegmentIo for FaultyIo {
    fn create(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>> {
        if self.faults.fail_creates.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected: access denied"));
        }
        Ok(Box::new(FaultyFile { inner: self.real.create(path)?, faults: self.faults.clone() }))
    }

    fn open_existing(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>> {
        Ok(Box::new(FaultyFile { inner: self.real.open_existing(path)?, faults: self.faults.clone() }))
    }
}

impl SegmentFile for FaultyFile {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.faults.writes.fetch_add(1, Ordering::SeqCst);
        if self.faults.fail_writes.load(Ordering::SeqCst) {
            let n = self.faults.partial_bytes.load(Ordering::SeqCst).min(bytes.len());
            if n > 0 {
                self.inner.write_all(&bytes[..n])?;
            }
            return Err(io::Error::new(io::ErrorKind::StorageFull, "injected: disk full"));
        }
        self.inner.write_all(bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        self.faults.syncs.fetch_add(1, Ordering::SeqCst);
        if self.faults.fail_syncs.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected: sync failed"));
        }
        self.inner.sync_data()
    }
}

fn open_faulty(dir: &Path, c: Config) -> (JournalWriter, Faults) {
    let faults = Faults::default();
    let io = Box::new(FaultyIo { real: RealIo, faults: faults.clone() });
    let (w, _) = JournalWriter::open_with_io(dir, c, io).unwrap();
    (w, faults)
}

// ------------------------------------------------------ open and append

#[test]
fn fresh_directory_starts_at_genesis() {
    let dir = TestDir::new("fresh");
    let journal = dir.path().join("journal");
    let (mut w, report) = JournalWriter::open(&journal, cfg()).unwrap();
    assert_eq!(report.records, 0);
    assert_eq!(report.first_seq, None);
    assert_eq!(report.last_seq, 0);
    assert_eq!(report.head, GENESIS_HASH);
    assert_eq!(report.next_seq, Some(1));
    assert!(report.previous_run_closed_cleanly);
    assert_eq!((report.first_utc_ms, report.last_utc_ms), (None, None));
    assert!(!report.torn_tail);
    assert!(!report.pruned_prefix);
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(report.anomalies.is_empty());
    assert_eq!(report.local_anchor, AnchorStatus::NotProvided);
    assert_eq!(report.segments, 0);
    assert!(segment_seqs(&journal).is_empty(), "nothing is written before the first append");
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(w.dir(), journal.as_path());
    assert_eq!(w.head_anchor(), Anchor { seq: 0, hash: GENESIS_HASH.to_string(), utc_ms: 0 });

    let rec = w.append(obs(1), ts(1), 5).unwrap();
    assert_eq!(rec.seq, 1);
    assert_eq!(rec.prev, GENESIS_HASH);
    assert_eq!(rec.boot, BootId("boot-test".to_string()));
    assert_eq!(rec.generation, 77);
    assert_eq!(rec.policy_version, 5);
    assert_eq!(rec.at, ts(1));
    assert_eq!(rec.body, obs(1));
    assert_eq!(chain::verify_link(None, &rec), Ok(()));
    assert_eq!(w.head().seq, 1);
    assert_eq!(w.head().hash, rec.hash);
    assert_eq!(w.next_seq(), Some(2));
    assert_eq!(w.head_anchor(), Anchor { seq: 1, hash: rec.hash.clone(), utc_ms: ts(1).utc_ms });

    assert_eq!(segment_seqs(&journal), vec![1]);
    let stored = fs::read_to_string(seg(&journal, 1)).unwrap();
    assert_eq!(stored, format!("{}\n", serde_json::to_string(&rec).unwrap()));
    drop(w);

    let v = verify_dir(&journal, None).unwrap();
    assert!(v.chain_intact());
    assert_eq!((v.records, v.first_seq, v.last_seq), (1, Some(1), 1));
    assert_eq!(v.head, rec.hash);
    assert!(!v.torn_tail);
    assert!(!v.pruned_prefix);
    assert_eq!(v.anchor, AnchorStatus::NotProvided);
    assert_eq!(v.segments, 1);
    assert!(!v.anchored(), "without an anchor nothing is anchored");
}

#[test]
fn reopen_continues_the_sequence() {
    let dir = TestDir::new("reopen");
    let records = write_observations(dir.path(), cfg(), 5);
    assert_eq!(seqs_of(&records), vec![1, 2, 3, 4, 5]);

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.records, 5);
    assert_eq!(report.first_seq, Some(1));
    assert_eq!(report.last_seq, 5);
    assert_eq!(report.head, records[4].hash);
    assert_eq!(report.next_seq, Some(6));
    assert!(!report.previous_run_closed_cleanly, "the last record is an observation, not a stop");
    assert_eq!(report.first_utc_ms, Some(ts(1).utc_ms), "the beginning of the retained journal");
    assert_eq!(report.last_utc_ms, Some(ts(5).utc_ms));
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.segments, 1);

    let rec = w.append(obs(6), ts(6), 1).unwrap();
    assert_eq!(rec.seq, 6);
    assert_eq!(chain::verify_link(Some(&records[4]), &rec), Ok(()));
    assert_eq!(segment_seqs(dir.path()), vec![1], "the unfinished segment is continued");
    drop(w);
    assert_eq!(verify_dir(dir.path(), None).unwrap().records, 6);
}

#[test]
fn clean_shutdown_is_recognised_and_anchored() {
    let dir = TestDir::new("clean_close");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    w.append(start(), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    let stop_rec = w.append(stop(), ts(3), 1).unwrap();
    let anchor = w.close(ts(4), 9).unwrap();
    assert_eq!(anchor.seq, 4);
    assert_eq!(anchor.utc_ms, ts(4).utc_ms);
    assert_eq!(read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap(), anchor);

    let newest = read_page(dir.path(), None, PageLimit::records(1), |_| true).unwrap();
    let checkpoint = &newest.records[0];
    assert_eq!(checkpoint.seq, 4);
    assert_eq!(checkpoint.hash, anchor.hash);
    assert_eq!(checkpoint.policy_version, 9);
    assert_eq!(checkpoint.body, RecordBody::Checkpoint { records: 3, head: stop_rec.hash.clone() });

    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(report.previous_run_closed_cleanly, "stop followed only by the closing checkpoint");
    assert_eq!(report.records, 4);
    assert_eq!(report.last_seq, 4);
    assert_eq!(report.local_anchor, AnchorStatus::Matches);
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.last_utc_ms, Some(ts(4).utc_ms));
}

#[test]
fn run_without_stop_is_not_clean_even_with_a_checkpoint() {
    let dir = TestDir::new("unclean");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    w.append(start(), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    w.checkpoint(ts(3), 1).unwrap();
    drop(w);
    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(!report.previous_run_closed_cleanly);
    assert_eq!(report.last_utc_ms, Some(ts(3).utc_ms));
}

#[test]
fn opening_a_path_that_is_a_file_fails_with_io() {
    let dir = TestDir::new("dir_is_file");
    let path = dir.path().join("journal");
    fs::write(&path, b"i am a file").unwrap();
    let err = JournalWriter::open(&path, cfg()).unwrap_err();
    assert!(matches!(err, JournalError::Io { .. }), "{err:?}");
    assert_eq!(fs::read(&path).unwrap(), b"i am a file");
}

#[test]
fn invalid_configuration_is_refused() {
    let dir = TestDir::new("bad_config");
    let mut c = cfg();
    c.max_segment_bytes = 0;
    assert!(matches!(JournalWriter::open(dir.path().join("j"), c), Err(JournalError::InvalidConfig { .. })));
    assert!(!dir.path().join("j").exists(), "a refused configuration creates nothing");

    // A generation that a JavaScript reader could not keep exact, or 0.
    for generation in [0, (1 << 53), u64::MAX] {
        let mut c = cfg();
        c.generation = generation;
        let refused = JournalWriter::open(dir.path().join("j"), c);
        assert!(matches!(refused, Err(JournalError::InvalidConfig { .. })), "generation {generation}");
        assert!(!dir.path().join("j").exists());
    }
    let mut c = cfg();
    c.generation = (1 << 53) - 1;
    let (mut w, _) = JournalWriter::open(dir.path().join("j"), c).unwrap();
    let rec = w.append(obs(1), ts(1), 1).unwrap();
    assert_eq!(rec.generation, 9_007_199_254_740_991);
    assert!(serde_json::to_string(&rec).unwrap().contains(r#""generation":9007199254740991,"#));
}

#[test]
fn second_writer_is_refused_while_the_first_is_open() {
    let dir = TestDir::new("lock");
    let (mut first, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    first.append(obs(1), ts(1), 1).unwrap();
    let err = JournalWriter::open(dir.path(), cfg()).unwrap_err();
    assert!(matches!(err, JournalError::Locked { .. }), "{err:?}");
    // Readers are not blocked by the writer's lock.
    assert_eq!(verify_dir(dir.path(), None).unwrap().records, 1);
    assert_eq!(read_page(dir.path(), None, PageLimit::records(10), |_| true).unwrap().records.len(), 1);
    drop(first);
    let (_second, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.records, 1);
    assert!(dir.path().join(LOCK_FILE).exists());
}

#[test]
fn writer_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<JournalWriter>();
}

#[test]
fn foreign_files_are_ignored() {
    let dir = TestDir::new("foreign_files");
    write_observations(dir.path(), cfg(), 2);
    fs::write(dir.path().join("notes.txt"), b"not a segment").unwrap();
    fs::write(dir.path().join("journal-3.jsonl"), b"wrong name\n").unwrap();
    fs::create_dir(dir.path().join("subdir")).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact());
    assert_eq!((v.records, v.segments), (2, 1));
    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
}

#[test]
fn oversized_record_is_refused_without_failing_the_writer() {
    let dir = TestDir::new("too_large");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let big = RecordBody::ServiceStop { reason: "x".repeat(MAX_RECORD_BYTES) };
    match w.append(big, ts(1), 1) {
        Err(JournalError::RecordTooLarge { bytes, max }) => {
            assert!(bytes > MAX_RECORD_BYTES);
            assert_eq!(max, MAX_RECORD_BYTES);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(w.next_seq(), Some(1));
    assert!(segment_seqs(dir.path()).is_empty());
    assert_eq!(w.append(obs(1), ts(1), 1).unwrap().seq, 1);
}

#[test]
fn caller_cannot_append_checkpoint_bodies() {
    let dir = TestDir::new("reserved_body");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let forged = RecordBody::Checkpoint { records: 1_000_000, head: "f".repeat(64) };
    assert!(matches!(w.append(forged, ts(1), 1), Err(JournalError::CheckpointBodyReserved)));
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(w.next_seq(), Some(1));
}

#[test]
fn exhausted_sequence_numbers_are_an_error_not_a_panic() {
    let dir = TestDir::new("seq_exhausted");
    let c = cfg();
    let last = chain::seal_at(
        MAX_SEQ,
        GENESIS_HASH,
        RecordParts { boot: c.boot.clone(), generation: 1, at: ts(1), policy_version: 1, body: stop() },
    )
    .unwrap();
    put_lines(&seg(dir.path(), MAX_SEQ), &[serde_json::to_string(&last).unwrap()]);

    // A first record that starts from the genesis hash with a sequence
    // number other than 1 is what a writer leaves when nothing stored
    // verified: a re-anchor onto the genesis position, not a break.
    let (mut w, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(
        report.anomalies,
        vec![AnomalyAt {
            segment: segment_file_name(MAX_SEQ),
            line: 1,
            kind: AnomalyKind::Reanchored { seq: MAX_SEQ, onto_seq: 0 }
        }]
    );
    assert_eq!(report.last_seq, MAX_SEQ);
    assert_eq!(report.next_seq, None);
    assert!(matches!(w.append(obs(1), ts(2), 1), Err(JournalError::SeqExhausted)));
    assert!(matches!(w.checkpoint(ts(3), 1), Err(JournalError::SeqExhausted)));
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(segment_seqs(dir.path()), vec![MAX_SEQ]);
}

#[test]
fn a_planted_sequence_number_beyond_the_limit_stops_the_journal_instead_of_being_continued() {
    // The largest number a JavaScript reader keeps exact is 2^53 - 1. A line
    // that claims more cannot have been written by this store; the writer
    // must not continue above it, because every later `seq` would reach the
    // UI rounded.
    let dir = TestDir::new("seq_planted");
    let records = write_observations(dir.path(), cfg(), 3);
    let mut lines = lines_of(&seg(dir.path(), 1));
    lines[2] = lines[2].replacen(r#""seq":3,"#, r#""seq":18446744073709551615,"#, 1);
    put_lines(&seg(dir.path(), 1), &lines);

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let (breaks, total) = broken(&report);
    assert_eq!(total, 1);
    assert_eq!(breaks[0], chain_break(1, 3, u64::MAX, ChainBreak::HashMismatch));
    assert_eq!(report.last_seq, 2);
    assert_eq!(report.head, records[1].hash);
    assert_eq!(report.next_seq, None, "nothing may follow a claimed sequence number at or above the limit");
    assert!(matches!(w.append(obs(4), ts(4), 1), Err(JournalError::SeqExhausted)));
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(segment_seqs(dir.path()), vec![1], "no segment is created for a record that cannot be numbered");

    // The same with a segment whose name claims such a number.
    let dir = TestDir::new("seq_planted_name");
    write_observations(dir.path(), cfg(), 2);
    fs::write(seg(dir.path(), MAX_SEQ + 1), b"").unwrap();
    let (_, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified, "an empty segment file is not damage");
    assert_eq!(report.next_seq, Some(3));
}

#[test]
fn the_last_sequence_number_is_usable_and_its_periodic_checkpoint_is_skipped() {
    let dir = TestDir::new("seq_last");
    let mut c = cfg();
    c.checkpoint_every_records = 1;
    let before_last = chain::seal_at(
        MAX_SEQ - 1,
        GENESIS_HASH,
        RecordParts { boot: c.boot.clone(), generation: 1, at: ts(1), policy_version: 1, body: stop() },
    )
    .unwrap();
    put_lines(&seg(dir.path(), MAX_SEQ - 1), &[serde_json::to_string(&before_last).unwrap()]);

    let (mut w, report) = JournalWriter::open(dir.path(), c.clone()).unwrap();
    assert_eq!(report.next_seq, Some(MAX_SEQ));
    // The record is stored, so the call succeeds although the checkpoint
    // that is due after it has no sequence number left.
    let last = w.append(obs(1), ts(2), 1).unwrap();
    assert_eq!(last.seq, MAX_SEQ);
    assert!(w.take_auto_checkpoint().is_none());
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(w.anchor_file_error(), None);
    assert_eq!(w.next_seq(), None);
    assert!(matches!(w.append(obs(2), ts(3), 1), Err(JournalError::SeqExhausted)));
    drop(w);

    let (_, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!((report.records, report.last_seq, report.next_seq), (2, MAX_SEQ, None));
}

// ------------------------------------------------------------- tampering

#[test]
fn one_altered_byte_in_the_middle_is_located() {
    let dir = TestDir::new("tamper_byte");
    write_observations(dir.path(), cfg(), 10);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    assert!(lines[4].contains("\"sequence\":5"));
    lines[4] = lines[4].replace("\"sequence\":5", "\"sequence\":6");
    put_lines(&path, &lines);

    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(1, 5, 5, ChainBreak::HashMismatch)]);
    assert_eq!(v.breaks_total, 1);
    assert!(!v.chain_intact());
    assert_eq!(v.records, 10);
    assert_eq!(v.last_seq, 10, "records after the damaged one still verify link by link");
}

#[test]
fn every_single_byte_change_in_a_middle_line_is_detected_at_that_line() {
    let dir = TestDir::new("tamper_every_byte");
    write_observations(dir.path(), cfg(), 6);
    let path = seg(dir.path(), 1);
    let original = fs::read(&path).unwrap();
    let line_len = original.iter().position(|&b| b == b'\n').unwrap() + 1;
    let (start, end) = (2 * line_len, 3 * line_len - 1); // line 3 without its line feed
    assert_eq!(original[end], b'\n');

    for offset in start..end {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let v = verify_dir(dir.path(), None).unwrap();
        assert!(v.breaks_total >= 1, "change at offset {offset} went unnoticed");
        assert_eq!(v.breaks[0].line, 3, "offset {offset}: {:?}", v.breaks);
        assert!(v.breaks.iter().all(|b| b.line == 3 || b.line == 4), "offset {offset}: {:?}", v.breaks);
    }

    // Replacing the line feed joins two records into one unreadable line.
    let mut bytes = original.clone();
    bytes[end] = b' ';
    fs::write(&path, &bytes).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(
        v.breaks,
        vec![BreakAt { segment: segment_file_name(1), line: 3, seq: None, kind: BreakKind::Unreadable }]
    );
    assert_eq!(v.records, 4);
}

#[test]
fn swapped_lines_are_detected() {
    let dir = TestDir::new("tamper_swap");
    write_observations(dir.path(), cfg(), 8);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines.swap(3, 4);
    put_lines(&path, &lines);

    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(
        v.breaks,
        vec![
            chain_break(1, 4, 5, ChainBreak::SeqGap { expected: 4, found: 5 }),
            chain_break(1, 5, 4, ChainBreak::SeqGap { expected: 6, found: 4 }),
            chain_break(1, 6, 6, ChainBreak::SeqGap { expected: 5, found: 6 }),
        ]
    );
    assert_eq!(v.breaks_total, 3);
}

#[test]
fn removed_and_duplicated_middle_lines_are_detected() {
    let dir = TestDir::new("tamper_remove_dup");
    write_observations(dir.path(), cfg(), 8);
    let path = seg(dir.path(), 1);
    let original = lines_of(&path);

    let mut lines = original.clone();
    lines.remove(4);
    put_lines(&path, &lines);
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(1, 5, 6, ChainBreak::SeqGap { expected: 5, found: 6 })]);

    let mut lines = original.clone();
    lines.insert(4, original[3].clone());
    put_lines(&path, &lines);
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(1, 5, 4, ChainBreak::SeqGap { expected: 5, found: 4 })]);
    assert_eq!(v.records, 9);
}

#[test]
fn unreadable_lines_in_the_middle_are_breaks_and_reported_once() {
    let dir = TestDir::new("tamper_garbage");
    write_observations(dir.path(), cfg(), 6);
    let path = seg(dir.path(), 1);
    let original = lines_of(&path);
    let unreadable = |line| BreakAt { segment: segment_file_name(1), line, seq: None, kind: BreakKind::Unreadable };

    // Inserted garbage: the records around it are intact.
    let mut lines = original.clone();
    lines.insert(3, "this is not json".to_string());
    put_lines(&path, &lines);
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![unreadable(4)]);
    assert_eq!((v.records, v.last_seq), (6, 6));

    // A record replaced by JSON of another shape, by an empty line, by an
    // over-long line: one break each, and the following record is not blamed.
    for replacement in ["{}".to_string(), String::new(), "x".repeat(MAX_RECORD_BYTES + 1)] {
        let mut lines = original.clone();
        lines[3] = replacement;
        put_lines(&path, &lines);
        let v = verify_dir(dir.path(), None).unwrap();
        assert_eq!(v.breaks, vec![unreadable(4)]);
        assert_eq!((v.records, v.last_seq), (5, 6));
        assert!(!v.torn_tail);
    }
}

#[test]
fn additions_that_keep_the_hash_valid_are_still_detected() {
    let dir = TestDir::new("tamper_non_canonical");
    write_observations(dir.path(), cfg(), 4);
    let path = seg(dir.path(), 1);
    let original = lines_of(&path);
    let non_canonical =
        |line, seq| BreakAt { segment: segment_file_name(1), line, seq: Some(seq), kind: BreakKind::NonCanonical };

    let edits: [fn(&str) -> String; 4] = [
        // An unknown field smuggled into the line.
        |l: &str| format!("{},\"note\":\"added later\"}}", &l[..l.len() - 1]),
        // White space.
        |l: &str| l.replacen("{\"schema\":2,", "{\"schema\":2, ", 1),
        // Windows line ending.
        |l: &str| format!("{l}\r"),
        // Keys in another order.
        |l: &str| l.replacen("{\"schema\":2,\"seq\":2,", "{\"seq\":2,\"schema\":2,", 1),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut lines = original.clone();
        lines[1] = edit(&original[1]);
        assert_ne!(lines[1], original[1], "edit {i} did not apply");
        put_lines(&path, &lines);
        let v = verify_dir(dir.path(), None).unwrap();
        assert_eq!(v.breaks, vec![non_canonical(2, 2)], "edit {i}");
        assert_eq!(v.last_seq, 4);
    }
}

#[test]
fn altered_hash_text_breaks_the_record_and_its_successor() {
    let dir = TestDir::new("tamper_hash_text");
    let records = write_observations(dir.path(), cfg(), 5);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    let other_hash = if records[2].hash.starts_with('0') { "1".repeat(64) } else { "0".repeat(64) };
    lines[2] = lines[2].replace(&format!("\"hash\":\"{}\"", records[2].hash), &format!("\"hash\":\"{other_hash}\""));
    put_lines(&path, &lines);
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(
        v.breaks,
        vec![chain_break(1, 3, 3, ChainBreak::HashMismatch), chain_break(1, 4, 4, ChainBreak::PrevMismatch)]
    );
}

#[test]
fn recomputed_rewrite_is_detected_only_with_an_anchor() {
    let dir = TestDir::new("tamper_recomputed");
    let journal = dir.path().join("journal");
    let (mut w, _) = JournalWriter::open(&journal, cfg()).unwrap();
    let records: Vec<JournalRecord> = (1..=5).map(|i| w.append(obs(i), ts(u64::from(i)), 1).unwrap()).collect();
    let anchor = w.export_checkpoint(dir.path().join("anchor.json")).unwrap();
    drop(w);

    // Change record 3 and recompute its hash and every later one.
    let mut forged: Vec<JournalRecord> = Vec::new();
    for rec in &records {
        let body = if rec.seq == 3 { obs(999) } else { rec.body.clone() };
        let parts = RecordParts {
            boot: rec.boot.clone(),
            generation: rec.generation,
            at: rec.at,
            policy_version: rec.policy_version,
            body,
        };
        let sealed = chain::seal(forged.last(), parts).unwrap();
        forged.push(sealed);
    }
    let lines: Vec<String> = forged.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
    put_lines(&seg(&journal, 1), &lines);

    // The unkeyed chain cannot notice this on its own. This is a documented limit.
    let v = verify_dir(&journal, None).unwrap();
    assert!(v.chain_intact());
    assert_eq!(v.last_seq, 5);

    // An anchor taken before the rewrite and kept elsewhere does.
    let v = verify_dir(&journal, Some(&anchor)).unwrap();
    assert_eq!(v.anchor, AnchorStatus::Diverged { anchor_seq: 5 });
    assert!(!v.anchored());
}

#[test]
fn reports_list_the_first_breaks_and_count_all() {
    let dir = TestDir::new("many_breaks");
    write_observations(dir.path(), cfg(), 4);
    let path = seg(dir.path(), 1);
    let original = lines_of(&path);
    let garbage = 100;
    let mut lines: Vec<String> = original[..3].to_vec();
    lines.extend((0..garbage).map(|i| format!("garbage {i}")));
    lines.push(original[3].clone());
    put_lines(&path, &lines);

    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks.len(), MAX_REPORTED);
    assert_eq!(v.breaks_total, garbage);
    assert_eq!(v.breaks[0].line, 4);
    assert_eq!(v.breaks[MAX_REPORTED - 1].line, 3 + MAX_REPORTED as u64);
    assert_eq!(v.records, 4);

    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let (breaks, total) = broken(&report);
    assert_eq!((breaks.len(), total), (MAX_REPORTED, garbage));
}

#[test]
fn clock_going_backwards_is_an_anomaly_not_a_break() {
    let dir = TestDir::new("time_anomalies");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    w.append(obs(1), Timestamp::new(BASE_UTC_MS + 100, 5_000), 1).unwrap();
    w.append(obs(2), Timestamp::new(BASE_UTC_MS + 50, 6_000), 1).unwrap();
    w.append(obs(3), Timestamp::new(BASE_UTC_MS + 60, 1_000), 1).unwrap();
    drop(w);

    let expected = vec![
        AnomalyAt {
            segment: segment_file_name(1),
            line: 2,
            kind: AnomalyKind::Time(ChainAnomaly::WallClockBackwards {
                seq: 2,
                prev_utc_ms: BASE_UTC_MS + 100,
                utc_ms: BASE_UTC_MS + 50,
            }),
        },
        AnomalyAt {
            segment: segment_file_name(1),
            line: 3,
            kind: AnomalyKind::Time(ChainAnomaly::MonotonicBackwards { seq: 3, prev_mono_ns: 6_000, mono_ns: 1_000 }),
        },
    ];
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact());
    assert_eq!(v.anomalies, expected);
    assert_eq!(v.anomalies_total, 2);

    // A new service generation restarts neither clock comparison wrongly:
    // the monotonic clock is not compared across generations.
    let mut next_generation = cfg();
    next_generation.generation = 78;
    let (mut w, report) = JournalWriter::open(dir.path(), next_generation).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.anomalies, expected);
    w.append(obs(4), Timestamp::new(BASE_UTC_MS + 70, 10), 1).unwrap();
    drop(w);
    assert_eq!(verify_dir(dir.path(), None).unwrap().anomalies_total, 2);
}

// ------------------------------------------------------------- torn tail

fn torn_case(name: &str, make_tail: impl FnOnce(&[JournalRecord]) -> Vec<u8>) {
    let dir = TestDir::new(name);
    let records = write_observations(dir.path(), cfg(), 3);
    let path = seg(dir.path(), 1);
    let good = fs::read(&path).unwrap();
    let tail = make_tail(&records);
    let mut damaged = good.clone();
    damaged.extend_from_slice(&tail);
    fs::write(&path, &damaged).unwrap();

    // Verification reports the torn tail, counts no break, changes nothing.
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.torn_tail, "{name}");
    assert!(v.chain_intact(), "{name}: {:?}", v.breaks);
    assert_eq!((v.records, v.last_seq), (3, 3), "{name}");
    assert_eq!(fs::read(&path).unwrap(), damaged, "{name}: verification must not modify the file");

    // Opening removes exactly the torn bytes and carries on.
    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(report.torn_tail, "{name}");
    assert_eq!(report.torn_bytes, tail.len() as u64, "{name}");
    assert_eq!(report.integrity, Integrity::Verified, "{name}");
    assert_eq!((report.records, report.last_seq, report.next_seq), (3, 3, Some(4)), "{name}");
    assert_eq!(fs::read(&path).unwrap(), good, "{name}: only the torn bytes are removed");

    let rec = w.append(obs(4), ts(4), 1).unwrap();
    assert_eq!(rec.seq, 4);
    assert_eq!(rec.prev, records[2].hash);
    drop(w);
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{name}");
    assert!(!v.torn_tail, "{name}");
    assert_eq!(v.records, 4, "{name}");
    assert_eq!(segment_seqs(dir.path()), vec![1], "{name}");
}

#[test]
fn torn_tail_partial_line() {
    torn_case("torn_partial", |_| br#"{"schema":1,"seq":4,"boot":"boot-te"#.to_vec());
}

#[test]
fn torn_tail_garbage_with_line_feed() {
    torn_case("torn_garbage_lf", |_| b"garbage\n".to_vec());
}

#[test]
fn torn_tail_empty_line() {
    torn_case("torn_empty_line", |_| b"\n".to_vec());
}

#[test]
fn torn_tail_zero_filled_blocks() {
    torn_case("torn_zeros", |_| vec![0u8; 8192]);
}

#[test]
fn torn_tail_longer_than_any_record() {
    torn_case("torn_oversized", |_| vec![b'x'; MAX_RECORD_BYTES + 10]);
}

#[test]
fn torn_tail_complete_record_without_line_feed() {
    // A record counts only once its line feed is on disk: a write cut
    // exactly before it is still an interrupted write.
    torn_case("torn_no_lf", |records| {
        let c = cfg();
        let parts = RecordParts { boot: c.boot, generation: c.generation, at: ts(4), policy_version: 1, body: obs(4) };
        serde_json::to_vec(&chain::seal(records.last(), parts).unwrap()).unwrap()
    });
}

#[test]
fn torn_first_write_leaves_an_empty_segment_that_is_reused() {
    let dir = TestDir::new("torn_first_write");
    fs::write(seg(dir.path(), 1), br#"{"schema":1,"se"#).unwrap();
    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(report.torn_tail);
    assert_eq!(report.torn_bytes, 15);
    assert_eq!((report.records, report.next_seq), (0, Some(1)));
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(fs::metadata(seg(dir.path(), 1)).unwrap().len(), 0);

    let rec = w.append(obs(1), ts(1), 1).unwrap();
    assert_eq!(rec.seq, 1);
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1]);
    assert_eq!(verify_dir(dir.path(), None).unwrap().records, 1);
}

#[test]
fn complete_but_invalid_last_record_is_a_break_not_a_torn_tail() {
    let dir = TestDir::new("bad_last_record");
    let records = write_observations(dir.path(), cfg(), 5);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines[4] = lines[4].replace("\"sequence\":5", "\"sequence\":7");
    put_lines(&path, &lines);
    let before = fs::read(&path).unwrap();

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(!report.torn_tail, "the line is complete: it is evidence, not an interrupted write");
    let (breaks, total) = broken(&report);
    assert_eq!((breaks, total), (&[chain_break(1, 5, 5, ChainBreak::HashMismatch)][..], 1));
    assert_eq!(report.last_seq, 4, "the damaged record is not the head");
    assert_eq!(report.head, records[3].hash);
    assert_eq!(report.next_seq, Some(6), "its sequence number is not reused either");

    let rec = w.append(obs(6), ts(6), 1).unwrap();
    assert_eq!((rec.seq, rec.prev.as_str()), (6, records[3].hash.as_str()));
    drop(w);
    assert_eq!(fs::read(&path).unwrap(), before, "evidence is never rewritten");
    assert_eq!(segment_seqs(dir.path()), vec![1, 6]);

    // The continuation is visible as a re-anchor and adds no break of its own.
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(1, 5, 5, ChainBreak::HashMismatch)]);
    assert_eq!(
        v.anomalies,
        vec![AnomalyAt {
            segment: segment_file_name(6),
            line: 1,
            kind: AnomalyKind::Reanchored { seq: 6, onto_seq: 4 }
        }]
    );
    assert_eq!((v.last_seq, v.head.as_str()), (6, rec.hash.as_str()));
}

// ------------------------------------------------------- broken journals

#[test]
fn broken_journal_is_left_untouched_and_continued_in_a_new_segment() {
    let dir = TestDir::new("broken_continue");
    let records = write_observations(dir.path(), cfg(), 6);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines[2] = lines[2].replace("\"sequence\":3", "\"sequence\":4");
    put_lines(&path, &lines);
    let before = fs::read(&path).unwrap();

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let (breaks, total) = broken(&report);
    assert_eq!((breaks, total), (&[chain_break(1, 3, 3, ChainBreak::HashMismatch)][..], 1));
    assert!(!report.integrity.is_verified());
    assert_eq!((report.records, report.last_seq, report.next_seq), (6, 6, Some(7)));
    assert_eq!(report.head, records[5].hash);
    assert_eq!(segment_seqs(dir.path()), vec![1], "nothing is created before the first append");

    let rec = w.append(obs(7), ts(7), 1).unwrap();
    assert_eq!((rec.seq, rec.prev.as_str()), (7, records[5].hash.as_str()));
    drop(w);
    assert_eq!(fs::read(&path).unwrap(), before, "the damaged segment is not appended to");
    assert_eq!(segment_seqs(dir.path()), vec![1, 7]);

    // The old break stays reported; the continuation is an ordinary link.
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(1, 3, 3, ChainBreak::HashMismatch)]);
    assert!(v.anomalies.is_empty());
    assert_eq!(v.last_seq, 7);

    // As long as the damaged segment exists every open says so, and every
    // run gets its own segment.
    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(broken(&report).1, 1);
    assert_eq!(w.append(obs(8), ts(8), 1).unwrap().seq, 8);
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1, 7, 8]);
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks_total, 1);
}

#[test]
fn missing_middle_segment_is_a_gap_at_the_next_segment() {
    let dir = TestDir::new("missing_segment");
    write_observations(dir.path(), two_per_segment(), 8);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7]);
    fs::remove_file(seg(dir.path(), 3)).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(5, 1, 5, ChainBreak::SeqGap { expected: 3, found: 5 })]);
    assert!(!v.pruned_prefix);

    // The first segment missing, without a prune anchor, is a gap too.
    fs::remove_file(seg(dir.path(), 1)).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(5, 1, 5, ChainBreak::SeqGap { expected: 1, found: 5 })]);
    assert!(!v.pruned_prefix);
    assert_eq!(v.first_seq, Some(5));
}

#[test]
fn renamed_segment_is_reported_and_its_number_is_not_reused() {
    let dir = TestDir::new("renamed_segment");
    let records = write_observations(dir.path(), two_per_segment(), 6);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5]);
    fs::rename(seg(dir.path(), 5), seg(dir.path(), 9)).unwrap();

    let expected = BreakAt {
        segment: segment_file_name(9),
        line: 1,
        seq: Some(5),
        kind: BreakKind::SegmentNameMismatch { name_seq: 9, first_seq: 5 },
    };
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![expected.clone()]);
    assert_eq!(v.last_seq, 6, "the records themselves still chain");

    let (mut w, report) = JournalWriter::open(dir.path(), two_per_segment()).unwrap();
    assert_eq!(broken(&report), (&[expected.clone()][..], 1));
    assert_eq!(report.next_seq, Some(10), "beyond every number a record or a file name carries");
    let rec = w.append(obs(10), ts(10), 1).unwrap();
    assert_eq!((rec.seq, rec.prev.as_str()), (10, records[5].hash.as_str()));
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 9, 10]);

    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![expected]);
    assert_eq!(
        v.anomalies,
        vec![AnomalyAt {
            segment: segment_file_name(10),
            line: 1,
            kind: AnomalyKind::Reanchored { seq: 10, onto_seq: 6 }
        }]
    );
}

#[test]
fn unterminated_line_in_an_older_segment_is_a_break() {
    let dir = TestDir::new("unterminated_old_segment");
    write_observations(dir.path(), two_per_segment(), 4);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3]);
    let path = seg(dir.path(), 1);
    let mut bytes = fs::read(&path).unwrap();
    assert_eq!(bytes.pop(), Some(b'\n'));
    fs::write(&path, &bytes).unwrap();

    let v = verify_dir(dir.path(), None).unwrap();
    assert!(!v.torn_tail, "only the newest segment can have a torn tail");
    assert_eq!(
        v.breaks,
        vec![BreakAt { segment: segment_file_name(1), line: 2, seq: None, kind: BreakKind::Unreadable }]
    );
    assert_eq!((v.records, v.last_seq), (3, 4));
}

// ------------------------------------------------------- anchors

#[test]
fn removed_tail_is_detected_only_with_an_external_anchor() {
    let dir = TestDir::new("tail_truncated");
    let journal = dir.path().join("journal");
    let outside = dir.path().join("removable");
    fs::create_dir(&outside).unwrap();

    let (mut w, _) = JournalWriter::open(&journal, cfg()).unwrap();
    let records: Vec<JournalRecord> = (1..=10).map(|i| w.append(obs(i), ts(u64::from(i)), 1).unwrap()).collect();
    let anchor = w.export_checkpoint(outside.join("anchor.json")).unwrap();
    drop(w);
    assert_eq!(anchor, Anchor { seq: 10, hash: records[9].hash.clone(), utc_ms: ts(10).utc_ms });
    assert!(!journal.join(CHECKPOINT_FILE).exists(), "exporting does not create the local anchor");
    assert_eq!(verify_dir(&journal, None).unwrap().records, 10, "exporting appends nothing");

    // Remove the last three lines.
    let path = seg(&journal, 1);
    let mut lines = lines_of(&path);
    lines.truncate(7);
    put_lines(&path, &lines);

    // On its own the shorter journal is a perfectly valid journal.
    let v = verify_dir(&journal, None).unwrap();
    assert!(v.chain_intact());
    assert!(!v.torn_tail);
    assert_eq!(v.last_seq, 7);
    assert_eq!(v.anchor, AnchorStatus::NotProvided);
    let (w, report) = JournalWriter::open(&journal, cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    drop(w);

    // Against the anchor that was kept elsewhere the removal shows.
    let kept = read_anchor(outside.join("anchor.json")).unwrap();
    let v = verify_dir(&journal, Some(&kept)).unwrap();
    assert_eq!(v.anchor, AnchorStatus::TailTruncated { anchor_seq: 10, last_seq: 7 });
    assert!(v.chain_intact());
    assert!(!v.anchored());
}

#[test]
fn local_checkpoint_catches_a_removed_tail_at_open() {
    let dir = TestDir::new("local_anchor_truncated");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    let records: Vec<JournalRecord> = (1..=6).map(|i| w.append(obs(i), ts(u64::from(i)), 1).unwrap()).collect();
    let closing = w.close(ts(7), 1).unwrap();
    assert_eq!(closing.seq, 7);

    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines.truncate(4);
    put_lines(&path, &lines);
    let before = fs::read(&path).unwrap();

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.local_anchor, AnchorStatus::TailTruncated { anchor_seq: 7, last_seq: 4 });
    let expected = BreakAt {
        segment: CHECKPOINT_FILE.to_string(),
        line: 0,
        seq: Some(7),
        kind: BreakKind::LocalAnchorTailTruncated { anchor_seq: 7, last_seq: 4 },
    };
    assert_eq!(broken(&report), (&[expected][..], 1));
    assert_eq!((report.last_seq, report.head.as_str()), (4, records[3].hash.as_str()));
    assert_eq!(report.next_seq, Some(8), "numbers the anchor has seen are not handed out again");

    let rec = w.append(obs(8), ts(8), 1).unwrap();
    assert_eq!((rec.seq, rec.prev.as_str()), (8, records[3].hash.as_str()));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(segment_seqs(dir.path()), vec![1, 8]);
    drop(w);

    // Until a new checkpoint replaces it, the stale local anchor keeps
    // contradicting the journal.
    let (w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.local_anchor, AnchorStatus::Diverged { anchor_seq: 7 });
    assert!(!report.integrity.is_verified());
    w.close(ts(9), 1).unwrap();

    // Afterwards the only lasting trace is the jump in sequence numbers.
    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::Matches);
    assert_eq!(
        report.anomalies,
        vec![AnomalyAt {
            segment: segment_file_name(8),
            line: 1,
            kind: AnomalyKind::Reanchored { seq: 8, onto_seq: 4 }
        }]
    );
}

#[test]
fn full_rollback_of_directory_and_local_anchor_is_not_detectable_locally() {
    let dir = TestDir::new("rollback");
    let journal = dir.path().join("journal");

    // State A.
    let (mut w, _) = JournalWriter::open(&journal, cfg()).unwrap();
    for i in 1..=5 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    w.close(ts(6), 1).unwrap();
    let segment_a = fs::read(seg(&journal, 1)).unwrap();
    let checkpoint_a = fs::read(journal.join(CHECKPOINT_FILE)).unwrap();

    // State B: more history, and an anchor that leaves the machine.
    let (mut w, _) = JournalWriter::open(&journal, cfg()).unwrap();
    for i in 7..=11 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    let exported = w.export_checkpoint(dir.path().join("exported.json")).unwrap();
    w.close(ts(12), 1).unwrap();

    // Roll the directory back to state A, local anchor included.
    fs::write(seg(&journal, 1), &segment_a).unwrap();
    fs::write(journal.join(CHECKPOINT_FILE), &checkpoint_a).unwrap();

    // Nothing inside the directory can tell. This is a documented limit.
    let (w, report) = JournalWriter::open(&journal, cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::Matches);
    assert_eq!(report.last_seq, 6);
    drop(w);
    let local = read_anchor(journal.join(CHECKPOINT_FILE)).unwrap();
    assert!(verify_dir(&journal, Some(&local)).unwrap().anchored());

    // Only the anchor that was out of reach does.
    let v = verify_dir(&journal, Some(&exported)).unwrap();
    assert_eq!(v.anchor, AnchorStatus::TailTruncated { anchor_seq: 11, last_seq: 6 });
}

#[test]
fn anchor_comparison_outcomes() {
    let dir = TestDir::new("anchor_outcomes");
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let journal = dir.path().join("journal");
    let records = write_observations(&journal, cfg(), 5);
    let anchor = |seq: u64, hash: &str| Anchor { seq, hash: hash.to_string(), utc_ms: 0 };
    let status = |dir: &Path, a: &Anchor| verify_dir(dir, Some(a)).unwrap().anchor;

    let good = anchor(3, &records[2].hash);
    let v = verify_dir(&journal, Some(&good)).unwrap();
    assert_eq!(v.anchor, AnchorStatus::Matches);
    assert!(v.anchored());

    assert_eq!(status(&journal, &anchor(3, &records[3].hash)), AnchorStatus::Diverged { anchor_seq: 3 });
    assert_eq!(status(&journal, &anchor(5, &records[4].hash)), AnchorStatus::Matches);
    assert_eq!(
        status(&journal, &anchor(6, &records[4].hash)),
        AnchorStatus::TailTruncated { anchor_seq: 6, last_seq: 5 }
    );
    // The anchor of an empty journal.
    assert_eq!(status(&journal, &anchor(0, GENESIS_HASH)), AnchorStatus::Matches);
    assert_eq!(status(&journal, &anchor(0, &records[0].hash)), AnchorStatus::Diverged { anchor_seq: 0 });
    assert_eq!(status(&empty, &anchor(0, GENESIS_HASH)), AnchorStatus::Matches);
    assert_eq!(status(&empty, &good), AnchorStatus::TailTruncated { anchor_seq: 3, last_seq: 0 });
    // A malformed anchor hash can never match.
    assert_eq!(status(&journal, &anchor(3, "not-a-hash")), AnchorStatus::Diverged { anchor_seq: 3 });

    // A matching anchor does not excuse a break elsewhere.
    let path = seg(&journal, 1);
    let mut lines = lines_of(&path);
    lines[1] = lines[1].replace("\"sequence\":2", "\"sequence\":9");
    put_lines(&path, &lines);
    let v = verify_dir(&journal, Some(&good)).unwrap();
    assert_eq!(v.anchor, AnchorStatus::Matches);
    assert!(!v.anchored());

    // A record that fails its own hash check proves nothing about its
    // sequence number: the anchor for it is not confirmed.
    let v = verify_dir(&journal, Some(&anchor(2, &records[1].hash))).unwrap();
    assert_eq!(v.anchor, AnchorStatus::Diverged { anchor_seq: 2 });
}

#[test]
fn export_on_an_empty_journal_anchors_the_genesis_position() {
    let dir = TestDir::new("export_empty");
    let journal = dir.path().join("journal");
    let (mut w, _) = JournalWriter::open(&journal, cfg()).unwrap();
    let anchor = w.export_checkpoint(dir.path().join("a.json")).unwrap();
    assert_eq!(anchor, Anchor { seq: 0, hash: GENESIS_HASH.to_string(), utc_ms: 0 });
    drop(w);
    assert_eq!(verify_dir(&journal, Some(&anchor)).unwrap().anchor, AnchorStatus::Matches);
}

#[test]
fn local_anchor_with_another_hash_is_a_break_at_open() {
    let dir = TestDir::new("local_anchor_diverged");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    for i in 1..=3 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    let closing = w.close(ts(4), 1).unwrap();
    let forged = Anchor { hash: "ab".repeat(32), ..closing };
    write_anchor(dir.path().join(CHECKPOINT_FILE), &forged).unwrap();

    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.local_anchor, AnchorStatus::Diverged { anchor_seq: 4 });
    let expected = BreakAt {
        segment: CHECKPOINT_FILE.to_string(),
        line: 0,
        seq: Some(4),
        kind: BreakKind::LocalAnchorDiverged { anchor_seq: 4 },
    };
    assert_eq!(broken(&report), (&[expected][..], 1));
    assert_eq!(report.next_seq, Some(5));
}

#[test]
fn unusable_local_anchor_is_an_anomaly_and_does_not_block_opening() {
    let unreadable =
        AnomalyAt { segment: CHECKPOINT_FILE.to_string(), line: 0, kind: AnomalyKind::LocalAnchorUnreadable };

    // Garbage content.
    let dir = TestDir::new("local_anchor_garbage");
    write_observations(dir.path(), cfg(), 2);
    fs::write(dir.path().join(CHECKPOINT_FILE), b"{ not an anchor").unwrap();
    let (w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::NotProvided);
    assert_eq!(report.anomalies, vec![unreadable.clone()]);
    // The next checkpoint repairs the file.
    let closing = w.close(ts(3), 1).unwrap();
    assert_eq!(read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap(), closing);

    // Something that cannot be read as a file at all.
    let dir = TestDir::new("local_anchor_is_dir");
    write_observations(dir.path(), cfg(), 2);
    fs::create_dir(dir.path().join(CHECKPOINT_FILE)).unwrap();
    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.anomalies, vec![unreadable]);
}

// ------------------------------------------------------ anchor directory

#[test]
fn a_separate_anchor_directory_holds_checkpoint_json() {
    let dir = TestDir::new("anchor_dir_separate");
    let journal = dir.path().join("journal");
    let anchor_dir = dir.path().join("anchor");
    fs::create_dir(&anchor_dir).unwrap();
    let c = || cfg().with_anchor_dir(&anchor_dir);

    let (mut w, _) = JournalWriter::open(&journal, c()).unwrap();
    assert_eq!(w.anchor_path(), anchor_dir.join(CHECKPOINT_FILE));
    for i in 1..=5 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    let closing = w.close(ts(6), 1).unwrap();
    assert_eq!(read_anchor(anchor_dir.join(CHECKPOINT_FILE)).unwrap(), closing);
    assert!(!journal.join(CHECKPOINT_FILE).exists(), "nothing is written to the journal directory's default place");
    // Retention and the lock stay with the journal.
    assert!(journal.join(LOCK_FILE).exists());
    assert!(!anchor_dir.join(LOCK_FILE).exists());

    // Reopened with the same setting, the anchor is read back and matches.
    let (_w, report) = JournalWriter::open(&journal, c()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::Matches);
    assert!(report.anomalies.is_empty());
}

#[test]
fn a_rollback_of_the_journal_directory_alone_is_detected_by_the_separate_anchor() {
    let dir = TestDir::new("anchor_dir_rollback");
    let journal = dir.path().join("journal");
    let anchor_dir = dir.path().join("anchor");
    fs::create_dir(&anchor_dir).unwrap();
    let c = || cfg().with_anchor_dir(&anchor_dir);

    // State A.
    let (mut w, _) = JournalWriter::open(&journal, c()).unwrap();
    for i in 1..=5 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    w.close(ts(6), 1).unwrap();
    let segment_a = fs::read(seg(&journal, 1)).unwrap();

    // State B.
    let (mut w, _) = JournalWriter::open(&journal, c()).unwrap();
    for i in 7..=11 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    let closing_b = w.close(ts(12), 1).unwrap();
    assert_eq!(closing_b.seq, 12);

    // The journal directory is rolled back to state A; the anchor
    // directory was out of reach. Unlike the rollback of a directory that
    // holds its own anchor, this is detected at open.
    fs::write(seg(&journal, 1), &segment_a).unwrap();
    let (w, report) = JournalWriter::open(&journal, c()).unwrap();
    assert_eq!(report.local_anchor, AnchorStatus::TailTruncated { anchor_seq: 12, last_seq: 6 });
    let expected = BreakAt {
        segment: CHECKPOINT_FILE.to_string(),
        line: 0,
        seq: Some(12),
        kind: BreakKind::LocalAnchorTailTruncated { anchor_seq: 12, last_seq: 6 },
    };
    assert_eq!(broken(&report), (&[expected][..], 1));
    // Sequence numbers the anchor names are never reused.
    assert_eq!(report.next_seq, Some(13));
    drop(w);

    // Opened without the setting, the same directory looks intact: the
    // anchor directory is what made the difference.
    let (_w, report) = JournalWriter::open(&journal, cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::NotProvided);
}

#[test]
fn a_missing_anchor_directory_is_not_created_and_fails_only_the_anchor_file() {
    let dir = TestDir::new("anchor_dir_missing");
    let journal = dir.path().join("journal");
    let anchor_dir = dir.path().join("anchor");

    let (mut w, report) = JournalWriter::open(&journal, cfg().with_anchor_dir(&anchor_dir)).unwrap();
    // No file to compare with: the same as a journal that was never anchored.
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.local_anchor, AnchorStatus::NotProvided);
    assert!(report.anomalies.is_empty());

    w.append(obs(1), ts(1), 1).unwrap();
    let written = w.checkpoint(ts(2), 1).unwrap();
    assert!(written.anchor_file_error.is_some());
    assert!(w.anchor_file_error().is_some());
    assert_eq!(w.state(), WriterState::Active);
    w.append(obs(3), ts(3), 1).unwrap();
    assert!(!anchor_dir.exists(), "the writer never creates the anchor directory");
    assert!(!journal.join(CHECKPOINT_FILE).exists(), "and never falls back to the journal directory");

    // Once the directory is there again, the next checkpoint writes the file.
    fs::create_dir(&anchor_dir).unwrap();
    let closing = w.close(ts(4), 1).unwrap();
    assert_eq!(read_anchor(anchor_dir.join(CHECKPOINT_FILE)).unwrap(), closing);
}

#[test]
fn a_relative_anchor_directory_is_refused() {
    let dir = TestDir::new("anchor_dir_relative");
    let journal = dir.path().join("journal");
    let refused = JournalWriter::open(&journal, cfg().with_anchor_dir("anchor"));
    assert!(
        matches!(refused, Err(JournalError::InvalidConfig { reason: "anchor_dir must be an absolute path" })),
        "{refused:?}"
    );
    assert!(!journal.exists(), "a refused configuration creates nothing");
}

// ---------------------------------------------------- rotation and pages

#[test]
fn rotation_happens_exactly_when_the_limit_is_reached() {
    let line = obs_line_len();

    // A segment that holds exactly `max_segment_bytes` is full.
    let dir = TestDir::new("rotation_at_limit");
    let mut c = cfg();
    c.max_segment_bytes = 2 * line;
    write_observations(dir.path(), c.clone(), 5);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5]);

    // The same rule applies to the segment found at open: one record short
    // of the limit it is continued, exactly at the limit it is not.
    let (mut w, _) = JournalWriter::open(dir.path(), c.clone()).unwrap();
    w.append(obs(6), ts(6), 1).unwrap();
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5]);
    assert_eq!(fs::metadata(seg(dir.path(), 5)).unwrap().len(), 2 * line);
    let (mut w, _) = JournalWriter::open(dir.path(), c.clone()).unwrap();
    w.append(obs(7), ts(7), 1).unwrap();
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7]);
    assert!(verify_dir(dir.path(), None).unwrap().chain_intact());

    // One byte below the limit a segment is not full yet: it takes one more
    // record and so exceeds the limit by less than one record.
    let dir = TestDir::new("rotation_below_limit");
    c.max_segment_bytes = 2 * line + 1;
    write_observations(dir.path(), c, 7);
    assert_eq!(segment_seqs(dir.path()), vec![1, 4, 7]);
    assert_eq!(fs::metadata(seg(dir.path(), 1)).unwrap().len(), 3 * line);
}

#[test]
fn rotation_spreads_records_over_segments() {
    let dir = TestDir::new("rotation");
    let c = two_per_segment();
    let records = write_observations(dir.path(), c.clone(), 7);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7]);

    let line = obs_line_len();
    for first in [1, 3, 5] {
        let len = fs::metadata(seg(dir.path(), first)).unwrap().len();
        assert_eq!(len, 2 * line, "segment {first}");
        assert!(len >= c.max_segment_bytes && len < c.max_segment_bytes + line, "limit exceeded by under one record");
        let lines = lines_of(&seg(dir.path(), first));
        let first_record: JournalRecord = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(first_record.seq, first, "the file name states the first sequence number");
    }
    assert_eq!(fs::metadata(seg(dir.path(), 7)).unwrap().len(), line);

    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact());
    assert_eq!((v.records, v.segments, v.last_seq), (7, 4, 7));
    assert_eq!(v.head, records[6].hash);

    // Reopening continues in the unfinished segment and rotates when it fills.
    let (mut w, report) = JournalWriter::open(dir.path(), c.clone()).unwrap();
    assert_eq!((report.segments, report.next_seq), (4, Some(8)));
    w.append(obs(8), ts(8), 1).unwrap();
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7]);
    w.append(obs(9), ts(9), 1).unwrap();
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    drop(w);

    // Reopening when the last segment is already full starts a new one.
    assert_eq!(write_observations(dir.path(), c.clone(), 1)[0].seq, 10);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(w.append(obs(11), ts(11), 1).unwrap().seq, 11);
    drop(w);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9, 11]);
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact());
    assert_eq!((v.records, v.segments), (11, 6));
}

#[test]
fn rotation_syncs_the_finished_segment_first() {
    let dir = TestDir::new("rotation_sync");
    let mut c = two_per_segment();
    c.sync_every_records = 1_000;
    c.sync_every_ms = 1_000_000;
    let (mut w, faults) = open_faulty(dir.path(), c);
    w.append(obs(1), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (0, 2));
    w.append(obs(3), ts(3), 1).unwrap();
    assert_eq!(faults.syncs(), 1, "the full segment is synced before the next one is created");
    assert_eq!(w.unsynced_records(), 1);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3]);
}

#[test]
fn read_page_newest_first_across_segments() {
    let dir = TestDir::new("read_page");
    write_observations(dir.path(), two_per_segment(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    let page = |before: Option<u64>, limit: usize| {
        let p = read_page(dir.path(), before, PageLimit::records(limit), |_| true).unwrap();
        (seqs_of(&p.records), p.more)
    };

    assert_eq!(page(None, 100), (vec![9, 8, 7, 6, 5, 4, 3, 2, 1], false));
    assert_eq!(page(None, 4), (vec![9, 8, 7, 6], true));
    assert_eq!(page(Some(6), 4), (vec![5, 4, 3, 2], true));
    assert_eq!(page(Some(2), 4), (vec![1], false));
    assert_eq!(page(Some(1), 4), (vec![], false));
    assert_eq!(page(Some(5), 4), (vec![4, 3, 2, 1], false), "an exact fit at the oldest record");
    assert_eq!(page(Some(u64::MAX), 2), (vec![9, 8], true));
    assert_eq!(page(None, 9), (vec![9, 8, 7, 6, 5, 4, 3, 2, 1], false));
    assert_eq!(page(None, 0), (vec![], true));

    // Paging with the documented cursor visits every record exactly once.
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let p = read_page(dir.path(), before, PageLimit::records(2), |_| true).unwrap();
        seen.extend(seqs_of(&p.records));
        before = p.records.last().map(|r| r.seq);
        if !p.more {
            break;
        }
    }
    assert_eq!(seen, vec![9, 8, 7, 6, 5, 4, 3, 2, 1]);

    // Filtering.
    let even = |limit| {
        let p = read_page(dir.path(), None, PageLimit::records(limit), |r| r.seq % 2 == 0).unwrap();
        (seqs_of(&p.records), p.more)
    };
    assert_eq!(even(3), (vec![8, 6, 4], true));
    assert_eq!(even(4), (vec![8, 6, 4, 2], false));
    assert_eq!(even(10), (vec![8, 6, 4, 2], false));
    let none = read_page(dir.path(), None, PageLimit::records(5), |_| false).unwrap();
    assert!(none.records.is_empty() && !none.more);
    assert_eq!(none.encoded_bytes, 0);

    // Lines that are not records are skipped and counted.
    let mut bytes = fs::read(seg(dir.path(), 5)).unwrap();
    bytes.extend_from_slice(b"garbage\npartial");
    fs::write(seg(dir.path(), 5), &bytes).unwrap();
    let p = read_page(dir.path(), None, PageLimit::records(100), |_| true).unwrap();
    assert_eq!(seqs_of(&p.records), vec![9, 8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(p.skipped_lines, 2);
}

/// The size of `records` as the body of a compact JSON array.
fn array_body_len(records: &[JournalRecord]) -> usize {
    serde_json::to_string(records).unwrap().len() - 2
}

#[test]
fn read_page_is_cut_by_encoded_size_as_well_as_by_count() {
    let dir = TestDir::new("read_page_bytes");
    let records = write_observations(dir.path(), two_per_segment(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    // Observations 1..=9 all encode to the same length.
    let one = obs_line_len() as usize - 1;
    assert!(records.iter().all(|r| serde_json::to_string(r).unwrap().len() == one));

    let page = |before: Option<u64>, max_records: usize, bytes: usize| {
        let p = read_page(dir.path(), before, PageLimit::new(max_records, bytes), |_| true).unwrap();
        assert_eq!(p.encoded_bytes, if p.records.is_empty() { 0 } else { array_body_len(&p.records) });
        (seqs_of(&p.records), p.more, p.encoded_bytes)
    };
    // n records joined by commas take n * one + (n - 1) bytes.
    let size = |n: usize| n * one + (n - 1);

    // The byte limit alone decides, exactly at the boundary.
    assert_eq!(page(None, 100, size(3)), (vec![9, 8, 7], true, size(3)));
    assert_eq!(page(None, 100, size(3) - 1), (vec![9, 8], true, size(2)));
    assert_eq!(page(None, 100, size(3) + one), (vec![9, 8, 7], true, size(3)), "one byte short of a fourth record");
    assert_eq!(page(None, 100, size(4)), (vec![9, 8, 7, 6], true, size(4)));
    assert_eq!(page(None, 100, size(9)), (vec![9, 8, 7, 6, 5, 4, 3, 2, 1], false, size(9)));
    assert_eq!(page(None, 100, usize::MAX), (vec![9, 8, 7, 6, 5, 4, 3, 2, 1], false, size(9)));
    // Whichever limit is reached first ends the page.
    assert_eq!(page(None, 2, size(5)), (vec![9, 8], true, size(2)));
    assert_eq!(page(None, 5, size(2)), (vec![9, 8], true, size(2)));
    // The cut may fall inside a segment (7 and 8 share one) or between two.
    assert_eq!(page(Some(9), 100, size(1)), (vec![8], true, size(1)));
    assert_eq!(page(Some(9), 100, size(2)), (vec![8, 7], true, size(2)));
    assert_eq!(page(Some(3), 100, size(2)), (vec![2, 1], false, size(2)), "an exact fit at the oldest record");
    assert_eq!(page(Some(3), 100, size(2) - 1), (vec![2], true, size(1)));

    // A page is never empty because of the byte limit: the newest matching
    // record is returned alone, and its size is reported.
    for bytes in [0, 1, one - 1] {
        assert_eq!(page(None, 100, bytes), (vec![9], true, one), "byte limit {bytes}");
        assert_eq!(page(Some(2), 100, bytes), (vec![1], false, one), "byte limit {bytes}");
    }
    // The record limit of 0 still reads nothing.
    assert_eq!(page(None, 0, usize::MAX), (vec![], true, 0));

    // Paging by the documented cursor under a byte limit visits every record
    // exactly once, whatever the limit.
    for bytes in [0, one, size(2), size(2) + 7, size(4), size(9)] {
        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let p = read_page(dir.path(), before, PageLimit::new(100, bytes), |_| true).unwrap();
            assert!(p.encoded_bytes <= bytes.max(one));
            seen.extend(seqs_of(&p.records));
            before = p.records.last().map(|r| r.seq).or(before);
            if !p.more {
                break;
            }
            assert!(!p.records.is_empty(), "a page that reports more is never empty here");
        }
        assert_eq!(seen, vec![9, 8, 7, 6, 5, 4, 3, 2, 1], "byte limit {bytes}");
    }

    // With a filter only matching records count towards the size.
    let p = read_page(dir.path(), None, PageLimit::new(100, size(2)), |r| r.seq % 2 == 0).unwrap();
    assert_eq!((seqs_of(&p.records), p.more), (vec![8, 6], true));
    let p = read_page(dir.path(), None, PageLimit::new(100, size(4)), |r| r.seq % 2 == 0).unwrap();
    assert_eq!((seqs_of(&p.records), p.more), (vec![8, 6, 4, 2], false));
}

#[test]
fn a_page_for_an_events_reply_always_fits_one_frame() {
    assert_eq!(PageLimit::for_events_reply(50), PageLimit::new(50, MAX_FRAME_BYTES - EVENTS_REPLY_ENVELOPE_BYTES));
    assert_eq!(PageLimit::for_events_reply(u32::MAX).records, MAX_EVENTS_PER_REPLY as usize);
    assert_eq!(PageLimit::for_events_reply(0).records, 0);
    assert!(PageLimit::for_events_reply(1).encoded_bytes >= MIN_GUARANTEED_PAGE_BYTES);

    // The envelope constant covers the longest possible envelope.
    let envelope =
        serde_json::to_string(&ServerMessage::Events { request: u64::MAX, records: Vec::new(), more: false }).unwrap();
    assert_eq!(envelope, r#"{"type":"events","request":18446744073709551615,"records":[],"more":false}"#);
    assert!(envelope.len() <= EVENTS_REPLY_ENVELOPE_BYTES);

    // 24 records of about 100 KiB each: far more than one frame holds.
    let dir = TestDir::new("read_page_frame");
    let mut c = cfg();
    c.sync_every_records = u32::MAX;
    c.sync_every_ms = u64::MAX;
    c.max_segment_bytes = 700 * 1024;
    let big = |n: u32| RecordBody::ServiceStop { reason: format!("{n:03}{}", "x".repeat(100 * 1024)) };
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    for n in 1..=24u32 {
        w.append(big(n), ts(u64::from(n)), 1).unwrap();
    }
    drop(w);
    assert!(segment_seqs(dir.path()).len() >= 3, "the cut must be able to fall inside and between segments");

    // Counting records alone would not fit ...
    let unbounded = read_page(dir.path(), None, PageLimit::records(MAX_EVENTS_PER_REPLY as usize), |_| true).unwrap();
    assert_eq!(unbounded.records.len(), 24);
    assert!(unbounded.encoded_bytes > MAX_FRAME_BYTES);

    // ... the reply limit does, page after page, without losing a record.
    let mut seen = Vec::new();
    let mut before = None;
    let mut pages = 0;
    loop {
        let p = read_page(dir.path(), before, PageLimit::for_events_reply(MAX_EVENTS_PER_REPLY), |_| true).unwrap();
        pages += 1;
        assert!(!p.records.is_empty());
        seen.extend(seqs_of(&p.records));
        before = p.records.last().map(|r| r.seq);
        let more = p.more;
        let reply = serde_json::to_vec(&ServerMessage::Events { request: u64::MAX, records: p.records, more }).unwrap();
        assert!(reply.len() <= MAX_FRAME_BYTES, "a reply of {} bytes does not fit a frame", reply.len());
        assert!(reply.len() <= p.encoded_bytes + EVENTS_REPLY_ENVELOPE_BYTES);
        if !more {
            break;
        }
    }
    assert_eq!(seen, (1..=24u64).rev().collect::<Vec<_>>());
    assert_eq!(pages, 3, "ten records of 100 KiB fit one frame of 1 MiB");
}

#[test]
fn read_page_on_empty_and_missing_directories() {
    let dir = TestDir::new("read_page_empty");
    let p = read_page(dir.path(), None, PageLimit::records(10), |_| true).unwrap();
    assert!(p.records.is_empty() && !p.more);
    assert!(!read_page(dir.path(), None, PageLimit::records(0), |_| true).unwrap().more);
    let missing = dir.path().join("missing");
    assert!(matches!(read_page(&missing, None, PageLimit::records(10), |_| true), Err(JournalError::Io { .. })));
    assert!(matches!(verify_dir(&missing, None), Err(JournalError::Io { .. })));
    assert!(matches!(prune(&missing, 0), Err(JournalError::Io { .. })));
}

#[test]
fn page_size_is_clamped() {
    let dir = TestDir::new("read_page_clamp");
    let mut c = cfg();
    c.sync_every_records = u32::MAX;
    c.sync_every_ms = u64::MAX;
    let total = MAX_PAGE_LIMIT as u32 + 5;
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    for i in 1..=total {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    drop(w);
    let p = read_page(dir.path(), None, PageLimit::records(usize::MAX), |_| true).unwrap();
    assert_eq!(p.records.len(), MAX_PAGE_LIMIT);
    assert!(p.more);
    assert_eq!(p.records[0].seq, u64::from(total));
    assert_eq!(p.records[MAX_PAGE_LIMIT - 1].seq, 6);
}

// -------------------------------------------------------------- retention

#[test]
fn prune_removes_oldest_segments_and_the_rest_still_verifies() {
    let dir = TestDir::new("prune");
    let c = two_per_segment();
    let records = write_observations(dir.path(), c.clone(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    let size = |first: u64| fs::metadata(seg(dir.path(), first)).unwrap().len();
    let total: u64 = [1, 3, 5, 7, 9].iter().map(|&s| size(s)).sum();

    // Within budget: nothing happens.
    let r = prune(dir.path(), total).unwrap();
    assert_eq!((r.deleted_segments, r.deleted_bytes, r.remaining_segments, r.remaining_bytes), (0, 0, 5, total));
    assert_eq!(r.anchor, None);
    assert!(!dir.path().join(PRUNE_ANCHOR_FILE).exists());

    // Budget for the two newest segments: the three oldest go.
    let keep = size(7) + size(9);
    let r = prune(dir.path(), keep).unwrap();
    assert_eq!((r.deleted_segments, r.remaining_segments, r.remaining_bytes), (3, 2, keep));
    assert_eq!(r.deleted_bytes, total - keep);
    let prune_anchor = Anchor { seq: 6, hash: records[5].hash.clone(), utc_ms: ts(6).utc_ms };
    assert_eq!(r.anchor, Some(prune_anchor.clone()));
    assert_eq!(read_anchor(dir.path().join(PRUNE_ANCHOR_FILE)).unwrap(), prune_anchor);
    assert_eq!(segment_seqs(dir.path()), vec![7, 9]);

    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert!(v.pruned_prefix);
    assert!(v.anomalies.is_empty());
    assert_eq!((v.records, v.first_seq, v.last_seq), (3, Some(7), 9));

    // Anchors relative to the retained part.
    let anchor = |seq: u64, hash: &str| Anchor { seq, hash: hash.to_string(), utc_ms: 0 };
    let status = |a: &Anchor| verify_dir(dir.path(), Some(a)).unwrap().anchor;
    assert_eq!(
        status(&anchor(2, &records[1].hash)),
        AnchorStatus::BeforeRetained { anchor_seq: 2, first_seq: 7 },
        "an anchor to a removed record can no longer be checked"
    );
    assert_eq!(status(&anchor(6, &records[5].hash)), AnchorStatus::Matches, "the prune point itself can");
    assert_eq!(status(&anchor(6, &records[4].hash)), AnchorStatus::Diverged { anchor_seq: 6 });
    assert_eq!(status(&anchor(8, &records[7].hash)), AnchorStatus::Matches);
    assert_eq!(status(&anchor(12, &records[7].hash)), AnchorStatus::TailTruncated { anchor_seq: 12, last_seq: 9 });

    // The writer continues the pruned journal.
    let (mut w, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(report.pruned_prefix);
    assert_eq!((report.first_seq, report.last_seq, report.next_seq), (Some(7), 9, Some(10)));
    assert_eq!(w.append(obs(10), ts(10), 1).unwrap().seq, 10);

    // Even with a zero budget, and with the writer open, the newest segment stays.
    let r = prune(dir.path(), 0).unwrap();
    assert_eq!((r.deleted_segments, r.remaining_segments), (1, 1));
    assert_eq!(r.anchor.as_ref().map(|a| a.seq), Some(8));
    assert_eq!(segment_seqs(dir.path()), vec![9]);
    assert_eq!(w.append(obs(11), ts(11), 1).unwrap().seq, 11);
    drop(w);

    let r = prune(dir.path(), u64::MAX).unwrap();
    assert_eq!(r.deleted_segments, 0);
    assert_eq!(
        r.anchor.as_ref().map(|a| a.seq),
        Some(8),
        "the anchor in force is reported even when nothing was removed"
    );

    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert!(v.pruned_prefix);
    assert_eq!((v.first_seq, v.last_seq), (Some(9), 11));
}

#[test]
fn prune_reports_the_removed_numbers_and_the_first_kept_record() {
    let dir = TestDir::new("prune_report");
    let records = write_observations(dir.path(), two_per_segment(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);
    let size = |first: u64| fs::metadata(seg(dir.path(), first)).unwrap().len();

    let r = prune(dir.path(), u64::MAX).unwrap();
    assert_eq!((r.removed_seqs, r.first_kept), (None, None), "nothing removed, nothing to report");

    let r = prune(dir.path(), size(5) + size(7) + size(9)).unwrap();
    assert_eq!(r.removed_seqs, Some((1, 4)), "whole segments, by their names");
    let first_kept = r.first_kept.clone().expect("the first kept record");
    assert_eq!((first_kept.seq, first_kept.hash.as_str()), (5, records[4].hash.as_str()));
    assert_eq!(records[4].prev, r.anchor.expect("an anchor").hash, "the first kept record names the anchor");

    // A protected record keeps its segment and every later one.
    let r = crate::store::prune_protecting(dir.path(), 0, Some(6)).unwrap();
    assert_eq!((r.deleted_segments, r.removed_seqs, r.first_kept), (0, None, None));
    assert_eq!(segment_seqs(dir.path()), vec![5, 7, 9]);
    let r = crate::store::prune_protecting(dir.path(), 0, Some(7)).unwrap();
    assert_eq!((r.deleted_segments, r.removed_seqs), (1, Some((5, 6))));
    assert_eq!(r.first_kept.map(|a| a.seq), Some(7));
    assert_eq!(segment_seqs(dir.path()), vec![7, 9]);
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact() && v.pruned_prefix, "{:?}", v.breaks);
    assert_eq!(v.first_seq, Some(7));
}

#[cfg(windows)]
#[test]
fn a_prune_stopped_after_a_removal_reports_what_it_removed() {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_SHARE_READ` only: the file cannot be deleted while held.
    const SHARE_READ: u32 = 1;
    let dir = TestDir::new("prune_stopped");
    write_observations(dir.path(), two_per_segment(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);

    // Another program holds the second segment open without delete sharing.
    let held = fs::OpenOptions::new().read(true).share_mode(SHARE_READ).open(seg(dir.path(), 3)).unwrap();
    let r = prune(dir.path(), 0).expect("a removal happened: the report says so");
    assert_eq!((r.deleted_segments, r.removed_seqs), (1, Some((1, 2))));
    assert!(r.stopped_by.as_deref().is_some_and(|why| !why.is_empty()), "{r:?}");
    // The anchor was moved before the failed deletion: a leftover the anchor covers.
    assert_eq!(r.anchor.as_ref().map(|a| a.seq), Some(4));
    assert_eq!(r.first_kept.as_ref().map(|a| a.seq), Some(3));
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert_eq!(segment_seqs(dir.path()), vec![3, 5, 7, 9]);

    // The first segment held: nothing removed, an error.
    let r = prune(dir.path(), 0);
    assert!(matches!(r, Err(JournalError::Io { .. })), "{r:?}");
    drop(held);
    let r = prune(dir.path(), 0).unwrap();
    assert_eq!((r.removed_seqs, r.stopped_by), (Some((3, 8)), None));
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact() && v.pruned_prefix, "{:?}", v.breaks);
}

#[test]
fn the_writer_prunes_whole_old_segments_but_never_the_newest_checkpoint() {
    let dir = TestDir::new("prune_writer");
    let (mut w, report) = JournalWriter::open(dir.path(), two_per_segment()).unwrap();
    assert_eq!((report.records, w.last_checkpoint_seq()), (0, None));
    for i in 1..=4 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    let checkpoint = w.checkpoint(ts(5), 1).unwrap();
    assert_eq!((checkpoint.record.seq, w.last_checkpoint_seq()), (5, Some(5)));
    for i in 6..=9 {
        w.append(obs(i as u32), ts(i), 1).unwrap();
    }
    let segments = segment_seqs(dir.path());
    assert_eq!(segments.first(), Some(&1));
    assert!(segments.len() >= 4, "{segments:?}");

    // Over any budget: everything before the checkpoint's segment goes, the
    // checkpoint's segment and the later ones stay.
    let holder = *segments.iter().filter(|&&first| first <= 5).max().unwrap();
    let r = w.prune(0).unwrap();
    assert_eq!(r.removed_seqs, Some((1, holder - 1)));
    assert_eq!(segment_seqs(dir.path()).first(), Some(&holder));
    let first_kept = r.first_kept.clone().expect("the first kept record");
    assert_eq!(first_kept.seq, holder);
    let prune_anchor = r.anchor.clone().expect("a prune anchor");
    assert_eq!(prune_anchor.seq, holder - 1);

    // The journal still verifies from the first kept record, and the local
    // anchor (the newest checkpoint) is still checkable.
    let local = read_anchor(w.anchor_path()).unwrap();
    assert_eq!(local.seq, 5);
    let v = verify_dir(dir.path(), Some(&local)).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert!(v.pruned_prefix);
    assert_eq!(v.first_seq, Some(holder));
    assert_eq!(v.anchor, AnchorStatus::Matches);
    let kept = read_page(dir.path(), None, PageLimit::records(100), |_| true).unwrap();
    let first = kept.records.last().expect("records remain");
    assert_eq!((first.seq, &first.hash, &first.prev), (holder, &first_kept.hash, &prune_anchor.hash));

    // Pruning again changes nothing while the checkpoint stays the newest.
    let r = w.prune(0).unwrap();
    assert_eq!((r.deleted_segments, r.removed_seqs), (0, None));

    // A newer checkpoint frees the older segments; the writer goes on.
    w.checkpoint(ts(10), 1).unwrap();
    assert_eq!(w.last_checkpoint_seq(), Some(10));
    let r = w.prune(0).unwrap();
    assert!(r.deleted_segments >= 1);
    assert_eq!(w.append(obs(11), ts(11), 1).unwrap().seq, 11);
    drop(w);

    // A writer opened later finds the newest checkpoint in the journal.
    let (w, report) = JournalWriter::open(dir.path(), two_per_segment()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(w.last_checkpoint_seq(), Some(10));
}

#[test]
fn a_failed_writer_does_not_prune() {
    let dir = TestDir::new("prune_failed_writer");
    let (mut w, faults) = open_faulty(dir.path(), two_per_segment());
    for i in 1..=6 {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    faults.fail_writes.store(true, Ordering::SeqCst);
    assert!(w.append(obs(7), ts(7), 1).is_err());
    assert_eq!(w.state(), WriterState::Failed);
    let before = segment_seqs(dir.path());
    assert!(matches!(w.prune(0), Err(JournalError::WriterFailed { .. })), "the removal could not be journaled");
    assert_eq!(segment_seqs(dir.path()), before);
}

#[test]
fn interrupted_prune_is_tolerated_and_finished_by_the_next_prune() {
    let dir = TestDir::new("prune_interrupted");
    let records = write_observations(dir.path(), two_per_segment(), 8);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7]);
    let anchor_path = dir.path().join(PRUNE_ANCHOR_FILE);
    let anchor_at = |n: usize| Anchor { seq: records[n - 1].seq, hash: records[n - 1].hash.clone(), utc_ms: 0 };

    // The anchor for segment 1 was written, the file was not deleted yet.
    write_anchor(&anchor_path, &anchor_at(2)).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert!(!v.pruned_prefix, "the beginning is in fact still there");
    assert_eq!(
        v.anomalies,
        vec![AnomalyAt {
            segment: segment_file_name(1),
            line: 1,
            kind: AnomalyKind::PruneLeftover { anchor_seq: 2, first_seq: 1 }
        }]
    );

    // The anchor covers segments 1 and 3; only segment 1 was deleted.
    write_anchor(&anchor_path, &anchor_at(4)).unwrap();
    fs::remove_file(seg(dir.path(), 1)).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact(), "{:?}", v.breaks);
    assert!(v.pruned_prefix);
    assert_eq!(v.anomalies.len(), 1);
    assert_eq!(v.anomalies[0].kind, AnomalyKind::PruneLeftover { anchor_seq: 4, first_seq: 3 });
    let (w, report) = JournalWriter::open(dir.path(), two_per_segment()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    drop(w);

    // A leftover that contradicts the anchor is a break.
    write_anchor(&anchor_path, &Anchor { hash: "ab".repeat(32), ..anchor_at(4) }).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(
        v.breaks,
        vec![BreakAt {
            segment: segment_file_name(3),
            line: 2,
            seq: Some(4),
            kind: BreakKind::PruneAnchorMismatch { anchor_seq: 4 }
        }]
    );

    // The next prune removes the leftover and never moves the anchor back.
    write_anchor(&anchor_path, &anchor_at(4)).unwrap();
    let keep = fs::metadata(seg(dir.path(), 5)).unwrap().len() + fs::metadata(seg(dir.path(), 7)).unwrap().len();
    let r = prune(dir.path(), keep).unwrap();
    assert_eq!(r.deleted_segments, 1);
    assert_eq!(r.anchor, Some(anchor_at(4)));
    assert_eq!(segment_seqs(dir.path()), vec![5, 7]);
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact() && v.pruned_prefix && v.anomalies.is_empty());
}

#[test]
fn unusable_prune_anchor_is_a_break() {
    let dir = TestDir::new("prune_anchor_garbage");
    let c = two_per_segment();
    write_observations(dir.path(), c.clone(), 6);
    prune(dir.path(), 0).unwrap();
    assert_eq!(segment_seqs(dir.path()), vec![5]);
    fs::write(dir.path().join(PRUNE_ANCHOR_FILE), b"garbage").unwrap();

    let expected =
        BreakAt { segment: PRUNE_ANCHOR_FILE.to_string(), line: 0, seq: None, kind: BreakKind::PruneAnchorUnreadable };
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![expected.clone()]);
    assert!(v.pruned_prefix);
    assert_eq!(v.last_seq, 6, "the retained records are still checked among themselves");

    let (mut w, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(broken(&report), (&[expected][..], 1));
    assert_eq!(w.append(obs(7), ts(7), 1).unwrap().seq, 7);
}

#[test]
fn records_missing_after_the_prune_anchor_are_a_gap() {
    let dir = TestDir::new("prune_gap");
    write_observations(dir.path(), two_per_segment(), 8);
    let keep = fs::metadata(seg(dir.path(), 5)).unwrap().len() * 3;
    prune(dir.path(), keep).unwrap();
    assert_eq!(segment_seqs(dir.path()), vec![3, 5, 7]);
    // Somebody removes one more segment without telling the anchor.
    fs::remove_file(seg(dir.path(), 3)).unwrap();
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![chain_break(5, 1, 5, ChainBreak::SeqGap { expected: 3, found: 5 })]);
    assert!(v.pruned_prefix);
}

// -------------------------------------------------- durability and faults

#[test]
fn durability_policy_for_observations_and_urgent_records() {
    let dir = TestDir::new("durability");
    let mut c = cfg();
    c.sync_every_records = 3;
    c.sync_every_ms = 1_000;
    let (mut w, faults) = open_faulty(dir.path(), c);

    // Count rule: the third unsynced observation triggers the sync.
    w.append(obs(1), at_ms(0), 1).unwrap();
    w.append(obs(2), at_ms(10), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (0, 2));
    w.append(obs(3), at_ms(20), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (1, 0));

    // Time rule: the oldest unsynced record is 1000 ms old.
    w.append(obs(4), at_ms(100), 1).unwrap();
    assert_eq!(faults.syncs(), 1);
    w.append(obs(5), at_ms(1_100), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (2, 0));

    // 999 ms is not yet due; a timer finishes the job without an append.
    w.append(obs(6), at_ms(2_000), 1).unwrap();
    w.append(obs(7), at_ms(2_999), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (2, 2));
    assert!(!w.sync_if_due(at_ms(2_999)).unwrap());
    assert_eq!(faults.syncs(), 2);
    assert!(w.sync_if_due(at_ms(3_000)).unwrap());
    assert_eq!((faults.syncs(), w.unsynced_records()), (3, 0));
    assert!(!w.sync_if_due(at_ms(99_000)).unwrap(), "nothing outstanding");
    assert_eq!(faults.syncs(), 3);

    // Policy changes and start/stop markers are synced before append returns.
    for (i, body) in [policy(), start(), stop()].into_iter().enumerate() {
        let before = faults.syncs();
        w.append(body, at_ms(4_000 + i as u64), 1).unwrap();
        assert_eq!((faults.syncs(), w.unsynced_records()), (before + 1, 0), "urgent body {i}");
    }

    // An urgent record also covers observations waiting before it.
    let before = faults.syncs();
    w.append(obs(8), at_ms(5_000), 1).unwrap();
    assert_eq!(w.unsynced_records(), 1);
    w.append(policy(), at_ms(5_001), 1).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (before + 1, 0));

    // Explicit sync, and no redundant sync when nothing is outstanding.
    w.append(obs(9), at_ms(6_000), 1).unwrap();
    let before = faults.syncs();
    w.sync().unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (before + 1, 0));
    w.sync().unwrap();
    assert_eq!(faults.syncs(), before + 1);

    // Checkpoint records are urgent as well.
    let before = faults.syncs();
    w.checkpoint(at_ms(7_000), 1).unwrap();
    assert_eq!(faults.syncs(), before + 1);

    // Exporting an anchor makes the anchored record durable first.
    w.append(obs(10), at_ms(8_000), 1).unwrap();
    let before = faults.syncs();
    w.export_checkpoint(dir.path().join("exported.json")).unwrap();
    assert_eq!((faults.syncs(), w.unsynced_records()), (before + 1, 0));
}

#[test]
fn zero_intervals_mean_sync_every_record() {
    for (name, records, ms) in
        [("sync_zero_count", 0, 1_000_000), ("sync_one_count", 1, 1_000_000), ("sync_zero_ms", 1_000, 0)]
    {
        let dir = TestDir::new(name);
        let mut c = cfg();
        c.sync_every_records = records;
        c.sync_every_ms = ms;
        let (mut w, faults) = open_faulty(dir.path(), c);
        for i in 1..=3u32 {
            w.append(obs(i), ts(u64::from(i)), 1).unwrap();
            assert_eq!((faults.syncs(), w.unsynced_records()), (i as usize, 0), "{name}");
        }
    }
}

#[test]
fn dropping_the_writer_syncs_outstanding_records() {
    let dir = TestDir::new("drop_syncs");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    w.append(obs(1), ts(1), 1).unwrap();
    assert_eq!(faults.syncs(), 0);
    drop(w);
    assert_eq!(faults.syncs(), 1);
}

#[test]
fn write_failure_puts_the_writer_into_the_failed_state() {
    let dir = TestDir::new("write_failure");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    w.append(obs(1), ts(1), 1).unwrap();
    let second = w.append(obs(2), ts(2), 1).unwrap();

    faults.fail_writes.store(true, Ordering::SeqCst);
    let err = w.append(obs(3), ts(3), 1).unwrap_err();
    assert!(matches!(err, JournalError::Io { op: "write segment", .. }), "{err:?}");
    assert_eq!(w.state(), WriterState::Failed);
    assert!(w.failure().unwrap().contains("disk full"), "{:?}", w.failure());
    // The chain did not advance: no success is claimed for the lost record.
    assert_eq!(w.head().seq, 2);
    assert_eq!(w.head().hash, second.hash);
    assert_eq!(w.next_seq(), Some(3));

    // Fail fast from now on, without touching the disk, even if it recovered.
    faults.fail_writes.store(false, Ordering::SeqCst);
    let (writes, syncs) = (faults.writes(), faults.syncs());
    let failed = |r: Result<(), JournalError>| match r {
        Err(JournalError::WriterFailed { cause }) => assert!(cause.contains("disk full"), "{cause}"),
        other => panic!("expected WriterFailed, got {other:?}"),
    };
    failed(w.append(obs(3), ts(3), 1).map(|_| ()));
    failed(w.append(stop(), ts(3), 1).map(|_| ()));
    failed(w.checkpoint(ts(3), 1).map(|_| ()));
    failed(w.sync());
    failed(w.sync_if_due(ts(1_000)).map(|_| ()));
    failed(w.export_checkpoint(dir.path().join("exported.json")).map(|_| ()));
    assert!(!dir.path().join("exported.json").exists());
    assert_eq!((faults.writes(), faults.syncs()), (writes, syncs));
    assert!(matches!(w.close(ts(4), 1), Err(JournalError::WriterFailed { .. })));
    assert_eq!(faults.syncs(), syncs, "a failed writer does not sync on drop either");

    // Reopening recovers; the failed record left nothing behind.
    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert!(!report.torn_tail);
    assert_eq!(report.records, 2);
    assert_eq!(w.append(obs(3), ts(3), 1).unwrap().seq, 3);
}

#[test]
fn partial_write_is_recovered_as_a_torn_tail() {
    let dir = TestDir::new("partial_write");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    w.append(obs(1), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    faults.partial_bytes.store(40, Ordering::SeqCst);
    faults.fail_writes.store(true, Ordering::SeqCst);
    assert!(matches!(w.append(obs(3), ts(3), 1), Err(JournalError::Io { .. })));
    assert_eq!(w.state(), WriterState::Failed);
    assert_eq!(w.next_seq(), Some(3));
    drop(w);

    let (mut w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert!(report.torn_tail);
    assert_eq!(report.torn_bytes, 40);
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!((report.records, report.next_seq), (2, Some(3)));
    assert_eq!(w.append(obs(3), ts(3), 1).unwrap().seq, 3);
    drop(w);
    let v = verify_dir(dir.path(), None).unwrap();
    assert!(v.chain_intact() && !v.torn_tail);
    assert_eq!(v.records, 3);
}

#[test]
fn sync_failure_puts_the_writer_into_the_failed_state() {
    let dir = TestDir::new("sync_failure");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    w.append(obs(1), ts(1), 1).unwrap();
    faults.fail_syncs.store(true, Ordering::SeqCst);
    let err = w.append(policy(), ts(2), 1).unwrap_err();
    assert!(matches!(err, JournalError::Io { op: "sync segment", .. }), "{err:?}");
    assert_eq!(w.state(), WriterState::Failed);
    assert!(matches!(w.append(obs(3), ts(3), 1), Err(JournalError::WriterFailed { .. })));
    drop(w);

    // The line had reached the file before the sync failed. `Err` means
    // "do not count on it", not "it is certainly absent".
    let (_w, report) = JournalWriter::open(dir.path(), cfg()).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.records, 2);

    // The explicit sync fails the writer in the same way.
    let dir = TestDir::new("sync_failure_explicit");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    w.append(obs(1), ts(1), 1).unwrap();
    faults.fail_syncs.store(true, Ordering::SeqCst);
    assert!(matches!(w.sync(), Err(JournalError::Io { op: "sync segment", .. })));
    assert_eq!(w.state(), WriterState::Failed);
}

#[test]
fn a_quiet_period_timer_reports_a_failed_sync_without_another_append() {
    let dir = TestDir::new("timer_sync_failure");
    let mut config = cfg();
    config.sync_every_records = u32::MAX;
    config.sync_every_ms = 100;
    let (mut writer, faults) = open_faulty(dir.path(), config);
    writer.append(obs(1), at_ms(0), 1).unwrap();
    faults.fail_syncs.store(true, Ordering::SeqCst);
    assert!(!writer.sync_if_due(at_ms(99)).unwrap());
    assert!(matches!(writer.sync_if_due(at_ms(100)), Err(JournalError::Io { op: "sync segment", .. })));
    assert_eq!(writer.state(), WriterState::Failed);
    assert!(matches!(writer.sync_if_due(at_ms(101)), Err(JournalError::WriterFailed { .. })));
}

#[test]
fn failure_to_create_a_segment_fails_the_writer() {
    let dir = TestDir::new("create_failure");
    let (mut w, faults) = open_faulty(dir.path(), cfg());
    faults.fail_creates.store(true, Ordering::SeqCst);
    let err = w.append(obs(1), ts(1), 1).unwrap_err();
    assert!(matches!(err, JournalError::Io { op: "create segment", .. }), "{err:?}");
    assert_eq!(w.state(), WriterState::Failed);
    assert_eq!(w.next_seq(), Some(1));
    assert_eq!(faults.writes(), 0);
}

#[test]
fn segment_path_blocked_by_a_directory_fails_the_writer() {
    // The same failure on the real file system, without injection: the name
    // the next segment needs is taken by a directory.
    let dir = TestDir::new("segment_blocked");
    let c = two_per_segment();
    let (mut w, _) = JournalWriter::open(dir.path(), c.clone()).unwrap();
    w.append(obs(1), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    fs::create_dir(seg(dir.path(), 3)).unwrap();

    let err = w.append(obs(3), ts(3), 1).unwrap_err();
    assert!(matches!(err, JournalError::Io { op: "create segment", .. }), "{err:?}");
    assert_eq!(w.state(), WriterState::Failed);
    assert!(matches!(w.append(obs(3), ts(3), 1), Err(JournalError::WriterFailed { .. })));
    drop(w);

    fs::remove_dir(seg(dir.path(), 3)).unwrap();
    let (mut w, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(report.integrity, Integrity::Verified);
    assert_eq!(report.records, 2);
    assert_eq!(w.append(obs(3), ts(3), 1).unwrap().seq, 3);
}

#[test]
fn existing_non_empty_file_is_never_adopted_as_a_new_segment() {
    let dir = TestDir::new("segment_exists");
    let mut real = RealIo;
    let path = dir.path().join(segment_file_name(5));

    // An empty leftover is reused.
    fs::write(&path, b"").unwrap();
    let Ok(mut file) = real.create(&path) else { panic!("an empty file must be reusable") };
    file.write_all(b"line\n").unwrap();
    drop(file);

    // A file with content is refused, and left alone.
    let Err(err) = real.create(&path) else { panic!("a non-empty file must be refused") };
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"line\n");
}

// ------------------------------------------------------------ checkpoints

#[test]
fn periodic_checkpoints_and_the_local_anchor() {
    let dir = TestDir::new("periodic_checkpoint");
    let mut c = cfg();
    c.checkpoint_every_records = 3;
    let (mut w, _) = JournalWriter::open(dir.path(), c.clone()).unwrap();

    w.append(obs(1), ts(1), 4).unwrap();
    assert!(w.take_auto_checkpoint().is_none());
    w.append(obs(2), ts(2), 4).unwrap();
    let third = w.append(obs(3), ts(3), 4).unwrap();
    assert_eq!(third.seq, 3, "append returns the caller's record, not the checkpoint");
    let checkpoint = w.take_auto_checkpoint().expect("checkpoint after the third record");
    assert_eq!(checkpoint.seq, 4);
    assert_eq!(checkpoint.prev, third.hash);
    assert_eq!(checkpoint.body, RecordBody::Checkpoint { records: 3, head: third.hash.clone() });
    assert_eq!((checkpoint.at, checkpoint.policy_version), (ts(3), 4));
    assert!(w.take_auto_checkpoint().is_none(), "the slot is emptied by taking");
    assert_eq!(w.head().seq, 4);
    assert_eq!(
        read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap(),
        Anchor { seq: 4, hash: checkpoint.hash.clone(), utc_ms: ts(3).utc_ms }
    );
    assert!(w.anchor_file_error().is_none());

    // Checkpoint records do not count towards the next checkpoint.
    w.append(obs(5), ts(5), 4).unwrap();
    w.append(obs(6), ts(6), 4).unwrap();
    assert!(w.take_auto_checkpoint().is_none());
    let seventh = w.append(obs(7), ts(7), 4).unwrap();
    assert_eq!(seventh.seq, 7);
    // Not taken: the next append clears the slot.
    let ninth = w.append(obs(9), ts(9), 4).unwrap();
    assert_eq!(ninth.seq, 9, "sequence number 8 went to the checkpoint record");
    assert!(w.take_auto_checkpoint().is_none());
    assert_eq!(read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap().seq, 8);
    drop(w);

    // The count since the last checkpoint survives a restart: one so far.
    let (mut w, report) = JournalWriter::open(dir.path(), c).unwrap();
    assert_eq!(report.local_anchor, AnchorStatus::Matches);
    assert_eq!(report.integrity, Integrity::Verified);
    w.append(obs(10), ts(10), 4).unwrap();
    assert!(w.take_auto_checkpoint().is_none());
    let eleventh = w.append(obs(11), ts(11), 4).unwrap();
    let checkpoint = w.take_auto_checkpoint().expect("third record since the last checkpoint");
    assert_eq!(checkpoint.seq, 12);
    assert_eq!(checkpoint.body, RecordBody::Checkpoint { records: 11, head: eleventh.hash });
    drop(w);
    assert!(verify_dir(dir.path(), None).unwrap().chain_intact());
}

#[test]
fn unwritable_checkpoint_file_does_not_fail_the_journal() {
    let dir = TestDir::new("checkpoint_file_blocked");
    let mut c = cfg();
    c.checkpoint_every_records = 2;
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    // Something the rename cannot replace sits where checkpoint.json goes.
    fs::create_dir(dir.path().join(CHECKPOINT_FILE)).unwrap();

    w.append(obs(1), ts(1), 1).unwrap();
    w.append(obs(2), ts(2), 1).unwrap();
    assert!(w.take_auto_checkpoint().is_some(), "the checkpoint record itself is in the chain");
    assert!(w.anchor_file_error().is_some());
    assert_eq!(w.state(), WriterState::Active);

    // The explicit call writes the record and reports the file problem
    // beside it; the journal goes on.
    let written = w.checkpoint(ts(3), 1).unwrap();
    assert_eq!(written.record.seq, 4);
    assert_eq!(written.anchor, w.head_anchor(), "the anchor is still available from the writer");
    let err = written.anchor_file_error.expect("the anchor file could not be written");
    assert!(matches!(err, JournalError::Io { .. }), "{err:?}");
    assert!(w.anchor_file_error().is_some());
    assert_eq!(w.state(), WriterState::Active);
    assert_eq!(w.append(obs(5), ts(5), 1).unwrap().seq, 5);

    // Once the obstacle is gone the next checkpoint writes the file.
    fs::remove_dir(dir.path().join(CHECKPOINT_FILE)).unwrap();
    let written = w.checkpoint(ts(6), 1).unwrap();
    assert!(written.anchor_file_error.is_none());
    assert!(w.anchor_file_error().is_none());
    let anchor = written.anchor;
    assert_eq!(read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap(), anchor);
    drop(w);
    assert!(verify_dir(dir.path(), Some(&anchor)).unwrap().anchored());
}

#[test]
fn checkpoint_returns_the_record_it_wrote() {
    let dir = TestDir::new("checkpoint_returns");
    let (mut w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    w.append(start(), ts(1), 3).unwrap();
    let second = w.append(obs(2), ts(2), 3).unwrap();
    let written = w.checkpoint(ts(3), 7).unwrap();
    assert!(written.anchor_file_error.is_none());
    assert_eq!(written.record.seq, 3);
    assert_eq!(written.record.prev, second.hash);
    assert_eq!(written.record.body, RecordBody::Checkpoint { records: 2, head: second.hash.clone() });
    assert_eq!((written.record.at, written.record.policy_version), (ts(3), 7));
    assert_eq!(written.anchor, Anchor { seq: 3, hash: written.record.hash.clone(), utc_ms: ts(3).utc_ms });
    assert_eq!(read_anchor(dir.path().join(CHECKPOINT_FILE)).unwrap(), written.anchor);
    // What the call returned is exactly what is on disk.
    let newest = read_page(dir.path(), None, PageLimit::records(1), |_| true).unwrap();
    assert_eq!(newest.records, vec![written.record.clone()]);
    // The explicit checkpoint does not fill the automatic slot.
    assert!(w.take_auto_checkpoint().is_none());
}

// ------------------------------------------------------- reading forwards

/// Encoded size of `records` as a page counts it: compact JSON joined by
/// commas.
fn encoded(records: &[JournalRecord]) -> usize {
    records.iter().map(|r| serde_json::to_vec(r).unwrap().len()).sum::<usize>() + records.len().saturating_sub(1)
}

/// Reads the whole journal forwards in pages of `limit`, checking the page
/// contract on every page; returns the records and breaks of all pages and
/// the number of pages.
fn read_all_forward(dir: &Path, limit: PageLimit) -> (Vec<JournalRecord>, Vec<BreakAt>, usize) {
    assert!(limit.records > 0, "a page of no records never moves the cursor");
    let mut records = Vec::new();
    let mut breaks = Vec::new();
    let mut after = 0;
    for pages in 1..=10_000 {
        let page = read_forward(dir, after, limit).unwrap();
        assert_eq!(page.next_after_seq, page.records.last().map_or(after, |r| r.seq));
        assert_eq!(page.encoded_bytes, encoded(&page.records));
        assert!(page.records.len() <= limit.records);
        assert_eq!(page.breaks_total, page.breaks.len() as u64);
        if page.more {
            assert!(!page.records.is_empty(), "a full page holds at least one record");
            assert!(!page.torn_tail);
        }
        records.extend(page.records);
        breaks.extend(page.breaks);
        if !page.more {
            return (records, breaks, pages);
        }
        after = page.next_after_seq;
    }
    panic!("the reading did not end");
}

#[test]
fn read_forward_returns_every_record_oldest_first_across_segments() {
    let dir = TestDir::new("forward_all");
    let c = two_per_segment();
    let records = write_observations(dir.path(), c.clone(), 9);
    assert_eq!(segment_seqs(dir.path()), vec![1, 3, 5, 7, 9]);

    let page = read_forward(dir.path(), 0, PageLimit::records(3)).unwrap();
    assert_eq!(page.records, records[..3]);
    assert_eq!((page.next_after_seq, page.more, page.start), (3, true, ForwardStart::AfterCursor));
    assert!(page.breaks.is_empty() && page.anomalies.is_empty() && !page.torn_tail);
    assert_eq!((page.breaks_total, page.anomalies_total), (0, 0));
    assert_eq!(page.encoded_bytes, encoded(&page.records));

    // From the first record of a segment; the page crosses two boundaries.
    let page = read_forward(dir.path(), 3, PageLimit::records(4)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![4, 5, 6, 7]);
    assert_eq!((page.next_after_seq, page.more), (7, true));
    // From the last record of a segment.
    let page = read_forward(dir.path(), 4, PageLimit::records(1)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![5]);
    // A page that ends exactly at the end has nothing more.
    let page = read_forward(dir.path(), 7, PageLimit::records(2)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![8, 9]);
    assert!(!page.more);
    let page = read_forward(dir.path(), 9, PageLimit::records(2)).unwrap();
    assert!(page.records.is_empty());
    assert_eq!((page.next_after_seq, page.more, page.start), (9, false, ForwardStart::AfterCursor));

    // Every cursor and every page size gives the same records.
    for after in 0..=9u64 {
        for size in 1..=10usize {
            let mut got = Vec::new();
            let mut cursor = after;
            for _ in 0..=10 {
                let page = read_forward(dir.path(), cursor, PageLimit::records(size)).unwrap();
                assert_eq!(page.start, ForwardStart::AfterCursor);
                assert!(page.breaks.is_empty() && page.anomalies.is_empty());
                assert!(page.records.len() <= size);
                cursor = page.next_after_seq;
                got.extend(page.records);
                if !page.more {
                    break;
                }
            }
            assert_eq!(got.as_slice(), &records[after as usize..], "after {after}, pages of {size}");
        }
    }

    // Beyond the end.
    for after in [10, 1_000, u64::MAX] {
        let page = read_forward(dir.path(), after, PageLimit::records(5)).unwrap();
        assert!(page.records.is_empty() && !page.more);
        assert_eq!((page.start, page.next_after_seq), (ForwardStart::BeyondEnd { last_seq: 9 }, after));
    }

    // What is appended later is read from the last cursor, also while the
    // writer is open.
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    let tenth = w.append(obs(10), ts(10), 1).unwrap();
    let page = read_forward(dir.path(), 9, PageLimit::records(5)).unwrap();
    assert_eq!(page.records, vec![tenth]);
    assert!(!page.torn_tail);
    drop(w);
    assert!(verify_dir(dir.path(), None).unwrap().chain_intact());
}

#[test]
fn read_forward_page_limits() {
    let dir = TestDir::new("forward_limits");
    let records = write_observations(dir.path(), two_per_segment(), 6);
    let len = |r: &JournalRecord| serde_json::to_vec(r).unwrap().len();

    // No records: an empty page that says whether a record follows.
    let page = read_forward(dir.path(), 2, PageLimit::records(0)).unwrap();
    assert!(page.records.is_empty());
    assert_eq!((page.next_after_seq, page.more, page.encoded_bytes), (2, true, 0));
    let page = read_forward(dir.path(), 6, PageLimit::records(0)).unwrap();
    assert!(page.records.is_empty() && !page.more);

    // Exactly two records fit: both lengths plus one comma.
    let two = len(&records[2]) + 1 + len(&records[3]);
    let page = read_forward(dir.path(), 2, PageLimit::new(10, two)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![3, 4]);
    assert_eq!((page.encoded_bytes, page.more), (two, true));
    // One byte less: one record.
    let page = read_forward(dir.path(), 2, PageLimit::new(10, two - 1)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![3]);
    assert_eq!((page.encoded_bytes, page.more, page.next_after_seq), (len(&records[2]), true, 3));
    // A budget smaller than one record: the page still holds the first one.
    for budget in [0, 1, len(&records[2]) - 1] {
        let page = read_forward(dir.path(), 2, PageLimit::new(10, budget)).unwrap();
        assert_eq!(seqs_of(&page.records), vec![3], "budget {budget}");
        assert!(page.more);
    }
    // The smaller of the two limits decides.
    let page = read_forward(dir.path(), 0, PageLimit::new(1, usize::MAX)).unwrap();
    assert_eq!((seqs_of(&page.records), page.more), (vec![1], true));
    // Pages of one byte still read everything, one record per page.
    let (all, breaks, pages) = read_all_forward(dir.path(), PageLimit::new(MAX_PAGE_LIMIT, 1));
    assert_eq!(all, records);
    assert!(breaks.is_empty());
    assert_eq!(pages, 6);
    // The events-reply limit is a valid page limit.
    let page = read_forward(dir.path(), 0, PageLimit::for_events_reply(MAX_EVENTS_PER_REPLY)).unwrap();
    assert_eq!((page.records.len(), page.more), (6, false));
}

#[test]
fn read_forward_clamps_the_record_count() {
    let dir = TestDir::new("forward_clamp");
    let mut c = cfg();
    c.sync_every_records = u32::MAX;
    c.sync_every_ms = u64::MAX;
    let total = MAX_PAGE_LIMIT as u32 + 5;
    let (mut w, _) = JournalWriter::open(dir.path(), c).unwrap();
    for i in 1..=total {
        w.append(obs(i), ts(u64::from(i)), 1).unwrap();
    }
    drop(w);
    let page = read_forward(dir.path(), 0, PageLimit::records(usize::MAX)).unwrap();
    assert_eq!(page.records.len(), MAX_PAGE_LIMIT);
    assert!(page.more);
    assert_eq!((page.records[0].seq, page.next_after_seq), (1, MAX_PAGE_LIMIT as u64));
    let page = read_forward(dir.path(), page.next_after_seq, PageLimit::records(usize::MAX)).unwrap();
    assert_eq!(seqs_of(&page.records), (MAX_PAGE_LIMIT as u64 + 1..=u64::from(total)).collect::<Vec<_>>());
    assert!(!page.more);
}

#[test]
fn read_forward_skips_a_damaged_record_and_reports_it_once() {
    let dir = TestDir::new("forward_damaged");
    let records = write_observations(dir.path(), cfg(), 8);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines[4] = lines[4].replace("\"sequence\":5", "\"sequence\":6");
    put_lines(&path, &lines);
    let expected = chain_break(1, 5, 5, ChainBreak::HashMismatch);
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks, vec![expected.clone()]);

    let page = read_forward(dir.path(), 0, PageLimit::records(100)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![1, 2, 3, 4, 6, 7, 8]);
    assert_eq!(page.records[4..], records[5..], "the records after the damaged one are the stored ones");
    assert_eq!((page.breaks.clone(), page.breaks_total), (vec![expected.clone()], 1));
    assert!(!page.more);

    // In pages of two the break goes with the page that passes it: not with
    // the page that ends before the damaged record and is full because the
    // next verified record did not fit.
    let page = read_forward(dir.path(), 2, PageLimit::records(2)).unwrap();
    assert_eq!((seqs_of(&page.records), page.more), (vec![3, 4], true));
    assert!(page.breaks.is_empty());
    let page = read_forward(dir.path(), 4, PageLimit::records(2)).unwrap();
    assert_eq!((seqs_of(&page.records), page.more), (vec![6, 7], true));
    assert_eq!(page.breaks, vec![expected.clone()]);
    let page = read_forward(dir.path(), 7, PageLimit::records(2)).unwrap();
    assert_eq!((seqs_of(&page.records), page.more), (vec![8], false));
    assert!(page.breaks.is_empty());

    for size in 1..=8 {
        let (all, breaks, _) = read_all_forward(dir.path(), PageLimit::records(size));
        assert_eq!(seqs_of(&all), vec![1, 2, 3, 4, 6, 7, 8], "pages of {size}");
        assert_eq!(breaks, vec![expected.clone()], "pages of {size}");
    }

    // A cursor on the damaged record: its break is reported, the page goes
    // on after it.
    let page = read_forward(dir.path(), 5, PageLimit::records(100)).unwrap();
    assert_eq!(page.start, ForwardStart::AfterCursor);
    assert_eq!(seqs_of(&page.records), vec![6, 7, 8]);
    assert_eq!(page.breaks, vec![expected]);
}

#[test]
fn read_forward_across_a_removed_segment() {
    let dir = TestDir::new("forward_gap");
    let records = write_observations(dir.path(), two_per_segment(), 9);
    fs::remove_file(seg(dir.path(), 5)).unwrap();
    let expected = chain_break(7, 1, 7, ChainBreak::SeqGap { expected: 5, found: 7 });
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks, vec![expected.clone()]);

    for size in 1..=9 {
        let (all, breaks, _) = read_all_forward(dir.path(), PageLimit::records(size));
        assert_eq!(seqs_of(&all), vec![1, 2, 3, 4, 8, 9], "pages of {size}");
        assert_eq!(breaks, vec![expected.clone()], "pages of {size}");
    }

    // A cursor in the removed range: the page starts at the next stored
    // record, which carries the break and is not returned.
    for after in [5, 6] {
        let page = read_forward(dir.path(), after, PageLimit::records(10)).unwrap();
        assert_eq!(page.start, ForwardStart::CursorMissing, "after {after}");
        assert_eq!(page.records, records[7..]);
        assert_eq!(page.breaks, vec![expected.clone()]);
    }
}

#[test]
fn read_forward_unreadable_lines_and_the_torn_tail() {
    let dir = TestDir::new("forward_unreadable");
    write_observations(dir.path(), cfg(), 6);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    lines.insert(3, "not a record".to_string());
    put_lines(&path, &lines);
    // A half-written last line.
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"seq\":7,");
    fs::write(&path, bytes).unwrap();
    let unreadable = BreakAt { segment: segment_file_name(1), line: 4, seq: None, kind: BreakKind::Unreadable };
    let v = verify_dir(dir.path(), None).unwrap();
    assert_eq!(v.breaks, vec![unreadable.clone()]);
    assert!(v.torn_tail);

    let page = read_forward(dir.path(), 0, PageLimit::records(100)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(page.breaks, vec![unreadable.clone()]);
    assert!(page.torn_tail && !page.more);
    // A page that stops earlier says nothing about what comes after it.
    let page = read_forward(dir.path(), 0, PageLimit::records(2)).unwrap();
    assert!(!page.torn_tail && page.more && page.breaks.is_empty());
    // A cursor before the unreadable line.
    let page = read_forward(dir.path(), 3, PageLimit::records(100)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![4, 5, 6]);
    assert_eq!(page.breaks, vec![unreadable]);
    // At the end: nothing new; the interrupted write is still reported.
    let page = read_forward(dir.path(), 6, PageLimit::records(2)).unwrap();
    assert!(page.records.is_empty() && page.torn_tail && !page.more);
    assert!(page.breaks.is_empty());
    assert_eq!(page.start, ForwardStart::AfterCursor);
}

#[test]
fn read_forward_on_a_pruned_journal() {
    let dir = TestDir::new("forward_pruned");
    let records = write_observations(dir.path(), two_per_segment(), 9);
    let keep = fs::metadata(seg(dir.path(), 7)).unwrap().len() + fs::metadata(seg(dir.path(), 9)).unwrap().len();
    prune(dir.path(), keep).unwrap();
    assert_eq!(segment_seqs(dir.path()), vec![7, 9]);

    for after in [0, 1, 5] {
        let page = read_forward(dir.path(), after, PageLimit::records(10)).unwrap();
        assert_eq!(page.start, ForwardStart::Pruned { anchor_seq: 6 }, "after {after}");
        assert_eq!(page.records, records[6..]);
        assert!(page.breaks.is_empty() && page.anomalies.is_empty());
    }
    let page = read_forward(dir.path(), 6, PageLimit::records(10)).unwrap();
    assert_eq!(page.start, ForwardStart::AfterCursor, "the prune point is a valid cursor");
    assert_eq!(seqs_of(&page.records), vec![7, 8, 9]);
    let page = read_forward(dir.path(), 7, PageLimit::records(10)).unwrap();
    assert_eq!((page.start, seqs_of(&page.records)), (ForwardStart::AfterCursor, vec![8, 9]));
    let page = read_forward(dir.path(), 12, PageLimit::records(10)).unwrap();
    assert_eq!(page.start, ForwardStart::BeyondEnd { last_seq: 9 });

    // An unusable prune anchor is a break of the page that starts at the
    // beginning, and of no later page.
    fs::write(dir.path().join(PRUNE_ANCHOR_FILE), b"garbage").unwrap();
    let expected =
        BreakAt { segment: PRUNE_ANCHOR_FILE.to_string(), line: 0, seq: None, kind: BreakKind::PruneAnchorUnreadable };
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks, vec![expected.clone()]);
    let page = read_forward(dir.path(), 0, PageLimit::records(1)).unwrap();
    assert_eq!(page.start, ForwardStart::CursorMissing);
    assert_eq!(seqs_of(&page.records), vec![7]);
    assert_eq!(page.breaks, vec![expected.clone()]);
    let page = read_forward(dir.path(), 7, PageLimit::records(10)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![8, 9]);
    assert!(page.breaks.is_empty(), "reported once, with the first page");
    for size in 1..=3 {
        let (all, breaks, _) = read_all_forward(dir.path(), PageLimit::records(size));
        assert_eq!(seqs_of(&all), vec![7, 8, 9]);
        assert_eq!(breaks, vec![expected.clone()], "pages of {size}");
    }
}

#[test]
fn read_forward_does_not_return_a_record_whose_segment_name_disagrees() {
    let dir = TestDir::new("forward_name");
    write_observations(dir.path(), two_per_segment(), 6);
    fs::rename(seg(dir.path(), 3), seg(dir.path(), 4)).unwrap();
    let expected = BreakAt {
        segment: segment_file_name(4),
        line: 1,
        seq: Some(3),
        kind: BreakKind::SegmentNameMismatch { name_seq: 4, first_seq: 3 },
    };
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks, vec![expected.clone()]);
    let page = read_forward(dir.path(), 0, PageLimit::records(10)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![1, 2, 4, 5, 6], "record 3 links correctly but carries the break");
    assert_eq!(page.breaks, vec![expected]);
}

#[test]
fn read_forward_caps_the_reported_breaks() {
    let dir = TestDir::new("forward_many_breaks");
    write_observations(dir.path(), cfg(), 3);
    let path = seg(dir.path(), 1);
    let mut lines = lines_of(&path);
    let extra = MAX_REPORTED + 6;
    for _ in 0..extra {
        lines.insert(1, "garbage".to_string());
    }
    put_lines(&path, &lines);
    assert_eq!(verify_dir(dir.path(), None).unwrap().breaks_total, extra as u64);

    let page = read_forward(dir.path(), 0, PageLimit::records(10)).unwrap();
    assert_eq!(seqs_of(&page.records), vec![1, 2, 3]);
    assert_eq!(page.breaks.len(), MAX_REPORTED);
    assert_eq!(page.breaks_total, extra as u64);
    assert_eq!(page.breaks[0].line, 2);
    // A page that ends before them reports none of them.
    let page = read_forward(dir.path(), 0, PageLimit::records(1)).unwrap();
    assert_eq!((page.breaks.len(), page.breaks_total, page.more), (0, 0, true));
}

#[test]
fn read_forward_on_an_empty_or_missing_journal() {
    let dir = TestDir::new("forward_empty");
    let (w, _) = JournalWriter::open(dir.path(), cfg()).unwrap();
    drop(w);
    let page = read_forward(dir.path(), 0, PageLimit::records(10)).unwrap();
    assert_eq!(
        page,
        ForwardPage {
            records: Vec::new(),
            next_after_seq: 0,
            more: false,
            start: ForwardStart::AfterCursor,
            breaks: Vec::new(),
            breaks_total: 0,
            anomalies: Vec::new(),
            anomalies_total: 0,
            torn_tail: false,
            encoded_bytes: 0,
        }
    );
    let page = read_forward(dir.path(), 3, PageLimit::records(10)).unwrap();
    assert_eq!(page.start, ForwardStart::BeyondEnd { last_seq: 0 });

    let err = read_forward(dir.path().join("missing"), 0, PageLimit::records(10)).unwrap_err();
    assert!(matches!(err, JournalError::Io { .. }), "{err:?}");
}
