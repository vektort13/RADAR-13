//! The data directory: journal, policy snapshot, exported anchor; the
//! journal adapters that implement the core's [`RecordSink`] and
//! [`RecordSource`]; the system [`RandomSource`].
//!
//! # Layout of the data directory
//!
//! | path | content |
//! |---|---|
//! | `journal\` | the `r13_journal` store (segments, `journal.lock`; in the developer layout also `checkpoint.json`) |
//! | [`POLICY_FILE`] | the policy snapshot, replaced atomically on every `PersistPolicy` |
//! | [`ANCHOR_FILE`] | the anchor returned by the journal's `close` at the last clean stop (developer layout) |
//! | `system-settings.json` | the original net-event keywords, saved once before RADAR-13 set bit `0x20` ([`super::system_settings`]); deleted by a successful `scan-events disable` |
//!
//! The default directory of the developer console is
//! `%LOCALAPPDATA%\Radar13Dev\data` ([`default_data_dir`]).
//!
//! # Separate anchor directory ([`DataDir::with_anchor_dir`])
//!
//! The installed service keeps the anchors apart from the journal, in
//! `%ProgramData%\RADAR-13\anchor` ([`super::installed`]): [`ANCHOR_FILE`]
//! goes there, and the journal writer is configured with the same directory
//! (`r13_journal::Config::with_anchor_dir`), so its `checkpoint.json` goes
//! there too. The developer layout has no anchor directory: both files stay
//! where they always were.
//!
//! # Atomic replacement of the policy snapshot ([`write_policy`])
//!
//! 1. Serialise with `PolicySnapshot::to_json` (validates and enforces the
//!    snapshot size cap).
//! 2. `r13_winsec::file::replace_file`: write it to a new temporary file
//!    with a random name in the same directory (`CREATE_NEW`, never through
//!    a link), flush it to disk, and rename that open file over
//!    [`POLICY_FILE`]. A link at that name is replaced itself; its target is
//!    never written. The temporary file is deleted when a step fails.
//!
//! A crash before the rename leaves the old snapshot (and perhaps a
//! `policy.json.<hex>.tmp` file that nothing reads); after it, the new one.
//! The snapshot is read ([`read_policy`]) without following a link at its
//! name, from a disk file only, at most [`MAX_POLICY_FILE_BYTES`]. What this
//! does NOT give: protection against another process that can write the
//! data directory putting another regular file there (the developer data
//! directory lies in the user's profile); the journal's policy records are
//! the authority and the core rolls the snapshot forward from them. The
//! journal files and the anchor are written by `r13_journal` and do not use
//! this protection.
//!
//! # Replay ([`replay_forward`], [`JournalSource::replay`])
//!
//! The oldest-first replay the core needs at start (and after a failed
//! append, to rebuild the dossier) reads the journal with
//! `r13_journal::read_forward`, which verifies the chain as it goes:
//!
//! 1. A journal directory that does not exist is an empty journal.
//! 2. Starting with the cursor 0, `read_forward(dir, cursor, limit)` with
//!    [`REPLAY_PAGE_RECORDS`] = 4096 records (`MAX_PAGE_LIMIT`) and
//!    [`REPLAY_PAGE_BYTES`] = 16 MiB per page; every record of the page is
//!    visited in order.
//! 3. Breaks and anomalies of each page are counted
//!    ([`ReplaySummary`], [`JournalSource::breaks`]); a record at which a
//!    break is reported is not in the page and so is not replayed.
//! 4. When the page says `more`, the cursor becomes its `next_after_seq`; a
//!    page that does not move the cursor forward ends the replay with
//!    `journal.io` (it cannot happen with an intact reader, and the check
//!    makes the loop finite: the cursor strictly grows).
//!
//! Memory: one page, at most 4096 records and 16 MiB plus one record. The
//! chain verdict of `JournalWriter::open` reaches the core separately as
//! `JournalState::integrity_problem`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use r13_journal::store::MAX_PAGE_LIMIT;
use r13_journal::{JournalError, JournalWriter, Page, PageLimit, read_forward, read_page};
use r13_model::{JournalRecord, RecordBody, Timestamp, reason};
use r13_policy::PolicySnapshot;
use r13_winsec::file::{read_regular, replace_file};

use crate::core::{Appended, RandomSource, RecordSink, RecordSource, StoreError};

/// Subdirectory of the journal.
pub const JOURNAL_SUBDIR: &str = "journal";
/// The policy snapshot.
pub const POLICY_FILE: &str = "policy.json";
/// The exported anchor of the last clean stop.
pub const ANCHOR_FILE: &str = "anchor.json";
/// Longest policy file read (the snapshot's own cap is enforced by `from_json`).
pub const MAX_POLICY_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Records per page of the replay: the largest page `read_forward` gives.
pub const REPLAY_PAGE_RECORDS: usize = MAX_PAGE_LIMIT;
/// Encoded bytes per page of the replay: bounds the memory of one page.
pub const REPLAY_PAGE_BYTES: usize = 16 * 1024 * 1024;
/// Attempts of the system random generator before the fallback is used.
pub const RANDOM_ATTEMPTS: usize = 3;

/// The data directory of one service instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDir {
    root: PathBuf,
    anchor_dir: Option<PathBuf>,
}

impl DataDir {
    /// A data directory at `root` (not created), anchors inside it.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into(), anchor_dir: None }
    }

    /// The same data directory with its anchors in `dir` (module
    /// documentation, *Separate anchor directory*).
    #[must_use]
    pub fn with_anchor_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.anchor_dir = Some(dir.into());
        self
    }

    /// The separate anchor directory, if any.
    pub fn anchor_dir(&self) -> Option<&Path> {
        self.anchor_dir.as_deref()
    }

    /// The directory itself.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The journal directory.
    pub fn journal(&self) -> PathBuf {
        self.root.join(JOURNAL_SUBDIR)
    }

    /// The policy snapshot file.
    pub fn policy(&self) -> PathBuf {
        self.root.join(POLICY_FILE)
    }

    /// The exported anchor: in the anchor directory when there is one.
    pub fn anchor(&self) -> PathBuf {
        self.anchor_dir.as_deref().unwrap_or(&self.root).join(ANCHOR_FILE)
    }

    /// Creates the directory and the journal directory.
    pub fn create(&self) -> io::Result<()> {
        fs::create_dir_all(self.journal())
    }
}

/// `%LOCALAPPDATA%\Radar13Dev\data`; `None` when `LOCALAPPDATA` is not set.
pub fn default_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| PathBuf::from(base).join("Radar13Dev").join("data"))
}

/// The writer shared by the sink (owned by the core) and the coordinator
/// (timer syncs, close). `None` after close.
pub type SharedWriter = Arc<Mutex<Option<JournalWriter>>>;

/// Locks the shared writer; a poisoned lock is taken over (the writer's own
/// state machine stays consistent: every method either completes or puts it
/// into the failed state).
pub fn lock_writer(writer: &SharedWriter) -> MutexGuard<'_, Option<JournalWriter>> {
    writer.lock().unwrap_or_else(PoisonError::into_inner)
}

fn store_error(error: &JournalError) -> StoreError {
    StoreError { code: error.code().to_string() }
}

fn writer_gone() -> StoreError {
    StoreError { code: reason::JOURNAL_WRITER_FAILED.to_string() }
}

/// [`RecordSink`] over a [`JournalWriter`].
#[derive(Debug)]
pub struct JournalSink {
    writer: SharedWriter,
}

impl JournalSink {
    /// A sink appending through `writer`.
    pub fn new(writer: SharedWriter) -> Self {
        Self { writer }
    }
}

impl RecordSink for JournalSink {
    fn append(&mut self, body: RecordBody, at: Timestamp, policy_version: u64) -> Result<Appended, StoreError> {
        let mut guard = lock_writer(&self.writer);
        let writer = guard.as_mut().ok_or_else(writer_gone)?;
        let record = writer.append(body, at, policy_version).map_err(|e| store_error(&e))?;
        let checkpoint = writer.take_auto_checkpoint();
        Ok(Appended { record, checkpoint })
    }

    /// Appends a checkpoint and returns the record as stored
    /// (`Checkpointed::record`). When `checkpoint.json` could not be replaced
    /// the record is still in the chain: it is returned, and the file error
    /// is written as a diagnostic, as is a failed Event Log witness call.
    fn checkpoint(&mut self, at: Timestamp, policy_version: u64) -> Result<Option<JournalRecord>, StoreError> {
        let mut guard = lock_writer(&self.writer);
        let writer = guard.as_mut().ok_or_else(writer_gone)?;
        let written = writer.checkpoint(at, policy_version).map_err(|e| store_error(&e))?;
        drop(guard);
        if let Some(error) = &written.anchor_file_error {
            diag!("radar13-service: checkpoint.json was not replaced ({}); the record is stored", error.code());
        }
        if let r13_journal::WitnessWrite::Failed(error) = &written.witness {
            diag!("radar13-service: the Event Log witness did not take checkpoint {}: {error}", written.record.seq);
        }
        Ok(Some(written.record))
    }

    /// `JournalWriter::prune`: whole segments, oldest first, never the
    /// newest and never the one holding the newest checkpoint. A failure is
    /// written as a diagnostic too (the core only counts it).
    fn prune(&mut self, keep_bytes: u64) -> Result<Option<r13_journal::PruneReport>, StoreError> {
        let mut guard = lock_writer(&self.writer);
        let writer = guard.as_mut().ok_or_else(writer_gone)?;
        match writer.prune(keep_bytes) {
            Ok(report) => Ok(Some(report)),
            Err(error) => {
                drop(guard);
                diag!("radar13-service: journal retention failed ({}); it is tried again in an hour", error.code());
                Err(store_error(&error))
            }
        }
    }
}

/// What one oldest-first replay found (module documentation, *Replay*).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplaySummary {
    /// Records visited.
    pub records: u64,
    /// Pages read.
    pub pages: u64,
    /// Breaks reported by the forward reader (their records were not visited).
    pub breaks: u64,
    /// Anomalies reported by the forward reader.
    pub anomalies: u64,
    /// The last line of the journal is an interrupted write.
    pub torn_tail: bool,
}

/// Visits every verified record of the journal in `dir`, oldest first, page
/// by page (module documentation, *Replay*).
///
/// # Errors
///
/// The reader's error (`journal.io`, `journal.too_many_segments`, ...) for a
/// directory that cannot be listed or a segment that cannot be read, and
/// `journal.io` for a page that does not advance the cursor. Records visited
/// before the error stay visited.
pub fn replay_forward(dir: &Path, visit: &mut dyn FnMut(&JournalRecord)) -> Result<ReplaySummary, StoreError> {
    let mut summary = ReplaySummary::default();
    if !dir.exists() {
        return Ok(summary);
    }
    let limit = PageLimit::new(REPLAY_PAGE_RECORDS, REPLAY_PAGE_BYTES);
    let mut cursor = 0u64;
    loop {
        let page = read_forward(dir, cursor, limit).map_err(|e| store_error(&e))?;
        summary.pages = summary.pages.saturating_add(1);
        summary.breaks = summary.breaks.saturating_add(page.breaks_total);
        summary.anomalies = summary.anomalies.saturating_add(page.anomalies_total);
        for record in &page.records {
            visit(record);
            summary.records = summary.records.saturating_add(1);
        }
        if !page.more {
            summary.torn_tail = page.torn_tail;
            return Ok(summary);
        }
        if page.next_after_seq <= cursor {
            return Err(StoreError { code: reason::JOURNAL_IO.to_string() });
        }
        cursor = page.next_after_seq;
    }
}

/// [`RecordSource`] over a journal directory.
#[derive(Debug)]
pub struct JournalSource {
    dir: PathBuf,
    breaks: u64,
}

impl JournalSource {
    /// A source reading `dir`.
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, breaks: 0 }
    }

    /// Breaks the replays so far met (records not replayed).
    pub fn breaks(&self) -> u64 {
        self.breaks
    }
}

impl RecordSource for JournalSource {
    fn page(
        &mut self,
        before_seq: Option<u64>,
        limit: PageLimit,
        predicate: &mut dyn FnMut(&JournalRecord) -> bool,
    ) -> Result<Page, StoreError> {
        read_page(&self.dir, before_seq, limit, predicate).map_err(|e| store_error(&e))
    }

    fn replay(&mut self, visit: &mut dyn FnMut(&JournalRecord)) -> Result<(), StoreError> {
        let summary = replay_forward(&self.dir, visit)?;
        self.breaks = self.breaks.saturating_add(summary.breaks);
        Ok(())
    }
}

/// Reads the policy snapshot. `Ok(None)` when there is none. The file is
/// read without following a link at its name and at most
/// [`MAX_POLICY_FILE_BYTES`] are read (`r13_winsec::file::read_regular`).
pub fn read_policy(path: &Path) -> Result<Option<PolicySnapshot>, String> {
    let bytes = match read_regular(path, MAX_POLICY_FILE_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error) => return Err(format!("cannot read the policy snapshot: {error}")),
    };
    let text = String::from_utf8(bytes).map_err(|_| "the policy snapshot is not UTF-8".to_string())?;
    PolicySnapshot::from_json(&text).map(Some).map_err(|error| format!("the policy snapshot is unusable: {error}"))
}

/// Replaces the policy snapshot atomically (module documentation).
pub fn write_policy(dir: &Path, snapshot: &PolicySnapshot) -> Result<(), String> {
    let json = snapshot.to_json().map_err(|error| format!("the snapshot cannot be serialised: {error}"))?;
    replace_file(dir, POLICY_FILE, json.as_bytes())
        .map_err(|error| format!("the snapshot could not be written: {error}"))
}

/// [`RandomSource`] over the system generator (`BCryptGenRandom`).
///
/// If the generator fails [`RANDOM_ATTEMPTS`] times in a row (never
/// observed), the bytes come from the standard library's per-process
/// randomly keyed SipHash over a counter and the clock instead, and
/// [`SystemRandom::fallbacks`] counts it. That output is unpredictable to
/// another process only as far as the hasher keys are; the runtime prints
/// the count at stop.
#[derive(Debug, Default)]
pub struct SystemRandom {
    fallbacks: u64,
    counter: u64,
}

impl SystemRandom {
    /// A generator.
    pub fn new() -> Self {
        Self::default()
    }

    /// How often the fallback was used.
    pub fn fallbacks(&self) -> u64 {
        self.fallbacks
    }
}

impl RandomSource for SystemRandom {
    fn fill(&mut self, out: &mut [u8]) {
        for _ in 0..RANDOM_ATTEMPTS {
            if r13_winsec::random::random_bytes(out).is_ok() {
                return;
            }
        }
        use std::hash::{BuildHasher, Hasher};
        self.fallbacks = self.fallbacks.saturating_add(1);
        let keys = std::collections::hash_map::RandomState::new();
        for chunk in out.chunks_mut(8) {
            self.counter = self.counter.wrapping_add(1);
            let mut hasher = keys.build_hasher();
            hasher.write_u64(self.counter);
            hasher.write_u64(r13_winsec::clock::monotonic_ns());
            let bytes = hasher.finish().to_le_bytes();
            for (slot, byte) in chunk.iter_mut().zip(bytes) {
                *slot = byte;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use r13_journal::Config;
    use r13_model::BootId;

    /// A fresh directory under the system temporary directory, removed by `Drop`.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos());
            let path = std::env::temp_dir().join(format!("r13-store-{tag}-{}-{nanos}", std::process::id()));
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stop(reason: &str) -> RecordBody {
        RecordBody::ServiceStop { reason: reason.to_string() }
    }

    #[test]
    fn a_missing_journal_replays_as_empty() {
        let dir = TempDir::new("missing");
        let mut seen = 0u64;
        let summary = replay_forward(&dir.0, &mut |_| seen += 1);
        assert_eq!(summary, Ok(ReplaySummary::default()));
        assert_eq!(seen, 0);
    }

    #[test]
    fn the_replay_visits_every_record_oldest_first_and_the_checkpoint_is_returned() {
        let dir = TempDir::new("forward");
        let opened = JournalWriter::open(&dir.0, Config::new(BootId("b".into()), 7));
        let Ok((writer, _)) = opened else { panic!("journal open failed: {opened:?}") };
        let shared: SharedWriter = Arc::new(Mutex::new(Some(writer)));
        let mut sink = JournalSink::new(Arc::clone(&shared));
        for n in 1..=5i64 {
            assert!(sink.append(stop("x"), Timestamp::new(n * 1_000, 0), 1).is_ok());
        }
        let checkpoint = sink.checkpoint(Timestamp::new(6_000, 0), 1);
        let Ok(Some(record)) = checkpoint else { panic!("checkpoint failed: {checkpoint:?}") };
        assert_eq!(record.seq, 6);
        assert!(matches!(record.body, RecordBody::Checkpoint { .. }));
        if let Some(writer) = lock_writer(&shared).as_mut() {
            assert!(writer.sync().is_ok());
        }

        let mut seqs = Vec::new();
        let summary = replay_forward(&dir.0, &mut |record| seqs.push(record.seq));
        assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
        let Ok(summary) = summary else { panic!("replay failed: {summary:?}") };
        assert_eq!((summary.records, summary.pages, summary.breaks), (6, 1, 0));

        let mut source = JournalSource::new(dir.0.clone());
        let mut count = 0usize;
        assert!(source.replay(&mut |_| count += 1).is_ok());
        assert_eq!((count, source.breaks()), (6, 0));
        drop(lock_writer(&shared).take());
    }

    #[test]
    fn the_sink_prunes_whole_old_segments_and_the_rest_replays() {
        let dir = TempDir::new("prune");
        let mut config = Config::new(BootId("b".into()), 7);
        // Two or three records per segment.
        config.max_segment_bytes = 400;
        config.checkpoint_every_records = 0;
        let opened = JournalWriter::open(&dir.0, config);
        let Ok((writer, _)) = opened else { panic!("journal open failed: {opened:?}") };
        let shared: SharedWriter = Arc::new(Mutex::new(Some(writer)));
        let mut sink = JournalSink::new(Arc::clone(&shared));
        for n in 1..=12i64 {
            assert!(sink.append(stop("x"), Timestamp::new(n * 1_000, 0), 1).is_ok());
        }
        assert!(matches!(sink.checkpoint(Timestamp::new(13_000, 0), 1), Ok(Some(_))));
        for n in 14..=20i64 {
            assert!(sink.append(stop("x"), Timestamp::new(n * 1_000, 0), 1).is_ok());
        }

        let pruned = sink.prune(0);
        let Ok(Some(report)) = pruned else { panic!("prune failed: {pruned:?}") };
        assert!(report.deleted_segments > 0);
        let (from, to) = report.removed_seqs.expect("a range");
        let first_kept = report.first_kept.clone().expect("a first kept record");
        assert_eq!((from, first_kept.seq), (1, to + 1));
        assert!(first_kept.seq <= 13, "the newest checkpoint (13) is never removed");

        let mut seqs = Vec::new();
        let summary = replay_forward(&dir.0, &mut |record| seqs.push(record.seq));
        let Ok(summary) = summary else { panic!("replay failed: {summary:?}") };
        assert_eq!(summary.breaks, 0, "what remains verifies from the first kept record");
        assert_eq!(seqs.first(), Some(&first_kept.seq));
        assert_eq!(seqs.last(), Some(&20));

        // Without a writer there is nothing to prune with.
        drop(lock_writer(&shared).take());
        assert!(sink.prune(0).is_err());
    }

    #[test]
    fn the_policy_snapshot_is_replaced_whole_and_a_link_at_its_name_is_never_followed() {
        let dir = TempDir::new("policy");
        fs::create_dir_all(&dir.0).unwrap();
        let data = DataDir::new(&dir.0);
        assert_eq!(read_policy(&data.policy()), Ok(None));
        let first = r13_policy::PolicyStore::new(r13_model::Mode::Ask).snapshot();
        write_policy(&dir.0, &first).unwrap();
        assert_eq!(read_policy(&data.policy()), Ok(Some(first.clone())));
        let second = r13_policy::PolicyStore::new(r13_model::Mode::Strict).snapshot();
        write_policy(&dir.0, &second).unwrap();
        assert_eq!(read_policy(&data.policy()), Ok(Some(second.clone())));
        let names: Vec<_> = fs::read_dir(&dir.0).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(names, [POLICY_FILE], "no temporary file is left");

        // A link planted at the name: reading refuses it, writing replaces the
        // link and never writes its target.
        let target = dir.0.join("elsewhere.txt");
        fs::write(&target, b"not yours").unwrap();
        fs::remove_file(data.policy()).unwrap();
        match std::os::windows::fs::symlink_file(&target, data.policy()) {
            Ok(()) => {
                assert!(read_policy(&data.policy()).is_err());
                write_policy(&dir.0, &first).unwrap();
                assert_eq!(fs::read(&target).unwrap(), b"not yours");
                assert_eq!(read_policy(&data.policy()), Ok(Some(first)));
            }
            Err(error) if error.raw_os_error() == Some(1314) => eprintln!("skipped: no symbolic-link privilege"),
            Err(error) => panic!("symlink_file: {error}"),
        }
    }

    #[test]
    fn random_source_fills_every_byte_slot() {
        let mut random = SystemRandom::new();
        let mut a = [0u8; 37];
        let mut b = [0u8; 37];
        random.fill(&mut a);
        random.fill(&mut b);
        assert_ne!(a, b);
        assert_eq!(random.fallbacks(), 0);
    }
}
