//! The journal writer. The behaviour is specified in the
//! [store documentation](crate::store).

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use r13_model::{JournalRecord, RecordBody, Timestamp};

use crate::chain::{self, ChainPoint, RecordParts};
use crate::error::JournalError;
use crate::store::anchor::{Anchor, read_optional_anchor, write_anchor};
use crate::store::prune::{PruneReport, prune_protecting};
use crate::store::scan::{Tail, scan};
use crate::store::segment::segment_file_name;
use crate::store::{
    AnchorStatus, AnomalyAt, AnomalyKind, BreakAt, BreakKind, CHECKPOINT_FILE, Config, Integrity, LOCK_FILE,
    MAX_RECORD_BYTES, OpenReport,
};
use crate::witness::{Witness, WitnessError, WitnessStats, WitnessWrite};

/// An open segment file as the writer needs it. A trait so that tests can
/// inject write and sync failures.
pub(crate) trait SegmentFile: Send {
    /// Appends all of `bytes` or fails.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Makes everything written so far durable.
    fn sync_data(&mut self) -> io::Result<()>;
}

impl SegmentFile for File {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        Write::write_all(self, bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        File::sync_data(self)
    }
}

/// How the writer obtains segment files.
pub(crate) trait SegmentIo: Send {
    /// Creates the segment at `path` for appending. An existing *empty* file
    /// is reused; an existing non-empty file is an error (the writer never
    /// appends to a file it did not verify).
    fn create(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>>;
    /// Opens an existing, verified segment for appending.
    fn open_existing(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>>;
}

/// The real file system.
pub(crate) struct RealIo;

impl SegmentIo for RealIo {
    fn create(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>> {
        match OpenOptions::new().append(true).create_new(true).open(path) {
            Ok(file) => Ok(Box::new(file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let file = OpenOptions::new().append(true).open(path)?;
                if file.metadata()?.len() != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "segment file already exists and is not empty",
                    ));
                }
                Ok(Box::new(file))
            }
            Err(e) => Err(e),
        }
    }

    fn open_existing(&mut self, path: &Path) -> io::Result<Box<dyn SegmentFile>> {
        Ok(Box::new(OpenOptions::new().append(true).open(path)?))
    }
}

/// Whether a [`JournalWriter`] accepts records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WriterState {
    /// Records can be appended.
    Active,
    /// An I/O error occurred; every append fails until the journal is
    /// reopened.
    Failed,
}

/// What [`JournalWriter::checkpoint`] wrote.
#[derive(Debug)]
pub struct Checkpointed {
    /// The `RecordBody::Checkpoint` record exactly as stored and synced
    /// (the same value [`JournalWriter::take_auto_checkpoint`] hands out for
    /// an automatic checkpoint). Show it to clients like any appended record.
    pub record: JournalRecord,
    /// The anchor of that record: its `seq`, `hash` and `at.utc_ms`.
    pub anchor: Anchor,
    /// `None` when `checkpoint.json` was replaced with `anchor`; otherwise
    /// the error of that attempt. The file then still names an older
    /// checkpoint; the record is in the chain either way.
    pub anchor_file_error: Option<JournalError>,
    /// What the attached witness did with `anchor` (called after the anchor
    /// file, whatever its outcome). A failure here does not fail the
    /// checkpoint either.
    pub witness: WitnessWrite,
}

struct OpenSegment {
    file: Box<dyn SegmentFile>,
    path: PathBuf,
    /// Bytes in the file (complete lines only).
    len: u64,
}

/// The single writer of a journal directory.
///
/// Obtained from [`JournalWriter::open`], which verifies what is already
/// stored. The writer holds an exclusive lock on the directory until it is
/// dropped. It is `Send` but not `Sync`: give it to one thread.
///
/// Dropping the writer without [`close`](Self::close) syncs outstanding
/// records on a best-effort basis but writes no closing checkpoint.
pub struct JournalWriter {
    dir: PathBuf,
    /// `checkpoint.json` in the anchor directory.
    anchor_path: PathBuf,
    cfg: Config,
    io: Box<dyn SegmentIo>,
    /// Held for its operating-system lock; released when the file closes.
    _lock: File,
    current: Option<OpenSegment>,
    /// The last segment found by `open`, until the first append decides
    /// whether to continue in it.
    tail: Option<Tail>,
    /// The stored journal is broken: the next record starts a new segment.
    force_new_segment: bool,
    head: ChainPoint,
    head_utc_ms: i64,
    next_seq: Option<u64>,
    unsynced: u32,
    first_unsynced_mono_ns: u64,
    since_checkpoint: u64,
    /// Sequence number of the newest checkpoint record: stored (found by
    /// `open`) or written by this writer.
    last_checkpoint_seq: Option<u64>,
    auto_checkpoint: Option<JournalRecord>,
    anchor_file_error: Option<String>,
    failure: Option<String>,
    witness: Option<Box<dyn Witness>>,
    witness_error: Option<WitnessError>,
    witness_stats: WitnessStats,
}

impl fmt::Debug for JournalWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JournalWriter")
            .field("dir", &self.dir)
            .field("anchor_path", &self.anchor_path)
            .field("witness", &self.witness.as_ref().map(|w| w.kind()))
            .field("witness_stats", &self.witness_stats)
            .field("head", &self.head)
            .field("next_seq", &self.next_seq)
            .field("segment", &self.current.as_ref().map(|s| &s.path))
            .field("unsynced", &self.unsynced)
            .field("since_checkpoint", &self.since_checkpoint)
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}

fn acquire_lock(dir: &Path) -> Result<File, JournalError> {
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| JournalError::io("open lock file", &path, e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(JournalError::Locked { dir: dir.to_path_buf() }),
        Err(TryLockError::Error(e)) => Err(JournalError::io("lock journal", &path, e)),
    }
}

fn truncate_file(path: &Path, len: u64) -> Result<(), JournalError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| JournalError::io("open segment for truncation", path, e))?;
    file.set_len(len).map_err(|e| JournalError::io("truncate torn tail", path, e))?;
    file.sync_all().map_err(|e| JournalError::io("sync segment", path, e))
}

impl JournalWriter {
    /// Opens (creating it if necessary) the journal in `dir`, verifies
    /// everything stored there and returns a writer positioned after it,
    /// together with what was found.
    ///
    /// The steps — locking, verification, torn-tail truncation, comparison
    /// with `checkpoint.json`, and how a broken journal is continued — are
    /// described in the [store documentation](crate::store). In short:
    ///
    /// * an interrupted last write is truncated away
    ///   (`OpenReport::torn_tail`) and is not an integrity problem;
    /// * any other damage yields `Integrity::Broken`; nothing stored is
    ///   changed, and the writer continues in a new segment from the last
    ///   record that verified;
    /// * nothing is written to a segment until the first `append`.
    ///
    /// Errors: [`JournalError::Locked`] when another writer has the
    /// directory, [`JournalError::InvalidConfig`] (a segment size of 0, or a
    /// generation outside `1..=2^53-1`),
    /// [`JournalError::TooManySegments`], and [`JournalError::Io`] when the
    /// directory cannot be created, listed, read or (for a torn tail)
    /// truncated — including when `dir` exists and is not a directory.
    ///
    /// Cost: reads and hashes the whole journal.
    pub fn open(dir: impl AsRef<Path>, cfg: Config) -> Result<(Self, OpenReport), JournalError> {
        Self::open_with_io(dir.as_ref(), cfg, Box::new(RealIo))
    }

    pub(crate) fn open_with_io(
        dir: &Path,
        cfg: Config,
        io: Box<dyn SegmentIo>,
    ) -> Result<(Self, OpenReport), JournalError> {
        cfg.validate()?;
        fs::create_dir_all(dir).map_err(|e| JournalError::io("create directory", dir, e))?;
        let lock = acquire_lock(dir)?;

        // The anchor directory is not created here: in installed mode the
        // installer creates it with its own access list, and a directory
        // that has gone missing must show as failing anchor writes, not be
        // re-created silently with inherited permissions.
        let anchor_path = cfg.checkpoint_file(dir);
        let (local_anchor, local_anchor_unreadable) = match read_optional_anchor(&anchor_path) {
            Ok(anchor) => (anchor, false),
            // The local anchor is a convenience and never a reason to refuse
            // to journal: whatever is wrong with the file (bad content, or
            // it cannot be read at all) is reported as an anomaly.
            Err(_) => (None, true),
        };
        let found = scan(dir, local_anchor.as_ref())?;
        if let Some(torn) = &found.torn {
            truncate_file(&torn.path, torn.keep_len)?;
        }

        let mut breaks = found.breaks;
        match found.anchor {
            AnchorStatus::TailTruncated { anchor_seq, last_seq } => breaks.push(BreakAt {
                segment: CHECKPOINT_FILE.to_string(),
                line: 0,
                seq: Some(anchor_seq),
                kind: BreakKind::LocalAnchorTailTruncated { anchor_seq, last_seq },
            }),
            AnchorStatus::Diverged { anchor_seq } => breaks.push(BreakAt {
                segment: CHECKPOINT_FILE.to_string(),
                line: 0,
                seq: Some(anchor_seq),
                kind: BreakKind::LocalAnchorDiverged { anchor_seq },
            }),
            AnchorStatus::NotProvided | AnchorStatus::Matches | AnchorStatus::BeforeRetained { .. } => {}
        }
        let mut anomalies = found.anomalies;
        if local_anchor_unreadable {
            anomalies.push(AnomalyAt {
                segment: CHECKPOINT_FILE.to_string(),
                line: 0,
                kind: AnomalyKind::LocalAnchorUnreadable,
            });
        }

        let broken = breaks.total > 0;
        let next_seq = if broken {
            // Never reuse a sequence number that a stored line, a segment
            // name or the local anchor already carries.
            let taken = local_anchor.as_ref().map_or(found.max_seq_seen, |a| found.max_seq_seen.max(a.seq));
            chain::next_seq(taken)
        } else {
            chain::next_seq(found.last_verified.seq)
        };

        let report = OpenReport {
            records: found.records,
            first_seq: found.first_seq,
            last_seq: found.last_verified.seq,
            head: found.last_verified.hash.clone(),
            next_seq,
            previous_run_closed_cleanly: found.clean_stop.unwrap_or(true),
            first_utc_ms: found.first_utc_ms,
            last_utc_ms: found.last_utc_ms,
            torn_tail: found.torn.is_some(),
            torn_bytes: found.torn.as_ref().map_or(0, |t| t.bytes),
            pruned_prefix: found.pruned_prefix,
            integrity: if broken {
                Integrity::Broken { breaks: breaks.items, total: breaks.total }
            } else {
                Integrity::Verified
            },
            anomalies: anomalies.items,
            anomalies_total: anomalies.total,
            local_anchor: found.anchor,
            segments: found.segments,
        };
        let writer = Self {
            dir: dir.to_path_buf(),
            anchor_path,
            cfg,
            io,
            _lock: lock,
            current: None,
            tail: found.tail,
            force_new_segment: broken,
            head: found.last_verified,
            head_utc_ms: found.last_utc_ms.unwrap_or(0),
            next_seq,
            unsynced: 0,
            first_unsynced_mono_ns: 0,
            since_checkpoint: found.since_checkpoint,
            last_checkpoint_seq: found.last_checkpoint_seq,
            auto_checkpoint: None,
            anchor_file_error: None,
            failure: None,
            witness: None,
            witness_error: None,
            witness_stats: WitnessStats::default(),
        };
        Ok((writer, report))
    }

    /// Attaches `witness`: from now on every checkpoint record (periodic,
    /// explicit and closing) is also stated to it, after `checkpoint.json`
    /// is replaced (see the [`witness`](crate::witness) module). Replaces
    /// a witness attached earlier; the counters keep counting.
    pub fn set_witness(&mut self, witness: Box<dyn Witness>) {
        self.witness = Some(witness);
    }

    /// Detaches the witness and hands it back; later checkpoints are not
    /// witnessed ([`WitnessWrite::NotAttached`]).
    pub fn take_witness(&mut self) -> Option<Box<dyn Witness>> {
        self.witness.take()
    }

    /// The error of the most recent witness call, or `None` if it succeeded
    /// (or none was made). Such an error does not fail the writer.
    pub fn witness_error(&self) -> Option<&WitnessError> {
        self.witness_error.as_ref()
    }

    /// How many checkpoints the witness took and how many it failed.
    pub fn witness_stats(&self) -> WitnessStats {
        self.witness_stats
    }

    /// Where this writer reads and replaces `checkpoint.json`: in
    /// [`Config::anchor_dir`] when set, in the journal directory otherwise.
    pub fn anchor_path(&self) -> &Path {
        &self.anchor_path
    }

    /// Appends one record: assigns `seq`, `prev` and `hash`, writes the line
    /// and applies the durability policy (see the
    /// [store documentation](crate::store)). `at` is the time of appending
    /// and should not go backwards between calls; `boot` and `generation`
    /// come from the [`Config`]. `policy_version` is stored as given: pass
    /// the policy store's version, which never exceeds 2^53 - 1.
    ///
    /// Returns the record exactly as stored. If the configured number of
    /// records since the last checkpoint is reached, a checkpoint record is
    /// appended right after it with the same `at` and `policy_version`; it is
    /// available from [`take_auto_checkpoint`](Self::take_auto_checkpoint).
    ///
    /// Errors that leave the writer usable and write nothing:
    /// [`JournalError::CheckpointBodyReserved`] (checkpoint bodies are
    /// written by the store only), [`JournalError::RecordTooLarge`],
    /// [`JournalError::SeqExhausted`]. Any I/O error is returned and puts the
    /// writer into the failed state, in which this method returns
    /// [`JournalError::WriterFailed`] at once. After an `Err` the record must
    /// be treated as not stored (it may still turn up at the next `open` if
    /// only its sync, or the automatic checkpoint after it, failed). `Ok` is
    /// never returned for a record that was not written in full.
    pub fn append(
        &mut self,
        body: RecordBody,
        at: Timestamp,
        policy_version: u64,
    ) -> Result<JournalRecord, JournalError> {
        self.ensure_active()?;
        if matches!(body, RecordBody::Checkpoint { .. }) {
            return Err(JournalError::CheckpointBodyReserved);
        }
        self.auto_checkpoint = None;
        let record = self.append_record(body, at, policy_version)?;
        let every = self.cfg.checkpoint_every_records;
        if every > 0 && self.since_checkpoint >= every {
            match self.append_checkpoint(at, policy_version) {
                Ok((checkpoint, file_result, _witnessed)) => {
                    self.anchor_file_error = file_result.err().map(|e| e.to_string());
                    self.auto_checkpoint = Some(checkpoint);
                }
                // The journal itself failed while writing the checkpoint.
                Err(e) if self.failure.is_some() => return Err(e),
                // The checkpoint could not even be attempted (the caller's
                // record took the last sequence number). The caller's record
                // is stored, so this call succeeded; the periodic checkpoint
                // is skipped.
                Err(_) => {}
            }
        }
        Ok(record)
    }

    /// The checkpoint record that the most recent [`append`](Self::append)
    /// added automatically, if it did. The slot is cleared by this call and
    /// by the next `append`, so call it after every `append` if the record is
    /// needed (for example to show it to connected clients).
    pub fn take_auto_checkpoint(&mut self) -> Option<JournalRecord> {
        self.auto_checkpoint.take()
    }

    /// Appends a checkpoint record now (synced before this returns) and
    /// replaces `checkpoint.json`. Returns what was written: the record
    /// exactly as stored, its anchor, and the outcome of replacing the file
    /// ([`Checkpointed`]), so that the caller never has to read the record
    /// back.
    ///
    /// `Ok` means the record is in the chain, **even when `checkpoint.json`
    /// could not be replaced**: that failure does not fail the journal (see
    /// *Checkpoints* in the [store documentation](crate::store)); it is in
    /// [`Checkpointed::anchor_file_error`] and in
    /// [`anchor_file_error`](Self::anchor_file_error), and the writer stays
    /// active. The same holds for the attached witness
    /// ([`Checkpointed::witness`], [`witness_error`](Self::witness_error)).
    ///
    /// `Err` means no checkpoint record was handed to the operating system in
    /// full: [`JournalError::WriterFailed`], [`JournalError::SeqExhausted`],
    /// or the [`JournalError::Io`] of a failed write or sync (which puts the
    /// writer into the failed state, as for [`append`](Self::append); after a
    /// failed sync the line may still turn up at the next `open`).
    pub fn checkpoint(&mut self, at: Timestamp, policy_version: u64) -> Result<Checkpointed, JournalError> {
        self.ensure_active()?;
        self.auto_checkpoint = None;
        let (record, file_result, witness) = self.append_checkpoint(at, policy_version)?;
        let anchor = Anchor { seq: record.seq, hash: record.hash.clone(), utc_ms: record.at.utc_ms };
        let anchor_file_error = file_result.err();
        self.anchor_file_error = anchor_file_error.as_ref().map(ToString::to_string);
        Ok(Checkpointed { record, anchor, anchor_file_error, witness })
    }

    /// Syncs outstanding records and writes the anchor of the current head
    /// (the newest record) to `path`, atomically. Meant for a place outside
    /// the journal directory that a tamperer cannot reach, such as removable
    /// media: only such an anchor makes removal of the newest records
    /// detectable. No record is appended.
    ///
    /// The file has the same format as `checkpoint.json` and is read back
    /// with [`read_anchor`](crate::store::read_anchor) for
    /// [`verify_dir`](crate::store::verify_dir).
    ///
    /// A failure to write `path` is returned as [`JournalError::Io`] and does
    /// not fail the writer; a failure to sync the journal does.
    pub fn export_checkpoint(&mut self, path: impl AsRef<Path>) -> Result<Anchor, JournalError> {
        self.sync()?;
        let anchor = self.head_anchor();
        write_anchor(path, &anchor)?;
        Ok(anchor)
    }

    /// Makes every appended record durable now.
    pub fn sync(&mut self) -> Result<(), JournalError> {
        self.ensure_active()?;
        if self.unsynced > 0 {
            self.sync_segment()?;
        }
        Ok(())
    }

    /// Applies the time rule of the durability policy without appending:
    /// syncs if the oldest unsynced record is at least
    /// [`Config::sync_every_ms`] old at `now` (monotonic clock). Returns
    /// whether a sync was performed. Call it from a timer so that a quiet
    /// period does not leave the last observations unsynced.
    pub fn sync_if_due(&mut self, now: Timestamp) -> Result<bool, JournalError> {
        self.ensure_active()?;
        if self.unsynced == 0 {
            return Ok(false);
        }
        let age_ns = now.mono_ns.saturating_sub(self.first_unsynced_mono_ns);
        if age_ns < self.cfg.sync_every_ms.saturating_mul(1_000_000) {
            return Ok(false);
        }
        self.sync_segment()?;
        Ok(true)
    }

    /// Ends the run in an orderly way: appends a final checkpoint record,
    /// syncs, and replaces `checkpoint.json`. Returns the anchor of that
    /// record — the value to keep elsewhere if the next start should be able
    /// to prove that nothing was removed in between.
    ///
    /// Append the `ServiceStop` record *before* calling this: the next
    /// `open` reports a clean shutdown when the last record that is not a
    /// checkpoint is a `ServiceStop`.
    ///
    /// Errors as for [`checkpoint`](Self::checkpoint), and in addition the
    /// [`JournalError::Io`] of replacing `checkpoint.json` when only that
    /// failed: the closing record is then in the chain, but the local anchor
    /// file still names an older checkpoint. The writer is consumed either
    /// way. A failure of the attached witness does **not** make `close`
    /// fail and is not reported by it. Use [`checkpoint`](Self::checkpoint)
    /// and drop the writer instead when the closing record itself, or the
    /// witness outcome of the closing checkpoint, is needed.
    pub fn close(mut self, at: Timestamp, policy_version: u64) -> Result<Anchor, JournalError> {
        let written = self.checkpoint(at, policy_version)?;
        match written.anchor_file_error {
            None => Ok(written.anchor),
            Some(error) => Err(error),
        }
    }

    /// Whether the writer accepts records.
    pub fn state(&self) -> WriterState {
        if self.failure.is_some() { WriterState::Failed } else { WriterState::Active }
    }

    /// Text of the I/O error that put the writer into the failed state.
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// Text of the error of the most recent attempt to replace
    /// `checkpoint.json`, or `None` if that attempt succeeded (or none was
    /// made). Such an error does not fail the writer.
    pub fn anchor_file_error(&self) -> Option<&str> {
        self.anchor_file_error.as_deref()
    }

    /// The head of the chain: `seq` and `hash` of the newest record handed
    /// to the operating system by this writer, or of the last verified
    /// stored record before the first append. These are the values for
    /// `Heartbeat::journal_seq` and `Heartbeat::journal_head`.
    pub fn head(&self) -> &ChainPoint {
        &self.head
    }

    /// The head as an [`Anchor`] (with the wall clock of the head record; 0
    /// for an empty journal). The head record is durable only after a sync.
    pub fn head_anchor(&self) -> Anchor {
        Anchor { seq: self.head.seq, hash: self.head.hash.clone(), utc_ms: self.head_utc_ms }
    }

    /// The sequence number the next record will get; `None` when sequence
    /// numbers are exhausted.
    pub fn next_seq(&self) -> Option<u64> {
        self.next_seq
    }

    /// Number of appended records that have not been synced yet.
    pub fn unsynced_records(&self) -> u32 {
        self.unsynced
    }

    /// The journal directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Sequence number of the newest checkpoint record: the last one `open`
    /// found stored, or the last one this writer appended. `None` when the
    /// journal has none.
    pub fn last_checkpoint_seq(&self) -> Option<u64> {
        self.last_checkpoint_seq
    }

    /// Retention while this writer is open: [`prune_protecting`] on the
    /// journal directory with the newest checkpoint record protected
    /// ([`last_checkpoint_seq`](Self::last_checkpoint_seq)). The segment the
    /// writer appends to is the newest one and is never removed; neither is
    /// the segment holding the newest checkpoint, so `checkpoint.json` keeps
    /// naming a stored record.
    ///
    /// Nothing is appended: the caller journals what was removed (the
    /// service writes `RecordBody::JournalPruned` from the report). The
    /// removed segments were synced when the writer left them.
    ///
    /// Errors: [`JournalError::WriterFailed`] in the failed state (nothing
    /// is removed, because the removal could not be journaled), otherwise
    /// those of [`prune`](crate::store::prune()). A failed prune does not fail
    /// the writer.
    pub fn prune(&mut self, keep_bytes: u64) -> Result<PruneReport, JournalError> {
        self.ensure_active()?;
        prune_protecting(&self.dir, keep_bytes, self.last_checkpoint_seq)
    }

    fn ensure_active(&self) -> Result<(), JournalError> {
        match &self.failure {
            None => Ok(()),
            Some(cause) => Err(JournalError::WriterFailed { cause: cause.clone() }),
        }
    }

    /// Enters the failed state because of `error` and hands it back.
    fn fail(&mut self, error: JournalError) -> JournalError {
        self.failure = Some(error.to_string());
        self.current = None;
        error
    }

    fn sync_segment(&mut self) -> Result<(), JournalError> {
        if let Some(segment) = self.current.as_mut()
            && let Err(e) = segment.file.sync_data()
        {
            let error = JournalError::io("sync segment", &segment.path, e);
            return Err(self.fail(error));
        }
        self.unsynced = 0;
        Ok(())
    }

    /// Makes `self.current` the segment that record `seq` goes into.
    fn prepare_segment(&mut self, seq: u64) -> Result<(), JournalError> {
        if let Some(segment) = self.current.as_mut()
            && segment.len >= self.cfg.max_segment_bytes
        {
            // The finished segment is made durable before a newer one
            // exists, so that only the newest segment can have a torn tail.
            segment.file.sync_data().map_err(|e| JournalError::io("sync segment", &segment.path, e))?;
            self.unsynced = 0;
            self.current = None;
        }
        if self.current.is_some() {
            return Ok(());
        }
        let max = self.cfg.max_segment_bytes;
        let force_new = self.force_new_segment;
        let reuse = self.tail.take().filter(|tail| {
            !force_new && if tail.has_records { tail.len < max } else { tail.len == 0 && tail.first_seq == seq }
        });
        let segment = match reuse {
            Some(tail) => {
                let file =
                    self.io.open_existing(&tail.path).map_err(|e| JournalError::io("open segment", &tail.path, e))?;
                OpenSegment { file, path: tail.path, len: tail.len }
            }
            None => {
                let path = self.dir.join(segment_file_name(seq));
                let file = self.io.create(&path).map_err(|e| JournalError::io("create segment", &path, e))?;
                OpenSegment { file, path, len: 0 }
            }
        };
        self.current = Some(segment);
        self.force_new_segment = false;
        Ok(())
    }

    /// Seals and writes one record of any body type.
    fn append_record(
        &mut self,
        body: RecordBody,
        at: Timestamp,
        policy_version: u64,
    ) -> Result<JournalRecord, JournalError> {
        let seq = self.next_seq.ok_or(JournalError::SeqExhausted)?;
        let urgent = !matches!(body, RecordBody::Observation { .. });
        let is_checkpoint = matches!(body, RecordBody::Checkpoint { .. });
        let parts =
            RecordParts { boot: self.cfg.boot.clone(), generation: self.cfg.generation, at, policy_version, body };
        let record = chain::seal_at(seq, &self.head.hash, parts)?;
        let mut line = serde_json::to_vec(&record).map_err(|e| JournalError::Encode { reason: e.to_string() })?;
        if line.len() > MAX_RECORD_BYTES {
            return Err(JournalError::RecordTooLarge { bytes: line.len(), max: MAX_RECORD_BYTES });
        }
        line.push(b'\n');

        if let Err(e) = self.prepare_segment(seq) {
            return Err(self.fail(e));
        }
        let Some(segment) = self.current.as_mut() else {
            // `prepare_segment` returned Ok, so a segment is open; this arm
            // only keeps the function free of panics.
            let error = JournalError::WriterFailed { cause: "no segment is open".to_string() };
            return Err(self.fail(error));
        };
        if let Err(e) = segment.file.write_all(&line) {
            let error = JournalError::io("write segment", &segment.path, e);
            return Err(self.fail(error));
        }
        segment.len = segment.len.saturating_add(line.len() as u64);

        // The whole line is with the operating system: the chain advances.
        self.head = ChainPoint::of(&record);
        self.head_utc_ms = at.utc_ms;
        self.next_seq = chain::next_seq(seq);
        self.since_checkpoint = if is_checkpoint { 0 } else { self.since_checkpoint.saturating_add(1) };
        if is_checkpoint {
            self.last_checkpoint_seq = Some(seq);
        }

        if self.unsynced == 0 {
            self.first_unsynced_mono_ns = at.mono_ns;
        }
        self.unsynced = self.unsynced.saturating_add(1);
        let age_ns = at.mono_ns.saturating_sub(self.first_unsynced_mono_ns);
        let due = urgent
            || self.unsynced >= self.cfg.sync_every_records.max(1)
            || age_ns >= self.cfg.sync_every_ms.saturating_mul(1_000_000);
        if due {
            self.sync_segment()?;
        }
        Ok(record)
    }

    /// Appends a checkpoint record (synced by the durability policy), then
    /// tries to replace `checkpoint.json`, then states the anchor to the
    /// attached witness. The outer error is a journal failure; the inner
    /// results are the outcomes for the anchor file and for the witness,
    /// neither of which fails the journal.
    fn append_checkpoint(
        &mut self,
        at: Timestamp,
        policy_version: u64,
    ) -> Result<(JournalRecord, Result<(), JournalError>, WitnessWrite), JournalError> {
        let body = RecordBody::Checkpoint { records: self.head.seq, head: self.head.hash.clone() };
        let record = self.append_record(body, at, policy_version)?;
        let anchor = Anchor { seq: record.seq, hash: record.hash.clone(), utc_ms: record.at.utc_ms };
        let file_result = write_anchor(&self.anchor_path, &anchor);
        let witnessed = self.witness_checkpoint(&anchor);
        Ok((record, file_result, witnessed))
    }

    /// States `anchor` to the attached witness and keeps the outcome.
    fn witness_checkpoint(&mut self, anchor: &Anchor) -> WitnessWrite {
        let Some(witness) = self.witness.as_mut() else {
            return WitnessWrite::NotAttached;
        };
        match witness.record(anchor) {
            Ok(()) => {
                self.witness_error = None;
                self.witness_stats.recorded = self.witness_stats.recorded.saturating_add(1);
                WitnessWrite::Recorded
            }
            Err(error) => {
                self.witness_error = Some(error.clone());
                self.witness_stats.failed = self.witness_stats.failed.saturating_add(1);
                WitnessWrite::Failed(error)
            }
        }
    }
}

impl Drop for JournalWriter {
    fn drop(&mut self) {
        if self.failure.is_none()
            && self.unsynced > 0
            && let Some(segment) = self.current.as_mut()
        {
            // Best effort: there is nobody left to report an error to.
            let _ = segment.file.sync_data();
        }
    }
}
