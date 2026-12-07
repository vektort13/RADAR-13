//! File-backed, append-only journal in one directory.
//!
//! Only `std::fs` is used: no Windows API, no background threads.
//!
//! # Directory layout
//!
//! | File | Content |
//! |---|---|
//! | `journal-<first_seq as 20 decimal digits>.jsonl` | A *segment*: one record per line, each line the compact JSON of a `JournalRecord` followed by one line feed. The number in the name is the `seq` of the segment's first record. |
//! | `checkpoint.json` | The local [`Anchor`] `{seq, hash, utc_ms}` of the newest checkpoint record. Replaced atomically (temporary file, then rename). Kept in the *anchor directory* ([`Config::anchor_dir`]), which is the journal directory unless configured otherwise. |
//! | `prune-anchor.json` | Present after retention removed old segments: the [`Anchor`] of the last removed record. Always in the journal directory. |
//! | `journal.lock` | Empty file on which the open writer holds an exclusive operating-system lock. Always in the journal directory. |
//!
//! Other files are ignored. Segments are ordered by the number in their name.
//!
//! # Writing ([`JournalWriter`])
//!
//! `append` seals the record (`chain::seal_at`: next `seq`, `prev` = hash of
//! the head), encodes it as one line and hands the whole line to the
//! operating system with a single write. A record is durable only after a
//! `sync_data`; when that happens is the durability policy:
//!
//! * `Policy`, `ServiceStart`, `ServiceStop` and `Checkpoint` bodies are
//!   synced before `append` returns;
//! * `Observation` bodies are synced when [`Config::sync_every_records`]
//!   unsynced records have accumulated or when the monotonic time between the
//!   oldest unsynced record and the record being appended reaches
//!   [`Config::sync_every_ms`];
//! * [`JournalWriter::sync`] syncs unconditionally and
//!   [`JournalWriter::sync_if_due`] lets a timer apply the time rule while
//!   nothing is being appended.
//!
//! A crash or power loss can therefore lose up to `sync_every_records`
//! observation records or `sync_every_ms` of them, whichever is smaller — but
//! never a policy change or a start/stop marker that `append` reported as
//! written.
//!
//! **Rotation.** Before a record is written, a segment whose size has reached
//! [`Config::max_segment_bytes`] is synced and closed and a new segment named
//! after the record's `seq` is created. A segment thus exceeds the limit by at
//! most one record.
//!
//! **Failure.** Any I/O error while writing or syncing a segment makes
//! `append` return the error and puts the writer into the *failed* state:
//! every later `append` fails immediately with
//! [`JournalError::WriterFailed`] without touching the disk. The writer never
//! reports success for a record that was not handed to the operating system
//! in full. An `Err` from `append` means "do not count on this record": after
//! a failed sync the line may nevertheless be in the file, and after a failed
//! write a partial line may be — the next `open` finds out (see below).
//!
//! **Checkpoints.** After every [`Config::checkpoint_every_records`]
//! non-checkpoint records, and on [`JournalWriter::close`], the writer appends
//! a `RecordBody::Checkpoint { records, head }` where `records` is the `seq`
//! and `head` the hash of the record before the checkpoint record, syncs it,
//! and then replaces `checkpoint.json` with the anchor of the checkpoint
//! record itself. Because the record is synced before the file is written,
//! `checkpoint.json` never names a record that a crash could have lost.
//! Failure to write `checkpoint.json` does **not** fail the journal (the
//! record is in the chain; anti-virus scanners do hold such files open): it
//! is reported by [`JournalWriter::anchor_file_error`], by
//! [`Checkpointed::anchor_file_error`] of an explicit
//! [`JournalWriter::checkpoint`] (which returns the record it wrote, so the
//! caller never reads it back) and as the error of [`JournalWriter::close`].
//! An automatic checkpoint record is handed out by
//! [`JournalWriter::take_auto_checkpoint`].
//!
//! **Witness.** When a [`Witness`](crate::witness::Witness) is attached
//! ([`JournalWriter::set_witness`]), every checkpoint — periodic, explicit
//! and closing — is then also stated to it, whatever happened to
//! `checkpoint.json`. A witness failure never fails the journal or `close`:
//! it is returned in [`Checkpointed::witness`], kept by
//! [`JournalWriter::witness_error`] until the next success and counted in
//! [`JournalWriter::witness_stats`]. See [`witness`](crate::witness).
//!
//! # Opening ([`JournalWriter::open`])
//!
//! 1. Create the directory if needed and take the lock (a second writer gets
//!    [`JournalError::Locked`]).
//! 2. Read every segment in order and verify every record (next section).
//! 3. **Torn tail.** If the last line of the last segment has no trailing
//!    line feed, or does not parse as a record, it is the residue of a write
//!    that a crash interrupted: the file is truncated to the end of the last
//!    complete line and `OpenReport::torn_tail` is set. This is the only case
//!    in which `open` removes bytes.
//! 4. Compare with `checkpoint.json` of the anchor directory when it exists
//!    (`OpenReport::local_anchor`). A file that exists but cannot be used is
//!    an anomaly; a missing file or a missing anchor directory is simply "no
//!    anchor".
//! 5. If no break was found the writer continues the chain: the next record
//!    gets `last_seq + 1` and goes into the last segment (or a new one when
//!    that is full).
//! 6. If any break was found (`Integrity::Broken`) the old files are left
//!    exactly as they are and the writer does **not** append to them: the
//!    next record starts a new segment, its `prev` is the hash of the last
//!    record that verified, and its `seq` is one more than the largest
//!    sequence number seen anywhere (records, segment names, anchors), so
//!    that no sequence number is ever used twice. The caller is expected to
//!    expose `Broken` as `SourceState::IntegrityUnverified`.
//!
//! # Verification ([`verify_dir`], also step 2 of opening)
//!
//! The verifier walks all lines of all segments in order and keeps an
//! *expected position* (`ChainPoint`). It starts at the genesis position, or
//! at the prune anchor when `prune-anchor.json` exists. For every line:
//!
//! * A line that is not terminated by a line feed, is longer than
//!   [`MAX_RECORD_BYTES`], or does not parse as a `JournalRecord` is
//!   [`BreakKind::Unreadable`] — unless it is the last line of the last
//!   segment, which is the torn tail.
//! * A parsed record is checked in this order and the first failure is
//!   reported: schema, hash format, own hash (`chain::verify_self`); then
//!   that the stored line is byte-for-byte the canonical encoding of the
//!   record ([`BreakKind::NonCanonical`] — so added fields, reordered keys or
//!   extra white space are detected even though they do not change the
//!   hash); then position (`chain::check_link`: sequence gap, wrong `prev`).
//! * The first record of a segment must carry the `seq` in the file name
//!   ([`BreakKind::SegmentNameMismatch`]).
//! * **Resynchronisation.** After a break the verifier continues from what is
//!   actually stored (the broken record's own `seq` and `hash`; after an
//!   unreadable line or a malformed hash, from the next record that is valid
//!   on its own). One damaged record therefore yields one break, not one per
//!   following record — except that altering a record's `hash` text also
//!   breaks the next record's `prev`.
//! * **Re-anchor.** The first line of a segment may, instead of following the
//!   record stored before it, have `prev` equal to the hash of the *last
//!   record that verified* and a `seq` larger than every `seq` before it.
//!   That is what the writer produces in step 6 above; it is accepted and
//!   reported as [`AnomalyKind::Reanchored`], not as a break.
//! * Time going backwards is an anomaly ([`AnomalyKind::Time`]), never a break.
//!
//! Reports list at most [`MAX_REPORTED`] breaks and anomalies each (the
//! first ones) together with the total count.
//!
//! # What verification proves
//!
//! * **Without any anchor:** every stored record is unmodified and in order,
//!   *provided the hashes after a change were not recomputed*. The hash has no
//!   key; whoever can write the directory can alter a record and recompute
//!   all later hashes, and the result verifies. Verification without an
//!   anchor is a check against corruption, truncated copies, hand edits and
//!   naive tampering.
//! * **With an anchor kept where the tamperer cannot write it**
//!   ([`JournalWriter::export_checkpoint`], e.g. removable media): the
//!   history up to the anchored record is exactly the one that existed when
//!   the anchor was taken ([`AnchorStatus::Matches`] and no breaks at or
//!   before the anchor), or the difference is reported —
//!   [`AnchorStatus::Diverged`] for a rewritten history,
//!   [`AnchorStatus::TailTruncated`] when the newest records are gone.
//!   Records written after the anchor are covered only by the next anchor.
//! * **Removal of the newest records** leaves a shorter valid chain and is
//!   detected **only** against an anchor. `checkpoint.json` inside the
//!   journal directory catches accidents and tools that do not know about
//!   it; in a separate anchor directory that the tamperer cannot write it is
//!   an anchor out of reach (next section).
//! * **A rollback of the whole directory including `checkpoint.json`** to an
//!   earlier state is not detectable locally, by construction. With a
//!   separate anchor directory, a rollback of the journal directory alone is
//!   detected at `open` as [`BreakKind::LocalAnchorTailTruncated`] (or
//!   [`BreakKind::LocalAnchorDiverged`]).
//! * **Retention is indistinguishable from deletion of the oldest records.**
//!   `prune-anchor.json` lives in the same directory; `pruned_prefix` says
//!   the beginning is absent, not who removed it. An external anchor older
//!   than the retained records cannot be checked any more
//!   ([`AnchorStatus::BeforeRetained`]).
//! * **Checkpoint events of a witness** are compared by
//!   [`verify_witness`](crate::witness::verify_witness); what they prove is
//!   in [`witness`](crate::witness).
//!
//! # The anchor directory ([`Config::anchor_dir`])
//!
//! 1. `None` (the default, used by the developer service) keeps
//!    `checkpoint.json` in the journal directory, as before the setting
//!    existed.
//! 2. `Some(dir)` keeps it in `dir`; the installed service passes
//!    `%ProgramData%\RADAR-13\anchor`, which the installer creates with its
//!    own access list (SYSTEM full control, Administrators read only,
//!    inheritance off) apart from the journal directory. Only
//!    `checkpoint.json` moves: `prune-anchor.json` and `journal.lock` belong
//!    to the journal directory.
//! 3. The path must be absolute (`open` refuses a relative one with
//!    [`JournalError::InvalidConfig`], before it touches the disk).
//! 4. The writer never creates the directory. If it is missing, `open` finds
//!    no anchor and every checkpoint reports an anchor file error (the
//!    journal goes on; nothing falls back to the journal directory). Creating
//!    it silently would give it inherited permissions.
//!
//! What the separation proves is bounded by those permissions, which this
//! crate neither sets nor checks: an account that can write the anchor
//! directory (SYSTEM, or an administrator who takes ownership of it) can roll
//! back both directories together, and that is again undetectable locally.
//!
//! # Retention ([`prune()`])
//!
//! While the segments together are larger than `keep_bytes` and more than one
//! segment exists, the oldest segment is removed: first `prune-anchor.json`
//! is replaced with the anchor of the segment's last record, then the file is
//! deleted. A crash between the two steps leaves a segment that the anchor
//! already covers; verification accepts that ([`AnomalyKind::PruneLeftover`])
//! and the next `prune` removes it. The newest segment is never removed, so
//! pruning is safe while a writer is open. Pruning removes evidence,
//! including evidence of breaks inside the removed segments.
//!
//! [`prune_protecting`] also never removes the segment holding a given
//! record, nor any later one. The writer's own
//! [`JournalWriter::prune`] protects the newest checkpoint record that way,
//! so `checkpoint.json` always names a record that is still stored. The
//! [`PruneReport`] says which sequence numbers were removed (by segment
//! names) and which record is the first kept one; the chain verifies from it
//! on, because its `prev` is the hash of the prune anchor. Nothing in this
//! crate prunes by itself: the service calls `JournalWriter::prune` from its
//! housekeeping (hourly, and sooner after many appended records; it removes
//! only above a size limit) and journals what was removed as
//! `RecordBody::JournalPruned`, also when the call stopped on an error after
//! a removal ([`PruneReport::stopped_by`]).
//!
//! # Reading forwards ([`read_forward`])
//!
//! `read_forward(dir, after_seq, limit)` returns the next page of records
//! **oldest first**, after the cursor `after_seq` (0 = the beginning), and
//! verifies as it goes: every line after the cursor is checked exactly as in
//! *Verification* above, only records that verify are returned, and the
//! breaks, anomalies and torn tail found are part of the page
//! ([`ForwardPage`]). The page's `next_after_seq` is the cursor of the next
//! call; `more == false` means the end of the stored journal was reached.
//! Reading the whole retained journal is a loop from 0 until `more` is
//! `false`. How the cursor is resolved ([`ForwardStart`]), what a resumed
//! walk does and does not check, and its cost are in the documentation of
//! [`read_forward`].
//!
//! # Queries ([`read_page`])
//!
//! Pages are read newest first by scanning segments from the end. Queries do
//! not verify the chain; unparsable lines are skipped and counted.
//!
//! A page is cut by a [`PageLimit`]: a number of records **and** a number of
//! encoded bytes, whichever is reached first, so that a page always fits the
//! reply it is sent in. The byte count is the size of the page's records as
//! this build encodes them, joined by commas — exactly what stands between
//! `[` and `]` of a compact JSON array. [`PageLimit::for_events_reply`] is
//! the limit of one `ServerMessage::Events`: at most
//! `r13_model::MAX_EVENTS_PER_REPLY` records and at most
//! `r13_model::MAX_FRAME_BYTES` minus [`EVENTS_REPLY_ENVELOPE_BYTES`] bytes.
//! The exact rules are in the documentation of [`read_page`].
//!
//! # Sequence numbers
//!
//! `seq` starts at 1 and grows by one per record up to
//! [`MAX_SEQ`](crate::chain::MAX_SEQ) = 2^53 - 1, the largest integer the
//! JavaScript front-end reads exactly. After a break the writer continues
//! above the largest sequence number any stored line, segment name or anchor
//! claims; if that claim is `MAX_SEQ` or more, sequence numbers are exhausted
//! and every `append` fails with [`JournalError::SeqExhausted`]. Whoever can
//! write the directory can therefore stop the journal by planting such a
//! line; that shows as `Integrity::Broken` at `open` and as the failing
//! `append`, never as a silently rounded number.
//!
//! # Limits
//!
//! * Line length: [`MAX_RECORD_BYTES`]; number of segments: [`MAX_SEGMENTS`];
//!   reported breaks/anomalies: [`MAX_REPORTED`] (per report and per forward
//!   page); page size: [`MAX_PAGE_LIMIT`] records and the caller's byte
//!   budget, for [`read_page`] and [`read_forward`] alike.
//! * Reading does not enforce the number rules of `r13_model::wire` on what
//!   is stored: a planted line whose `seq`, `generation` or `policy_version`
//!   exceeds 2^53 - 1 parses, is verified like any other line (it normally
//!   fails as a hash mismatch or a sequence gap) and is returned by
//!   [`read_page`] as stored ([`read_forward`] returns it only if it
//!   verifies).
//! * Directory entries are not fsynced (not possible through `std` on
//!   Windows): creation, rename and truncation rely on NTFS metadata
//!   journaling.
//! * The record hash covers the *typed* record re-encoded by this build, so a
//!   change to how `r13-model` serialises any record type invalidates every
//!   journal written before it, even if old lines still parse. Such a change
//!   needs a `JOURNAL_SCHEMA` bump and a migration.

mod anchor;
mod forward;
mod prune;
mod query;
mod scan;
mod segment;
mod writer;

#[cfg(test)]
pub(crate) mod testdir;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use r13_model::wire::MAX_SAFE_JSON_INT;
use r13_model::{BootId, reason};

use crate::chain::{ChainAnomaly, ChainBreak};
use crate::error::JournalError;

pub use anchor::{Anchor, read_anchor, write_anchor};
pub use forward::{ForwardPage, ForwardStart, read_forward};
pub use prune::{PruneReport, prune, prune_protecting};
pub use query::{
    EVENTS_REPLY_ENVELOPE_BYTES, MIN_GUARANTEED_PAGE_BYTES, Page, PageLimit, VerifyReport, read_page, verify_dir,
};
pub(crate) use scan::scan_with_lookup;
pub use segment::segment_file_name;
pub use writer::{Checkpointed, JournalWriter, WriterState};

/// Name of the local anchor file inside the anchor directory
/// ([`Config::anchor_dir`]; the journal directory by default).
pub const CHECKPOINT_FILE: &str = "checkpoint.json";

/// Name of the file that records where retention cut the journal.
pub const PRUNE_ANCHOR_FILE: &str = "prune-anchor.json";

/// Name of the lock file held by the open writer.
pub const LOCK_FILE: &str = "journal.lock";

/// Longest accepted record line in bytes, excluding the line feed. A record
/// that encodes longer is refused by `append`; a longer line found on disk is
/// unreadable. The reader never buffers more than this per line.
pub const MAX_RECORD_BYTES: usize = 256 * 1024;

/// Largest number of segment files the store indexes. A directory with more
/// is refused with [`JournalError::TooManySegments`].
pub const MAX_SEGMENTS: usize = 100_000;

/// Largest number of breaks, and of anomalies, listed in one report. Further
/// ones are counted but not listed.
pub const MAX_REPORTED: usize = 64;

/// Largest page [`read_page`] and [`read_forward`] return; a larger `limit`
/// is clamped to it.
pub const MAX_PAGE_LIMIT: usize = 4096;

/// Default of [`Config::max_segment_bytes`]: 16 MiB.
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;

/// Default of [`Config::sync_every_records`].
pub const DEFAULT_SYNC_EVERY_RECORDS: u32 = 64;

/// Default of [`Config::sync_every_ms`].
pub const DEFAULT_SYNC_EVERY_MS: u64 = 1_000;

/// Default of [`Config::checkpoint_every_records`].
pub const DEFAULT_CHECKPOINT_EVERY_RECORDS: u64 = 1_000;

/// Settings of a [`JournalWriter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Boot identifier stamped on every record this writer appends.
    pub boot: BootId,
    /// Service start generation stamped on every record this writer appends:
    /// the value of `Heartbeat::generation`, within `1..=2^53-1`
    /// (`r13_model::wire::MAX_SAFE_JSON_INT`). `open` refuses any other value
    /// with [`JournalError::InvalidConfig`], because the number is stored as
    /// a JSON number and must reach a JavaScript reader exactly.
    pub generation: u64,
    /// A segment is closed once its size has reached this many bytes. Must be
    /// at least 1.
    pub max_segment_bytes: u64,
    /// Observation records are synced at the latest when this many are
    /// unsynced. 0 and 1 both mean "sync every record".
    pub sync_every_records: u32,
    /// Observation records are synced at the latest when the oldest unsynced
    /// one is this many milliseconds old (by the monotonic clock of the
    /// timestamps passed to `append`). 0 means "sync every record".
    pub sync_every_ms: u64,
    /// A checkpoint record is appended after this many non-checkpoint
    /// records. 0 disables periodic checkpoints (closing still writes one).
    pub checkpoint_every_records: u64,
    /// The anchor directory: where `checkpoint.json` is read at `open` and
    /// replaced at every checkpoint. `None` (the default, and what the
    /// developer service uses) is the journal directory itself. The
    /// installed service passes `%ProgramData%\RADAR-13\anchor`. Must be an
    /// absolute path; the writer never creates it (see *The anchor
    /// directory* in the [module documentation](self)).
    pub anchor_dir: Option<PathBuf>,
}

impl Config {
    /// A configuration with the default sizes and intervals for a writer that
    /// runs in boot `boot` as service generation `generation`. The local
    /// anchor lives in the journal directory.
    pub fn new(boot: BootId, generation: u64) -> Self {
        Self {
            boot,
            generation,
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            sync_every_records: DEFAULT_SYNC_EVERY_RECORDS,
            sync_every_ms: DEFAULT_SYNC_EVERY_MS,
            checkpoint_every_records: DEFAULT_CHECKPOINT_EVERY_RECORDS,
            anchor_dir: None,
        }
    }

    /// The same configuration with `checkpoint.json` kept in `dir` instead
    /// of the journal directory.
    pub fn with_anchor_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.anchor_dir = Some(dir.into());
        self
    }

    /// The path of `checkpoint.json` for the journal in `journal_dir`:
    /// inside [`Config::anchor_dir`] when it is set, inside `journal_dir`
    /// otherwise.
    pub fn checkpoint_file(&self, journal_dir: &Path) -> PathBuf {
        self.anchor_dir.as_deref().unwrap_or(journal_dir).join(CHECKPOINT_FILE)
    }

    pub(crate) fn validate(&self) -> Result<(), JournalError> {
        if self.max_segment_bytes == 0 {
            return Err(JournalError::InvalidConfig { reason: "max_segment_bytes must be at least 1" });
        }
        if self.generation == 0 || self.generation > MAX_SAFE_JSON_INT {
            return Err(JournalError::InvalidConfig { reason: "generation must be within 1..=2^53-1" });
        }
        if self.anchor_dir.as_deref().is_some_and(|dir| !dir.is_absolute()) {
            return Err(JournalError::InvalidConfig { reason: "anchor_dir must be an absolute path" });
        }
        Ok(())
    }
}

/// What is wrong at one place of a stored journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BreakKind {
    /// A parsed record failed a chain check.
    Chain(ChainBreak),
    /// A line that is not a record: not terminated, longer than
    /// [`MAX_RECORD_BYTES`], not JSON, or JSON of another shape. (The last
    /// line of the last segment is the torn tail instead.)
    Unreadable,
    /// The record parses and its hash is right, but the stored line is not
    /// byte-for-byte what the writer produces for that record: something was
    /// added to or rearranged in the line.
    NonCanonical,
    /// The first record of a segment does not carry the sequence number that
    /// the file name states: the file was renamed, or its beginning replaced.
    SegmentNameMismatch {
        /// The number in the file name.
        name_seq: u64,
        /// The `seq` of the first record in the file.
        first_seq: u64,
    },
    /// `prune-anchor.json` exists but cannot be used, so the beginning of the
    /// retained chain could not be checked against it.
    PruneAnchorUnreadable,
    /// A segment that an interrupted prune left behind contains the record
    /// named by `prune-anchor.json`, with a different hash.
    PruneAnchorMismatch {
        /// The `seq` stated by the prune anchor.
        anchor_seq: u64,
    },
    /// `checkpoint.json` names a record newer than anything stored: the
    /// newest records are gone. Reported by `open` only.
    LocalAnchorTailTruncated {
        /// The `seq` stated by `checkpoint.json`.
        anchor_seq: u64,
        /// The largest `seq` found in the segments.
        last_seq: u64,
    },
    /// The stored record with the `seq` named by `checkpoint.json` has a
    /// different hash (or is missing while later records exist). Reported by
    /// `open` only.
    LocalAnchorDiverged {
        /// The `seq` stated by `checkpoint.json`.
        anchor_seq: u64,
    },
}

impl BreakKind {
    /// Stable machine-readable code from [`r13_model::reason`], suitable as a
    /// health reason: the `ChainBreak` codes, or `journal.unreadable_line`,
    /// `journal.non_canonical_line`, `journal.segment_name_mismatch`,
    /// `journal.prune_anchor_unreadable`, `journal.prune_anchor_mismatch`,
    /// `journal.tail_truncated`, `journal.anchor_diverged`.
    pub const fn code(&self) -> &'static str {
        match self {
            BreakKind::Chain(b) => b.code(),
            BreakKind::Unreadable => reason::JOURNAL_UNREADABLE_LINE,
            BreakKind::NonCanonical => reason::JOURNAL_NON_CANONICAL_LINE,
            BreakKind::SegmentNameMismatch { .. } => reason::JOURNAL_SEGMENT_NAME_MISMATCH,
            BreakKind::PruneAnchorUnreadable => reason::JOURNAL_PRUNE_ANCHOR_UNREADABLE,
            BreakKind::PruneAnchorMismatch { .. } => reason::JOURNAL_PRUNE_ANCHOR_MISMATCH,
            BreakKind::LocalAnchorTailTruncated { .. } => reason::JOURNAL_TAIL_TRUNCATED,
            BreakKind::LocalAnchorDiverged { .. } => reason::JOURNAL_ANCHOR_DIVERGED,
        }
    }
}

/// A break with its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakAt {
    /// File name (not path) of the segment or anchor file concerned.
    pub segment: String,
    /// 1-based line number inside the segment; 0 when the break concerns a
    /// whole file (an anchor file).
    pub line: u64,
    /// The `seq` the record at that line claims, when the line parsed. Note
    /// that for an altered record the claim itself may be the altered part;
    /// `segment` and `line` always locate the stored bytes.
    pub seq: Option<u64>,
    /// What is wrong.
    pub kind: BreakKind,
}

/// Something noteworthy that does not make the journal unverifiable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnomalyKind {
    /// Wall clock or monotonic clock going backwards between two consecutive
    /// records.
    Time(ChainAnomaly),
    /// A segment starts with a record that continues from an earlier record
    /// than the one stored before it: at that point a writer found the
    /// journal broken (or its tail missing) and re-anchored the chain. The
    /// break that caused it is in the report as well unless the cause was a
    /// missing tail, which leaves no trace other than this jump.
    Reanchored {
        /// `seq` of the first record of the new segment.
        seq: u64,
        /// `seq` of the record it continues from.
        onto_seq: u64,
    },
    /// Segments exist that `prune-anchor.json` already covers: a prune was
    /// interrupted between writing the anchor and deleting the file.
    PruneLeftover {
        /// The `seq` stated by the prune anchor.
        anchor_seq: u64,
        /// The `seq` of the first stored record.
        first_seq: u64,
    },
    /// `checkpoint.json` exists but cannot be read or is not a valid anchor,
    /// so the journal was opened without its local truncation check.
    /// Reported by `open` only; the next checkpoint replaces the file (if
    /// the path can be written at all).
    LocalAnchorUnreadable,
}

impl AnomalyKind {
    /// Stable machine-readable code from [`r13_model::reason`]: the
    /// `ChainAnomaly` codes, or `journal.reanchored`, `journal.prune_leftover`,
    /// `journal.local_anchor_unreadable`.
    pub const fn code(&self) -> &'static str {
        match self {
            AnomalyKind::Time(a) => a.code(),
            AnomalyKind::Reanchored { .. } => reason::JOURNAL_REANCHORED,
            AnomalyKind::PruneLeftover { .. } => reason::JOURNAL_PRUNE_LEFTOVER,
            AnomalyKind::LocalAnchorUnreadable => reason::JOURNAL_LOCAL_ANCHOR_UNREADABLE,
        }
    }
}

/// An anomaly with its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnomalyAt {
    /// File name (not path) of the segment or anchor file concerned.
    pub segment: String,
    /// 1-based line number inside the segment; 0 for a whole file.
    pub line: u64,
    /// What was noticed.
    pub kind: AnomalyKind,
}

/// Result of comparing a journal with an [`Anchor`].
///
/// `Matches` on its own says only that the record with the anchored `seq`
/// carries the anchored hash. Together with "no breaks at or before that
/// record" it proves that the history up to the anchor is the anchored one;
/// [`VerifyReport::anchored`] combines the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnchorStatus {
    /// No anchor was given (or, for `open`, `checkpoint.json` does not exist
    /// or is unreadable).
    NotProvided,
    /// The stored record with the anchored `seq` has the anchored hash.
    Matches,
    /// The anchored record is newer than everything stored: the newest
    /// records were removed.
    TailTruncated {
        /// The `seq` stated by the anchor.
        anchor_seq: u64,
        /// The largest `seq` found in the journal (0 when it is empty).
        last_seq: u64,
    },
    /// The stored record with the anchored `seq` has another hash, or that
    /// record is absent although newer ones exist: the stored history is not
    /// the one the anchor was taken from.
    Diverged {
        /// The `seq` stated by the anchor.
        anchor_seq: u64,
    },
    /// The anchored record is older than the retained part of the journal
    /// (it was pruned), so the anchor can neither be confirmed nor refuted.
    BeforeRetained {
        /// The `seq` stated by the anchor.
        anchor_seq: u64,
        /// The `seq` of the first retained record.
        first_seq: u64,
    },
}

/// Verdict of `open` about the stored journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// No break was found. See the [module documentation](self) for what
    /// that does and does not prove.
    Verified,
    /// At least one break was found. The writer left the old segments
    /// untouched and continues in a new segment.
    Broken {
        /// The first breaks, in file order, at most [`MAX_REPORTED`].
        breaks: Vec<BreakAt>,
        /// The number of breaks found, which may exceed `breaks.len()`.
        total: u64,
    },
}

impl Integrity {
    /// Whether no break was found.
    pub fn is_verified(&self) -> bool {
        matches!(self, Integrity::Verified)
    }
}

/// What [`JournalWriter::open`] found in the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenReport {
    /// Number of lines that parsed as records (whether or not they verified).
    pub records: u64,
    /// `seq` of the first stored record, `None` for an empty journal.
    pub first_seq: Option<u64>,
    /// `seq` of the last record that verified. 0 for an empty journal; the
    /// prune anchor's `seq` when nothing after it verified.
    pub last_seq: u64,
    /// Hash of the last record that verified — the head the writer chains
    /// onto. The genesis hash for an empty journal.
    pub head: String,
    /// The `seq` the next appended record will get. `last_seq + 1` for a
    /// verified journal; larger when the journal is broken and sequence
    /// numbers beyond `last_seq` are already taken. `None` when sequence
    /// numbers are exhausted — the number would exceed
    /// [`MAX_SEQ`](crate::chain::MAX_SEQ) — and appending will fail.
    pub next_seq: Option<u64>,
    /// Whether the last record that is not a checkpoint is a `ServiceStop`.
    /// `true` for an empty journal (there is no previous run and hence no
    /// unobserved gap before this start).
    pub previous_run_closed_cleanly: bool,
    /// Wall clock (`at.utc_ms`) of the first stored record — the beginning
    /// of the retained journal — `None` for an empty journal. Nothing older
    /// can be shown from this directory.
    pub first_utc_ms: Option<i64>,
    /// Wall clock (`at.utc_ms`) of the last stored record, `None` for an
    /// empty journal. This is the last moment the previous run is known to
    /// have been running: the start of the "service was not running"
    /// interval that ends at this start (see [`crate::coverage`]), and the
    /// `gap_from_utc_ms` of the `ServiceStart` record when the previous run
    /// did not close cleanly.
    pub last_utc_ms: Option<i64>,
    /// The last line was an interrupted write and was truncated away.
    pub torn_tail: bool,
    /// Number of bytes removed with the torn tail.
    pub torn_bytes: u64,
    /// The beginning of the journal is absent (retention).
    pub pruned_prefix: bool,
    /// Whether the stored chain verified.
    pub integrity: Integrity,
    /// The first anomalies, at most [`MAX_REPORTED`].
    pub anomalies: Vec<AnomalyAt>,
    /// The number of anomalies found, which may exceed `anomalies.len()`.
    pub anomalies_total: u64,
    /// Result of comparing with `checkpoint.json`. `TailTruncated` and
    /// `Diverged` also appear as breaks in `integrity`.
    pub local_anchor: AnchorStatus,
    /// Number of segment files found.
    pub segments: usize,
}

/// A list that keeps the first `MAX_REPORTED` items and counts all of them.
#[derive(Clone, Debug)]
pub(crate) struct Capped<T> {
    pub(crate) items: Vec<T>,
    pub(crate) total: u64,
}

impl<T> Capped<T> {
    pub(crate) fn new() -> Self {
        Self { items: Vec::new(), total: 0 }
    }

    pub(crate) fn push(&mut self, item: T) {
        self.total = self.total.saturating_add(1);
        if self.items.len() < MAX_REPORTED {
            self.items.push(item);
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn capped_keeps_the_first_items_and_counts_all() {
        let mut list = Capped::new();
        for i in 0..(MAX_REPORTED as u64 + 10) {
            list.push(i);
        }
        assert_eq!(list.items.len(), MAX_REPORTED);
        assert_eq!(list.total, MAX_REPORTED as u64 + 10);
        assert_eq!(list.items.first(), Some(&0));
        assert_eq!(list.items.last(), Some(&(MAX_REPORTED as u64 - 1)));
    }

    #[test]
    fn config_defaults_and_validation() {
        let cfg = Config::new(BootId("b".into()), 1);
        assert_eq!(cfg.max_segment_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.sync_every_records, 64);
        assert_eq!(cfg.sync_every_ms, 1_000);
        assert_eq!(cfg.checkpoint_every_records, 1_000);
        assert_eq!(cfg.anchor_dir, None);
        assert!(cfg.validate().is_ok());
        let bad = Config { max_segment_bytes: 0, ..cfg.clone() };
        assert!(matches!(bad.validate(), Err(JournalError::InvalidConfig { .. })));

        // The anchor directory: absolute only; the journal directory by default.
        let journal = std::env::temp_dir().join("journal");
        assert_eq!(cfg.checkpoint_file(&journal), journal.join(CHECKPOINT_FILE));
        let anchor = std::env::temp_dir().join("anchor");
        let separate = cfg.clone().with_anchor_dir(&anchor);
        assert!(separate.validate().is_ok());
        assert_eq!(separate.checkpoint_file(&journal), anchor.join(CHECKPOINT_FILE));
        for relative in ["anchor", "", "."] {
            let bad = cfg.clone().with_anchor_dir(relative);
            assert!(matches!(bad.validate(), Err(JournalError::InvalidConfig { .. })), "{relative:?}");
        }

        // The generation is a JSON number of every record and heartbeat: it
        // must be one a JavaScript reader keeps exact, and never 0.
        for generation in [0, MAX_SAFE_JSON_INT + 1, u64::MAX] {
            let bad = Config { generation, ..cfg.clone() };
            assert!(matches!(bad.validate(), Err(JournalError::InvalidConfig { .. })), "generation {generation}");
        }
        for generation in [1, MAX_SAFE_JSON_INT] {
            assert!(Config { generation, ..cfg.clone() }.validate().is_ok(), "generation {generation}");
        }
    }

    #[test]
    fn codes_are_stable() {
        assert_eq!(BreakKind::Chain(ChainBreak::HashMismatch).code(), "journal.hash_mismatch");
        assert_eq!(BreakKind::Unreadable.code(), "journal.unreadable_line");
        assert_eq!(BreakKind::NonCanonical.code(), "journal.non_canonical_line");
        assert_eq!(BreakKind::LocalAnchorTailTruncated { anchor_seq: 2, last_seq: 1 }.code(), "journal.tail_truncated");
        assert_eq!(AnomalyKind::Reanchored { seq: 3, onto_seq: 1 }.code(), "journal.reanchored");
        assert_eq!(AnomalyKind::LocalAnchorUnreadable.code(), "journal.local_anchor_unreadable");
    }
}
