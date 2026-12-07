//! The journal's external witness: a record of every checkpoint kept by
//! someone other than RADAR-13's own files, and the check of a journal
//! against it ([`verify_witness`]).
//!
//! # Why a witness
//!
//! The record hash has no key (see [`crate::chain`]). Whoever can write the
//! journal directory can rewrite records and recompute every later hash, or
//! cut off the newest records; the result verifies. Only an anchor that the
//! rewriter could not change reveals that. `checkpoint.json` in the anchor
//! directory ([`crate::store::Config::anchor_dir`]) is such an anchor only
//! as far as its directory is out of the rewriter's reach, and RADAR-13
//! itself writes it. A *witness* is held by another party: in the installed
//! product, the Windows Event Log service ([`EventLogWitness`]), which keeps
//! one event per checkpoint in the Application log, outside RADAR-13's
//! directories.
//!
//! # Writing: the checkpoint path
//!
//! 1. The writer appends the `Checkpoint` record and syncs it (store
//!    documentation, *Checkpoints*).
//! 2. It replaces `checkpoint.json` in the anchor directory.
//! 3. If a witness is attached ([`JournalWriter::set_witness`]), it calls
//!    [`Witness::record`] with the checkpoint's [`Anchor`] (`seq`, `hash`,
//!    `utc_ms` of the checkpoint record) — after step 2, whatever step 2's
//!    outcome: the statement concerns the record in the chain, not the file.
//! 4. A witness failure never fails the journal. The record is in the chain
//!    and the writer stays active. The failure is returned in
//!    [`Checkpointed::witness`] for an explicit checkpoint, kept as
//!    [`JournalWriter::witness_error`] (the most recent attempt) and counted
//!    in [`WitnessStats::failed`], for the service's health to report.
//!
//! The call is synchronous and happens while the caller holds the writer.
//! For [`EventLogWitness`] it is one local RPC round trip to the Event Log
//! service per checkpoint (one checkpoint per 1000 records by default),
//! 0.2 to 0.5 ms on build 26200.9974
//! (`lab/results/26200.9974/eventlog-witness-lab.json`, written by the
//! example `eventlog_witness_lab`).
//! A witness that hangs would hold the journal: the Event Log service is
//! not known to hang, but nothing here bounds its time.
//!
//! Who attaches what: the installed service attaches
//! [`EventLogWitness::product`] (source [`PRODUCT_SOURCE`] = `RADAR-13`,
//! event id [`CHECKPOINT_EVENT_ID`] = 1001). The developer service attaches
//! none and never writes to the Event Log. Lab runs use
//! [`EventLogWitness::lab`] (source [`LAB_SOURCE`]); tests use
//! [`MemoryWitness`].
//!
//! # Checking: [`verify_witness`]
//!
//! Input: what the witness holds ([`Witness::read`], newest first, at most
//! [`MAX_WITNESS_EVENTS`]) and the journal directory.
//!
//! 1. At most [`MAX_WITNESS_EVENTS`] (4096) entries are taken, in the order
//!    given; further entries are counted in
//!    [`WitnessReport::ignored_beyond_cap`] and not looked at.
//! 2. An entry is *readable* when it states a checkpoint whose `seq` is
//!    within `1..=`[`MAX_SEQ`] and whose hash is 64
//!    lower-case hexadecimal characters. Every other entry is
//!    [`WitnessOutcome::Unreadable`] with its reason and is never compared.
//! 3. One verifying walk over all segments (the walk of
//!    [`verify_dir`](crate::store::verify_dir)) collects, for every `seq`
//!    stated by a readable entry, the hashes of the *believable* stored
//!    records with that `seq` — records whose own hash is right, whatever
//!    their position (a record that fails its own hash proves nothing about
//!    its `seq` or `hash`; the anchor comparison uses the same rule). At
//!    most [`MAX_STORED_PER_SEQ`] (4) distinct hashes are kept per `seq`;
//!    a fifth counts as "another hash". The walk also counts the believable
//!    `Checkpoint` records, how many of them a readable entry states with the
//!    same hash, and the newest one.
//! 4. Every entry gets one [`WitnessOutcome`] (table below), in input order.
//! 5. Every readable entry that carries the time the witness stored it gets
//!    `logged_delay_ms` = stored time − stated `utc_ms`. One whose delay is
//!    more than [`MAX_LOGGED_DELAY_MS`] (60 s) away from 0 is counted in
//!    [`WitnessCounts::logged_out_of_window`].
//! 6. The [`WitnessVerdict`] (second table, first matching row wins).
//!
//! ## Outcome of one entry
//!
//! | outcome | when | shows | does NOT show |
//! |---|---|---|---|
//! | `matches` | a believable stored record with the stated `seq` has the stated hash, and none with that `seq` has another; or the `seq` is the prune anchor's and so is the hash | the journal holds the record the witness saw at that position; with no chain break at or before it, the history up to it is the witnessed one | that RADAR-13 wrote the entry (anyone who can read the journal can copy a hash into the log); anything about later records |
//! | `hash_mismatch` | a believable stored record with the stated `seq` has another hash (or more than four distinct ones), or the `seq` is the prune anchor's with another hash | the history at or before `seq` is not the witnessed one: it was rewritten, **or** the entry is false | which of the two; who did it |
//! | `missing` | no believable record carries the `seq`, although it lies between the first retained record and the newest one (or the journal's beginning is gone without a prune anchor) | records were removed or damaged in the middle (chain verification says where), or the entry is false | which records, beyond what the chain breaks say |
//! | `beyond_end` | the `seq` is larger than every `seq` stored (and than the prune anchor's) | the newest records were removed (tail truncated), the directory was replaced by an older copy or by another journal, or the entry is false | which of these |
//! | `before_retained` | the `seq` is older than the first retained record and retention removed the beginning | nothing: that part of the journal is gone by design | that the removed records were the witnessed ones |
//! | `unreadable` | the entry does not state a well-formed checkpoint ([`UnreadableWitness`]) | that something wrote a malformed entry under the witness's name, or a format this version does not read | anything about the journal |
//!
//! ## Verdict
//!
//! | verdict | when |
//! |---|---|
//! | `contradicted` | at least one `hash_mismatch`, `missing` or `beyond_end` |
//! | `logged_out_of_window` | nothing contradicts, but at least one readable entry was stored more than 60 s away from the time it states (below). Causes: an entry written after the fact (a forger who did not turn the clock back), or a clock correction of more than 60 s between a checkpoint and its event. **Never ok.** |
//! | `no_witness_events` | the journal holds at least one believable checkpoint record and no readable entry `matches`: no entry at all, or only `unreadable` or `before_retained` ones. Causes: the log was cleared (Windows then writes event 104 to the **System** log; RADAR-13 does **not** read the System log in this version), possibly followed by entries written under the source name to look like a witness; it overwrote every checkpoint event; the witness was never attached; or every write failed. **Never ok.** |
//! | `consistent` | at least one `matches` (unreadable entries next to it do not spoil it) |
//! | `nothing_to_compare` | no entry and no checkpoint record (a journal that has not reached its first checkpoint) |
//! | `inconclusive` | anything else: the journal has no checkpoint record and the entries neither match nor contradict it (`unreadable`, `before_retained`) |
//!
//! [`WitnessVerdict::confirms`] is true for `consistent` only;
//! [`WitnessVerdict::alarms`] for `contradicted`, `logged_out_of_window` and
//! `no_witness_events`. Since anybody who may write the Application log can
//! add entries, an entry that proves nothing (unreadable, or older than the
//! journal) never lifts an alarm.
//!
//! ## Why 60 seconds
//!
//! A real witness entry is written right after its checkpoint record is
//! synced, so the time the log stores and the time the entry states differ
//! by milliseconds (0 to 2 ms in the lab). 60 s leaves room for a busy disk
//! and for an `at` taken a little before the checkpoint; an entry forged
//! after a rewrite is typically written minutes to months after the time it
//! states. The rule catches that forger only if the clock was not turned
//! back while forging, and a clock correction of more than 60 s between a
//! record and its event (rare) makes a real entry look late.
//!
//! # What a `consistent` verdict does NOT prove
//!
//! * That the entries were written by RADAR-13. Any account with write
//!   access to the Application channel can write events under the source
//!   name; on build 26200.9974 that includes interactive users, services,
//!   batch jobs and application packages, not only administrators (the lab
//!   result lists the groups). An administrator
//!   can rewrite the journal **and** write matching entries (turning the
//!   clock back to pass the time rule), or clear the log.
//! * That old checkpoints were witnessed: the Application log is
//!   size-limited (20 MiB on the lab computer) and overwrites its oldest
//!   events; [`WitnessReport::journal_checkpoints_witnessed`] against
//!   [`WitnessReport::journal_checkpoints`] shows how far back the witness
//!   reaches.
//! * Anything about records after the newest witnessed checkpoint.
//! * That the chain is intact: that is [`verify_dir`](crate::store::verify_dir)'s
//!   verdict, to be read together with this one.
//! * That the entries belong to *this* journal. The journal has no identity
//!   in this version: entries of an earlier journal (data removed and the
//!   product installed again) are compared with the new journal and show as
//!   `hash_mismatch` or `beyond_end`.
//!
//! # Bounds
//!
//! | constant | value | why |
//! |---|---|---|
//! | [`MAX_WITNESS_EVENTS`] | 4096 | entries read and checked, newest first; four million records at one checkpoint per 1000 |
//! | [`MAX_STORED_PER_SEQ`] | 4 | distinct stored hashes remembered per stated `seq`; a journal holds one, duplicates are damage |
//! | [`MAX_LOGGED_DELAY_MS`] | 60 000 | see *Why 60 seconds* |
//!
//! [`MemoryWitness`] keeps at most [`MAX_WITNESS_EVENTS`] entries and drops
//! the oldest beyond that, like a log that overwrites when full.
//!
//! [`JournalWriter::set_witness`]: crate::store::JournalWriter::set_witness
//! [`JournalWriter::witness_error`]: crate::store::JournalWriter::witness_error
//! [`Checkpointed::witness`]: crate::store::Checkpointed::witness

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use r13_model::{JournalRecord, RecordBody};
use r13_winsec::eventlog::{self, CheckpointRead, EventLogError, Malformed};

use crate::chain::{ChainPoint, MAX_SEQ, is_hash};
use crate::error::JournalError;
use crate::store::Anchor;
use crate::store::scan_with_lookup;

pub use r13_winsec::eventlog::{CHECKPOINT_EVENT_ID, LAB_SOURCE, MAX_WITNESS_EVENTS, PRODUCT_SOURCE};

/// Distinct believable stored hashes remembered per stated `seq`.
pub const MAX_STORED_PER_SEQ: usize = 4;

/// Largest distance between the time a witness stored an entry and the time
/// the entry states, in milliseconds, for the entry to count as written at
/// its checkpoint.
pub const MAX_LOGGED_DELAY_MS: i64 = 60_000;

/// What failed when a witness was written or read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessErrorKind {
    /// The witness refused its arguments (an invalid source name, or a
    /// statement it cannot write). Nothing was called.
    InvalidArgument,
    /// The system refused access.
    AccessDenied,
    /// The witness's log does not exist.
    ChannelNotFound,
    /// The service that keeps the witness does not answer.
    Unavailable,
    /// Writing failed for another reason.
    WriteFailed,
    /// Reading failed for another reason.
    QueryFailed,
    /// Reading did not finish in time.
    TimedOut,
}

impl WitnessErrorKind {
    /// Stable lower-case word: `invalid_argument`, `access_denied`,
    /// `channel_not_found`, `unavailable`, `write_failed`, `query_failed`,
    /// `timed_out`.
    pub const fn word(self) -> &'static str {
        match self {
            WitnessErrorKind::InvalidArgument => "invalid_argument",
            WitnessErrorKind::AccessDenied => "access_denied",
            WitnessErrorKind::ChannelNotFound => "channel_not_found",
            WitnessErrorKind::Unavailable => "unavailable",
            WitnessErrorKind::WriteFailed => "write_failed",
            WitnessErrorKind::QueryFailed => "query_failed",
            WitnessErrorKind::TimedOut => "timed_out",
        }
    }
}

/// Why a witness could not be written or read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessError {
    /// The class of the failure.
    pub kind: WitnessErrorKind,
    /// API name and code, for the log; never payload.
    pub detail: String,
}

impl WitnessError {
    /// An error of `kind` with `detail`.
    pub fn new(kind: WitnessErrorKind, detail: impl Into<String>) -> Self {
        Self { kind, detail: detail.into() }
    }
}

impl fmt::Display for WitnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "witness {}: {}", self.kind.word(), self.detail)
    }
}

impl std::error::Error for WitnessError {}

impl From<EventLogError> for WitnessError {
    fn from(error: EventLogError) -> Self {
        let kind = match error {
            EventLogError::InvalidSource | EventLogError::InvalidStrings { .. } => WitnessErrorKind::InvalidArgument,
            EventLogError::AccessDenied { .. } => WitnessErrorKind::AccessDenied,
            EventLogError::ChannelNotFound => WitnessErrorKind::ChannelNotFound,
            EventLogError::Unavailable { .. } => WitnessErrorKind::Unavailable,
            EventLogError::WriteFailed { .. } => WitnessErrorKind::WriteFailed,
            EventLogError::QueryFailed { .. } => WitnessErrorKind::QueryFailed,
            EventLogError::TimedOut => WitnessErrorKind::TimedOut,
        };
        Self { kind, detail: error.to_string() }
    }
}

/// Why a witness entry does not state a checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnreadableWitness {
    /// The witness could not render the entry.
    Unrenderable,
    /// The entry has a number of strings other than 3 (`found` counts up
    /// to 9, the cap of the reader plus one).
    StringCount {
        /// How many strings the entry has.
        found: u32,
    },
    /// A string is not text, is too long, or is not where it should be.
    NotText,
    /// The `seq` is not a canonical decimal number.
    Seq,
    /// The `seq` is 0 or larger than [`MAX_SEQ`]: no
    /// journal record can have it.
    SeqOutOfRange,
    /// The hash is not 64 lower-case hexadecimal characters.
    Hash,
    /// The `utc_ms` is not a canonical decimal number.
    UtcMs,
}

impl UnreadableWitness {
    /// Stable lower-case word: `unrenderable`, `string_count`, `not_text`,
    /// `seq`, `seq_out_of_range`, `hash`, `utc_ms`.
    pub const fn word(self) -> &'static str {
        match self {
            UnreadableWitness::Unrenderable => "unrenderable",
            UnreadableWitness::StringCount { .. } => "string_count",
            UnreadableWitness::NotText => "not_text",
            UnreadableWitness::Seq => "seq",
            UnreadableWitness::SeqOutOfRange => "seq_out_of_range",
            UnreadableWitness::Hash => "hash",
            UnreadableWitness::UtcMs => "utc_ms",
        }
    }
}

impl From<Malformed> for UnreadableWitness {
    fn from(malformed: Malformed) -> Self {
        match malformed {
            Malformed::Unrenderable => UnreadableWitness::Unrenderable,
            Malformed::StringCount { found } => UnreadableWitness::StringCount { found },
            Malformed::NotText => UnreadableWitness::NotText,
            Malformed::Seq => UnreadableWitness::Seq,
            Malformed::Hash => UnreadableWitness::Hash,
            Malformed::UtcMs => UnreadableWitness::UtcMs,
        }
    }
}

/// What one witness entry says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessStatement {
    /// "The checkpoint record `seq` has hash `hash` and was written at
    /// `utc_ms`." Not yet judged: [`verify_witness`] still checks the `seq`
    /// range and the hash form.
    Checkpoint(Anchor),
    /// The entry states nothing usable.
    Unreadable(UnreadableWitness),
}

/// One entry of a witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessEntry {
    /// The witness's own number of the entry (the Event Log's record id),
    /// informational.
    pub record_id: Option<u64>,
    /// When the witness stored the entry, Unix milliseconds; `None` when the
    /// witness has no clock of its own or the time could not be read.
    pub logged_utc_ms: Option<i64>,
    /// What the entry says.
    pub statement: WitnessStatement,
}

/// What [`Witness::read`] returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WitnessRead {
    /// Entries, newest first.
    pub entries: Vec<WitnessEntry>,
    /// Entries of the witness's source that are not checkpoint entries
    /// (another event id), counted only.
    pub other_events: u64,
    /// The witness holds older entries that were not read.
    pub more: bool,
}

/// An external record of checkpoints (module documentation).
///
/// Implementations must not panic and should return promptly: `record` is
/// called while the journal writer is held.
pub trait Witness: Send {
    /// Short stable name of the kind of witness, e.g. `event_log`, `memory`.
    fn kind(&self) -> &'static str;

    /// Records that the checkpoint record `anchor.seq` has `anchor.hash` and
    /// was written at `anchor.utc_ms`.
    fn record(&mut self, anchor: &Anchor) -> Result<(), WitnessError>;

    /// Reads at most `max` entries (and never more than
    /// [`MAX_WITNESS_EVENTS`]), newest first.
    fn read(&mut self, max: usize) -> Result<WitnessRead, WitnessError>;
}

/// The outcome of the witness call of one checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WitnessWrite {
    /// No witness is attached to the writer.
    NotAttached,
    /// The witness took the statement.
    Recorded,
    /// The witness failed; the checkpoint record is in the chain anyway.
    Failed(WitnessError),
}

/// Counters of the witness calls of one writer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WitnessStats {
    /// Checkpoints the witness took.
    pub recorded: u64,
    /// Checkpoints for which the witness failed.
    pub failed: u64,
}

/// The Windows Event Log as a witness: one event in the Application log per
/// checkpoint, written and read with [`r13_winsec::eventlog`] (source name,
/// event id 1001, three insertion strings; see that module for the exact
/// form, the bounds and what an event proves).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogWitness {
    source: String,
}

impl EventLogWitness {
    /// A witness writing under `source`.
    ///
    /// # Errors
    ///
    /// [`WitnessErrorKind::InvalidArgument`] for a name that
    /// [`r13_winsec::eventlog::validate_source`] refuses.
    pub fn new(source: &str) -> Result<Self, WitnessError> {
        eventlog::validate_source(source)?;
        Ok(Self { source: source.to_string() })
    }

    /// The installed product's witness: source [`PRODUCT_SOURCE`].
    pub fn product() -> Self {
        Self { source: PRODUCT_SOURCE.to_string() }
    }

    /// The lab's witness: source [`LAB_SOURCE`], never registered.
    pub fn lab() -> Self {
        Self { source: LAB_SOURCE.to_string() }
    }

    /// The source name.
    pub fn source(&self) -> &str {
        &self.source
    }
}

impl Witness for EventLogWitness {
    fn kind(&self) -> &'static str {
        "event_log"
    }

    fn record(&mut self, anchor: &Anchor) -> Result<(), WitnessError> {
        let strings = eventlog::checkpoint_strings(anchor.seq, &anchor.hash, anchor.utc_ms)?;
        let [seq, hash, utc_ms] = &strings;
        eventlog::report_checkpoint(&self.source, CHECKPOINT_EVENT_ID, &[seq, hash, utc_ms])?;
        Ok(())
    }

    fn read(&mut self, max: usize) -> Result<WitnessRead, WitnessError> {
        Ok(from_event_log(eventlog::read_checkpoints(&self.source, max)?))
    }
}

/// Converts what [`r13_winsec::eventlog::read_checkpoints`] found.
pub fn from_event_log(read: CheckpointRead) -> WitnessRead {
    let entries = read
        .events
        .into_iter()
        .map(|event| WitnessEntry {
            record_id: event.record_id,
            logged_utc_ms: event.logged_utc_ms,
            statement: match event.content {
                Ok(parsed) => {
                    WitnessStatement::Checkpoint(Anchor { seq: parsed.seq, hash: parsed.hash, utc_ms: parsed.utc_ms })
                }
                Err(malformed) => WitnessStatement::Unreadable(malformed.into()),
            },
        })
        .collect();
    WitnessRead { entries, other_events: read.other_events, more: read.more }
}

#[derive(Debug, Default)]
struct MemoryState {
    /// Newest first.
    entries: VecDeque<WitnessEntry>,
    next_record_id: u64,
    record_failure: Option<WitnessError>,
    read_failure: Option<WitnessError>,
    recorded: u64,
    dropped: u64,
}

/// A witness in memory, for tests. Clones share one store, so a test keeps
/// a clone while the writer owns another.
///
/// It stores every recorded anchor as an entry whose stored time is the
/// time the anchor states (it has no clock of its own) and whose record id
/// counts up from 1. It keeps at most [`MAX_WITNESS_EVENTS`] entries and
/// drops the oldest beyond that ([`MemoryWitness::dropped`]), like a log
/// that overwrites when full.
#[derive(Clone, Debug, Default)]
pub struct MemoryWitness {
    state: Arc<Mutex<MemoryState>>,
}

impl MemoryWitness {
    /// An empty witness.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// While `Some`, [`Witness::record`] fails with this error and stores
    /// nothing.
    pub fn set_record_failure(&self, error: Option<WitnessError>) {
        self.lock().record_failure = error;
    }

    /// While `Some`, [`Witness::read`] fails with this error.
    pub fn set_read_failure(&self, error: Option<WitnessError>) {
        self.lock().read_failure = error;
    }

    /// Adds an entry as the newest, as if someone else had written it (a
    /// false or malformed event).
    pub fn push(&self, statement: WitnessStatement, logged_utc_ms: Option<i64>) {
        let mut state = self.lock();
        state.next_record_id = state.next_record_id.saturating_add(1);
        let record_id = Some(state.next_record_id);
        state.entries.push_front(WitnessEntry { record_id, logged_utc_ms, statement });
        if state.entries.len() > MAX_WITNESS_EVENTS {
            state.entries.pop_back();
            state.dropped = state.dropped.saturating_add(1);
        }
    }

    /// Removes every entry, as clearing a log does.
    pub fn clear(&self) {
        self.lock().entries.clear();
    }

    /// The entries, newest first.
    pub fn entries(&self) -> Vec<WitnessEntry> {
        self.lock().entries.iter().cloned().collect()
    }

    /// Anchors taken by [`Witness::record`].
    pub fn recorded(&self) -> u64 {
        self.lock().recorded
    }

    /// Entries dropped because the cap was reached.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }
}

impl Witness for MemoryWitness {
    fn kind(&self) -> &'static str {
        "memory"
    }

    fn record(&mut self, anchor: &Anchor) -> Result<(), WitnessError> {
        if let Some(error) = self.lock().record_failure.clone() {
            return Err(error);
        }
        self.push(WitnessStatement::Checkpoint(anchor.clone()), Some(anchor.utc_ms));
        let mut state = self.lock();
        state.recorded = state.recorded.saturating_add(1);
        Ok(())
    }

    fn read(&mut self, max: usize) -> Result<WitnessRead, WitnessError> {
        let state = self.lock();
        if let Some(error) = state.read_failure.clone() {
            return Err(error);
        }
        let max = max.min(MAX_WITNESS_EVENTS);
        let entries: Vec<WitnessEntry> = state.entries.iter().take(max).cloned().collect();
        Ok(WitnessRead { more: state.entries.len() > entries.len(), entries, other_events: 0 })
    }
}

// ------------------------------------------------------------- verification

/// The outcome of one witness entry (module documentation, *Outcome of one
/// entry*).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessOutcome {
    /// The journal holds the witnessed record at that position.
    Matches,
    /// A stored record at that position has another hash.
    HashMismatch,
    /// No believable record carries the `seq` inside the stored range.
    Missing,
    /// The `seq` is beyond everything stored.
    BeyondEnd {
        /// The largest `seq` stored (or the prune anchor's; 0 when empty).
        last_seq: u64,
    },
    /// The `seq` is older than the retained journal.
    BeforeRetained {
        /// The `seq` of the first retained record.
        first_seq: u64,
    },
    /// The entry is not a usable statement.
    Unreadable(UnreadableWitness),
}

impl WitnessOutcome {
    /// Stable lower-case word: `matches`, `hash_mismatch`, `missing`,
    /// `beyond_end`, `before_retained`, `unreadable`.
    pub const fn word(&self) -> &'static str {
        match self {
            WitnessOutcome::Matches => "matches",
            WitnessOutcome::HashMismatch => "hash_mismatch",
            WitnessOutcome::Missing => "missing",
            WitnessOutcome::BeyondEnd { .. } => "beyond_end",
            WitnessOutcome::BeforeRetained { .. } => "before_retained",
            WitnessOutcome::Unreadable(_) => "unreadable",
        }
    }

    /// Whether the outcome contradicts the journal (`hash_mismatch`,
    /// `missing`, `beyond_end`).
    pub const fn contradicts(&self) -> bool {
        matches!(self, WitnessOutcome::HashMismatch | WitnessOutcome::Missing | WitnessOutcome::BeyondEnd { .. })
    }
}

/// One checked entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessCheck {
    /// The witness's number of the entry.
    pub record_id: Option<u64>,
    /// The stated `seq`; `None` for an unreadable entry.
    pub seq: Option<u64>,
    /// Stored time − stated `utc_ms` in milliseconds (saturating); `None`
    /// when the entry is unreadable or has no stored time.
    pub logged_delay_ms: Option<i64>,
    /// The outcome.
    pub outcome: WitnessOutcome,
}

/// The overall verdict (module documentation, *Verdict*).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WitnessVerdict {
    /// At least one match, nothing contradicts, every readable entry was
    /// logged in time.
    Consistent,
    /// At least one entry contradicts the journal.
    Contradicted,
    /// Nothing contradicts, but a readable entry was stored more than
    /// [`MAX_LOGGED_DELAY_MS`] away from the time it states.
    LoggedOutOfWindow,
    /// The journal has checkpoints and no readable entry matches one: the
    /// witness holds nothing, or only unreadable entries or entries older
    /// than the retained journal.
    NoWitnessEvents,
    /// No entry and no checkpoint.
    NothingToCompare,
    /// Entries exist, the journal has no checkpoint, and none confirms or
    /// contradicts it.
    Inconclusive,
}

impl WitnessVerdict {
    /// Stable lower-case word: `consistent`, `contradicted`,
    /// `logged_out_of_window`, `no_witness_events`, `nothing_to_compare`,
    /// `inconclusive`.
    pub const fn word(self) -> &'static str {
        match self {
            WitnessVerdict::Consistent => "consistent",
            WitnessVerdict::Contradicted => "contradicted",
            WitnessVerdict::LoggedOutOfWindow => "logged_out_of_window",
            WitnessVerdict::NoWitnessEvents => "no_witness_events",
            WitnessVerdict::NothingToCompare => "nothing_to_compare",
            WitnessVerdict::Inconclusive => "inconclusive",
        }
    }

    /// `true` for `consistent` only.
    pub const fn confirms(self) -> bool {
        matches!(self, WitnessVerdict::Consistent)
    }

    /// `true` for `contradicted`, `logged_out_of_window` and
    /// `no_witness_events`.
    pub const fn alarms(self) -> bool {
        matches!(
            self,
            WitnessVerdict::Contradicted | WitnessVerdict::LoggedOutOfWindow | WitnessVerdict::NoWitnessEvents
        )
    }
}

/// How many checked entries had each outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WitnessCounts {
    /// `matches`.
    pub matches: u64,
    /// `hash_mismatch`.
    pub hash_mismatch: u64,
    /// `missing`.
    pub missing: u64,
    /// `beyond_end`.
    pub beyond_end: u64,
    /// `before_retained`.
    pub before_retained: u64,
    /// `unreadable`.
    pub unreadable: u64,
    /// Readable entries whose stored time is more than
    /// [`MAX_LOGGED_DELAY_MS`] away from the time they state.
    pub logged_out_of_window: u64,
}

/// The result of [`verify_witness`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessReport {
    /// The verdict.
    pub verdict: WitnessVerdict,
    /// One check per entry taken, in input order (newest first for a witness
    /// read), at most [`MAX_WITNESS_EVENTS`].
    pub checks: Vec<WitnessCheck>,
    /// Outcome counts over `checks`.
    pub counts: WitnessCounts,
    /// Entries beyond [`MAX_WITNESS_EVENTS`] that were not looked at.
    pub ignored_beyond_cap: u64,
    /// The read's `other_events`, passed through.
    pub other_events: u64,
    /// The read's `more`, passed through: the witness holds older entries.
    pub witness_more: bool,
    /// Believable `Checkpoint` records stored in the journal.
    pub journal_checkpoints: u64,
    /// Of those, how many a readable entry states with the same hash.
    pub journal_checkpoints_witnessed: u64,
    /// `seq` of the newest believable checkpoint record.
    pub newest_journal_checkpoint: Option<u64>,
    /// The largest `seq` a readable entry states.
    pub highest_stated_seq: Option<u64>,
    /// The largest `seq` any stored record claims (or the prune anchor's; 0
    /// for an empty journal): the end `beyond_end` is measured against.
    pub journal_last_seq: u64,
}

/// What a readable entry states, or why it is not readable
/// ([`verify_witness`], step 2).
fn readable(statement: &WitnessStatement) -> Result<&Anchor, UnreadableWitness> {
    match statement {
        WitnessStatement::Unreadable(reason) => Err(*reason),
        WitnessStatement::Checkpoint(anchor) if anchor.seq == 0 || anchor.seq > MAX_SEQ => {
            Err(UnreadableWitness::SeqOutOfRange)
        }
        WitnessStatement::Checkpoint(anchor) if !is_hash(&anchor.hash) => Err(UnreadableWitness::Hash),
        WitnessStatement::Checkpoint(anchor) => Ok(anchor),
    }
}

#[derive(Debug, Default)]
struct Slot {
    /// Hashes readable entries state for this `seq`.
    stated: Vec<String>,
    /// Distinct hashes of believable stored records with this `seq`, at most
    /// [`MAX_STORED_PER_SEQ`].
    stored: Vec<String>,
    /// More than [`MAX_STORED_PER_SEQ`] distinct stored hashes were seen.
    stored_overflow: bool,
}

/// What the verifying walk collects for [`verify_witness`] (step 3).
#[derive(Debug)]
pub(crate) struct SeqLookup {
    slots: BTreeMap<u64, Slot>,
    checkpoints: u64,
    checkpoints_witnessed: u64,
    newest_checkpoint: Option<u64>,
    /// Where the chain starts: genesis or the prune anchor.
    base: ChainPoint,
    /// The walk did not start at genesis (a prune anchor, usable or not).
    pruned_start: bool,
    max_record_seq: u64,
    first_seq: Option<u64>,
}

impl SeqLookup {
    fn new<'a>(stated: impl Iterator<Item = &'a Anchor>) -> Self {
        let mut slots: BTreeMap<u64, Slot> = BTreeMap::new();
        for anchor in stated {
            let slot = slots.entry(anchor.seq).or_default();
            if !slot.stated.contains(&anchor.hash) {
                slot.stated.push(anchor.hash.clone());
            }
        }
        Self {
            slots,
            checkpoints: 0,
            checkpoints_witnessed: 0,
            newest_checkpoint: None,
            base: ChainPoint::genesis(),
            pruned_start: false,
            max_record_seq: 0,
            first_seq: None,
        }
    }

    /// Takes note of one stored record; `believable` = its own hash is right.
    pub(crate) fn observe(&mut self, record: &JournalRecord, believable: bool) {
        if !believable {
            return;
        }
        let slot = self.slots.get_mut(&record.seq);
        if matches!(record.body, RecordBody::Checkpoint { .. }) {
            self.checkpoints = self.checkpoints.saturating_add(1);
            self.newest_checkpoint = Some(self.newest_checkpoint.map_or(record.seq, |newest| newest.max(record.seq)));
            if slot.as_ref().is_some_and(|slot| slot.stated.contains(&record.hash)) {
                self.checkpoints_witnessed = self.checkpoints_witnessed.saturating_add(1);
            }
        }
        if let Some(slot) = slot
            && !slot.stored.contains(&record.hash)
        {
            if slot.stored.len() < MAX_STORED_PER_SEQ {
                slot.stored.push(record.hash.clone());
            } else {
                slot.stored_overflow = true;
            }
        }
    }

    /// Takes the end state of the walk.
    pub(crate) fn finish(&mut self, base: ChainPoint, pruned_start: bool, max_record_seq: u64, first_seq: Option<u64>) {
        self.base = base;
        self.pruned_start = pruned_start;
        self.max_record_seq = max_record_seq;
        self.first_seq = first_seq;
    }

    fn last_seq(&self) -> u64 {
        self.max_record_seq.max(self.base.seq)
    }

    /// The outcome of a readable statement (table of the module
    /// documentation; the same order of rules as the anchor comparison).
    fn outcome(&self, anchor: &Anchor) -> WitnessOutcome {
        if let Some(slot) = self.slots.get(&anchor.seq) {
            if slot.stored_overflow || slot.stored.iter().any(|stored| *stored != anchor.hash) {
                return WitnessOutcome::HashMismatch;
            }
            if slot.stored.contains(&anchor.hash) {
                return WitnessOutcome::Matches;
            }
        }
        if anchor.seq == self.base.seq {
            return if anchor.hash == self.base.hash { WitnessOutcome::Matches } else { WitnessOutcome::HashMismatch };
        }
        let last_seq = self.last_seq();
        if anchor.seq > last_seq {
            return WitnessOutcome::BeyondEnd { last_seq };
        }
        let first_seq = self.first_seq.unwrap_or(self.base.seq.saturating_add(1));
        if anchor.seq < first_seq && self.pruned_start {
            return WitnessOutcome::BeforeRetained { first_seq };
        }
        WitnessOutcome::Missing
    }
}

/// Checks the entries of a witness against the journal in `dir` (module
/// documentation, *Checking*). Reads only; never modifies the directory.
///
/// Cost: one verifying walk over the whole journal, as
/// [`verify_dir`](crate::store::verify_dir), plus a map of at most
/// [`MAX_WITNESS_EVENTS`] stated sequence numbers.
///
/// # Errors
///
/// Only [`JournalError::Io`] / [`JournalError::TooManySegments`] when the
/// directory or a segment cannot be read.
pub fn verify_witness(dir: impl AsRef<Path>, read: &WitnessRead) -> Result<WitnessReport, JournalError> {
    let taken = read.entries.get(..read.entries.len().min(MAX_WITNESS_EVENTS)).unwrap_or(&[]);
    let ignored_beyond_cap = (read.entries.len() - taken.len()) as u64;
    let mut lookup = SeqLookup::new(taken.iter().filter_map(|entry| readable(&entry.statement).ok()));
    scan_with_lookup(dir.as_ref(), &mut lookup)?;

    let mut counts = WitnessCounts::default();
    let mut checks = Vec::with_capacity(taken.len());
    let mut highest_stated_seq: Option<u64> = None;
    for entry in taken {
        let check = match readable(&entry.statement) {
            Err(reason) => WitnessCheck {
                record_id: entry.record_id,
                seq: None,
                logged_delay_ms: None,
                outcome: WitnessOutcome::Unreadable(reason),
            },
            Ok(anchor) => {
                highest_stated_seq = Some(highest_stated_seq.map_or(anchor.seq, |high| high.max(anchor.seq)));
                let logged_delay_ms = entry.logged_utc_ms.map(|logged| logged.saturating_sub(anchor.utc_ms));
                if logged_delay_ms.is_some_and(|delay| delay.unsigned_abs() > MAX_LOGGED_DELAY_MS.unsigned_abs()) {
                    counts.logged_out_of_window = counts.logged_out_of_window.saturating_add(1);
                }
                WitnessCheck {
                    record_id: entry.record_id,
                    seq: Some(anchor.seq),
                    logged_delay_ms,
                    outcome: lookup.outcome(anchor),
                }
            }
        };
        let counter = match check.outcome {
            WitnessOutcome::Matches => &mut counts.matches,
            WitnessOutcome::HashMismatch => &mut counts.hash_mismatch,
            WitnessOutcome::Missing => &mut counts.missing,
            WitnessOutcome::BeyondEnd { .. } => &mut counts.beyond_end,
            WitnessOutcome::BeforeRetained { .. } => &mut counts.before_retained,
            WitnessOutcome::Unreadable(_) => &mut counts.unreadable,
        };
        *counter = counter.saturating_add(1);
        checks.push(check);
    }

    let verdict = if counts.hash_mismatch + counts.missing + counts.beyond_end > 0 {
        WitnessVerdict::Contradicted
    } else if counts.logged_out_of_window > 0 {
        WitnessVerdict::LoggedOutOfWindow
    } else if lookup.checkpoints > 0 && counts.matches == 0 {
        WitnessVerdict::NoWitnessEvents
    } else if counts.matches > 0 {
        WitnessVerdict::Consistent
    } else if checks.is_empty() {
        WitnessVerdict::NothingToCompare
    } else {
        WitnessVerdict::Inconclusive
    };
    Ok(WitnessReport {
        verdict,
        checks,
        counts,
        ignored_beyond_cap,
        other_events: read.other_events,
        witness_more: read.more,
        journal_checkpoints: lookup.checkpoints,
        journal_checkpoints_witnessed: lookup.checkpoints_witnessed,
        newest_journal_checkpoint: lookup.newest_checkpoint,
        highest_stated_seq,
        journal_last_seq: lookup.last_seq(),
    })
}

#[cfg(test)]
mod tests;
