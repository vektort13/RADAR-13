//! The verifying walk over all segments, shared by `open`, `verify_dir` and
//! (record by record, through [`Walker`]) `read_forward`.
//!
//! The algorithm is described in the [store documentation](crate::store).

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use r13_model::{JournalRecord, RecordBody};

use crate::chain::{self, ChainPoint};
use crate::error::JournalError;
use crate::store::anchor::{Anchor, read_optional_anchor};
use crate::store::segment::{LineReader, SegmentInfo, list_segments};
use crate::store::{AnchorStatus, AnomalyAt, AnomalyKind, BreakAt, BreakKind, Capped, PRUNE_ANCHOR_FILE};
use crate::witness::SeqLookup;

/// Read buffer per segment file.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// Where the walk starts.
#[derive(Debug)]
pub(crate) enum Start {
    /// No prune anchor: the first record must be record 1 after the genesis hash.
    Genesis,
    /// The retained chain must continue from this anchor.
    Pruned(Anchor),
    /// A prune anchor exists but is unusable.
    PruneAnchorUnreadable,
}

/// What the next record is checked against.
#[derive(Debug)]
enum Expect {
    /// It must directly follow this position.
    After(ChainPoint),
    /// A break was just reported and there is no usable position: the next
    /// record that is valid on its own becomes the new position.
    Resync,
}

/// The interrupted write at the end of the last segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TornTail {
    pub(crate) path: PathBuf,
    /// Length the file must be truncated to (end of the last complete line).
    pub(crate) keep_len: u64,
    /// Number of bytes after `keep_len`.
    pub(crate) bytes: u64,
}

/// The last segment file, for the writer to continue in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tail {
    pub(crate) path: PathBuf,
    /// The number in the file name.
    pub(crate) first_seq: u64,
    /// Length of the complete lines (the torn tail excluded).
    pub(crate) len: u64,
    /// Whether at least one line of the file parsed as a record.
    pub(crate) has_records: bool,
}

/// Everything the walk found.
#[derive(Debug)]
pub(crate) struct Scan {
    pub(crate) segments: usize,
    pub(crate) records: u64,
    pub(crate) first_seq: Option<u64>,
    /// Largest sequence number claimed anywhere: by any parsed record
    /// (whether or not it verified), by a segment name or by the prune anchor.
    pub(crate) max_seq_seen: u64,
    pub(crate) last_verified: ChainPoint,
    /// Wall clock of the first and of the last line that parsed as a record.
    pub(crate) first_utc_ms: Option<i64>,
    pub(crate) last_utc_ms: Option<i64>,
    /// Whether the last non-checkpoint record is a `ServiceStop`; `None` when
    /// there is no such record.
    pub(crate) clean_stop: Option<bool>,
    /// Non-checkpoint records after the last checkpoint record.
    pub(crate) since_checkpoint: u64,
    /// Sequence number of the last line that parsed as a checkpoint record.
    pub(crate) last_checkpoint_seq: Option<u64>,
    pub(crate) breaks: Capped<BreakAt>,
    pub(crate) anomalies: Capped<AnomalyAt>,
    pub(crate) torn: Option<TornTail>,
    pub(crate) tail: Option<Tail>,
    pub(crate) pruned_prefix: bool,
    pub(crate) anchor: AnchorStatus,
}

enum Outcome {
    Verified,
    Reanchored { onto_seq: u64 },
    Broken(BreakKind),
}

/// The verifying walk, one line at a time. [`scan`] feeds it every line of
/// every segment; `read_forward` feeds it the lines from one segment on and
/// takes the findings out after every line.
pub(crate) struct Walker<'a> {
    probe: Option<&'a Anchor>,
    probe_match: bool,
    probe_diverged: bool,
    pub(crate) start: Start,
    /// `None` until the first record is seen.
    expect: Option<Expect>,
    /// An unreadable line came before the first record.
    resync_at_start: bool,
    /// Set while segments left over by an interrupted prune are walked.
    leftover_anchor: Option<Anchor>,
    last_verified: ChainPoint,
    pub(crate) max_record_seq: u64,
    records: u64,
    pub(crate) first_seq: Option<u64>,
    first_utc_ms: Option<i64>,
    last_utc_ms: Option<i64>,
    clean_stop: Option<bool>,
    since_checkpoint: u64,
    last_checkpoint_seq: Option<u64>,
    /// The record stored directly before the current one, for time anomalies.
    pub(crate) prev: Option<JournalRecord>,
    pub(crate) breaks: Capped<BreakAt>,
    pub(crate) anomalies: Capped<AnomalyAt>,
    scratch: Vec<u8>,
    /// What `verify_witness` wants to know about the stored records; fed
    /// with every parsed record and whether it is believable.
    lookup: Option<&'a mut SeqLookup>,
}

/// Where the walk of `dir` starts: genesis, or the prune anchor when
/// `prune-anchor.json` exists (unusable when it cannot be parsed).
pub(crate) fn read_start(dir: &Path) -> Result<Start, JournalError> {
    match read_optional_anchor(&dir.join(PRUNE_ANCHOR_FILE)) {
        Ok(None) => Ok(Start::Genesis),
        Ok(Some(anchor)) => Ok(Start::Pruned(anchor)),
        Err(JournalError::BadAnchorFile { .. }) => Ok(Start::PruneAnchorUnreadable),
        Err(e) => Err(e),
    }
}

impl<'a> Walker<'a> {
    /// A walker that starts in the middle of the journal, at the first line
    /// of a segment: its first record is checked on its own (as after a
    /// break), not against genesis or the prune anchor. Breaks and anomalies
    /// of the earlier segments are not known to it, and neither are the
    /// sequence numbers they carry.
    pub(crate) fn resume() -> Self {
        let mut walker = Self::new(None, Start::Genesis);
        walker.resync_at_start = true;
        walker
    }

    pub(crate) fn new(probe: Option<&'a Anchor>, start: Start) -> Self {
        let last_verified = match &start {
            Start::Pruned(a) => ChainPoint { seq: a.seq, hash: a.hash.clone() },
            Start::Genesis | Start::PruneAnchorUnreadable => ChainPoint::genesis(),
        };
        let mut breaks = Capped::new();
        if matches!(start, Start::PruneAnchorUnreadable) {
            breaks.push(BreakAt {
                segment: PRUNE_ANCHOR_FILE.to_string(),
                line: 0,
                seq: None,
                kind: BreakKind::PruneAnchorUnreadable,
            });
        }
        Self {
            probe,
            probe_match: false,
            probe_diverged: false,
            start,
            expect: None,
            resync_at_start: false,
            leftover_anchor: None,
            last_verified,
            max_record_seq: 0,
            records: 0,
            first_seq: None,
            first_utc_ms: None,
            last_utc_ms: None,
            clean_stop: None,
            since_checkpoint: 0,
            last_checkpoint_seq: None,
            prev: None,
            breaks,
            anomalies: Capped::new(),
            scratch: Vec::new(),
            lookup: None,
        }
    }

    /// The position the chain starts from: genesis or the prune anchor.
    pub(crate) fn base(&self) -> ChainPoint {
        match &self.start {
            Start::Pruned(a) => ChainPoint { seq: a.seq, hash: a.hash.clone() },
            Start::Genesis | Start::PruneAnchorUnreadable => ChainPoint::genesis(),
        }
    }

    /// Decides what the very first record is checked against.
    fn initial_expect(&mut self, seg: &SegmentInfo, line: u64, first: &JournalRecord) -> Expect {
        if self.resync_at_start {
            return Expect::Resync;
        }
        match &self.start {
            Start::Genesis => Expect::After(ChainPoint::genesis()),
            Start::PruneAnchorUnreadable => Expect::Resync,
            Start::Pruned(anchor) if first.seq > anchor.seq => {
                Expect::After(ChainPoint { seq: anchor.seq, hash: anchor.hash.clone() })
            }
            Start::Pruned(anchor) => {
                // Records that the prune anchor already covers are still
                // here: a prune was interrupted before the delete.
                self.anomalies.push(AnomalyAt {
                    segment: seg.name.clone(),
                    line,
                    kind: AnomalyKind::PruneLeftover { anchor_seq: anchor.seq, first_seq: first.seq },
                });
                self.leftover_anchor = Some(anchor.clone());
                if first.seq == 1 { Expect::After(ChainPoint::genesis()) } else { Expect::Resync }
            }
        }
    }

    fn check(&mut self, rec: &JournalRecord, raw: &[u8], first_line_of_segment: bool) -> Outcome {
        if let Err(b) = chain::verify_self(rec) {
            return Outcome::Broken(BreakKind::Chain(b));
        }
        self.scratch.clear();
        if serde_json::to_writer(&mut self.scratch, rec).is_err() || self.scratch.as_slice() != raw {
            return Outcome::Broken(BreakKind::NonCanonical);
        }
        match &self.expect {
            None | Some(Expect::Resync) => Outcome::Verified,
            Some(Expect::After(point)) => match chain::check_link(point, rec) {
                Ok(()) => Outcome::Verified,
                Err(b) => {
                    let reanchor = first_line_of_segment
                        && rec.prev == self.last_verified.hash
                        && rec.seq > self.max_record_seq
                        && rec.seq > self.last_verified.seq;
                    if reanchor {
                        Outcome::Reanchored { onto_seq: self.last_verified.seq }
                    } else {
                        Outcome::Broken(BreakKind::Chain(b))
                    }
                }
            },
        }
    }

    /// Checks one parsed record and moves the walk on. Returns whether the
    /// record verified (directly, or as an accepted re-anchor); a record at
    /// which a break is reported returns `false`. The record is kept in
    /// `prev` until the next one.
    pub(crate) fn on_record(
        &mut self,
        seg: &SegmentInfo,
        line: u64,
        first_record_of_segment: bool,
        raw: &[u8],
        rec: JournalRecord,
    ) -> bool {
        if self.expect.is_none() {
            let expect = self.initial_expect(seg, line, &rec);
            self.expect = Some(expect);
        }
        if first_record_of_segment && rec.seq != seg.first_seq {
            self.breaks.push(BreakAt {
                segment: seg.name.clone(),
                line,
                seq: Some(rec.seq),
                kind: BreakKind::SegmentNameMismatch { name_seq: seg.first_seq, first_seq: rec.seq },
            });
        }

        let outcome = self.check(&rec, raw, line == 1);
        // Whether the record's own `seq` and `hash` can be believed: a record
        // that fails its own hash check proves nothing about either. Only
        // believable records are compared with anchors.
        let self_consistent = !matches!(
            outcome,
            Outcome::Broken(BreakKind::Chain(
                chain::ChainBreak::BadSchema { .. }
                    | chain::ChainBreak::MalformedHash
                    | chain::ChainBreak::HashMismatch
            ))
        );
        let verified = matches!(outcome, Outcome::Verified | Outcome::Reanchored { .. });
        match outcome {
            Outcome::Verified | Outcome::Reanchored { .. } => {
                if let Outcome::Reanchored { onto_seq } = outcome {
                    self.anomalies.push(AnomalyAt {
                        segment: seg.name.clone(),
                        line,
                        kind: AnomalyKind::Reanchored { seq: rec.seq, onto_seq },
                    });
                }
                if let Some(prev) = &self.prev {
                    for anomaly in chain::link_anomalies(prev, &rec) {
                        self.anomalies.push(AnomalyAt {
                            segment: seg.name.clone(),
                            line,
                            kind: AnomalyKind::Time(anomaly),
                        });
                    }
                }
                self.last_verified = ChainPoint::of(&rec);
                self.expect = Some(Expect::After(ChainPoint::of(&rec)));
            }
            Outcome::Broken(kind) => {
                self.breaks.push(BreakAt { segment: seg.name.clone(), line, seq: Some(rec.seq), kind });
                // Continue from what is actually stored, so that one damaged
                // record is one break.
                self.expect =
                    Some(if chain::is_hash(&rec.hash) { Expect::After(ChainPoint::of(&rec)) } else { Expect::Resync });
            }
        }

        if self_consistent {
            if let Some(anchor) = &self.leftover_anchor
                && rec.seq == anchor.seq
                && rec.hash != anchor.hash
            {
                self.breaks.push(BreakAt {
                    segment: seg.name.clone(),
                    line,
                    seq: Some(rec.seq),
                    kind: BreakKind::PruneAnchorMismatch { anchor_seq: anchor.seq },
                });
            }
            if let Some(probe) = self.probe
                && rec.seq == probe.seq
            {
                if rec.hash == probe.hash {
                    self.probe_match = true;
                } else {
                    self.probe_diverged = true;
                }
            }
        }
        if let Some(lookup) = self.lookup.as_mut() {
            lookup.observe(&rec, self_consistent);
        }

        self.records = self.records.saturating_add(1);
        self.first_seq.get_or_insert(rec.seq);
        // Every claimed number counts here, believable or not: the writer
        // must never hand out a sequence number that some stored line
        // already carries.
        self.max_record_seq = self.max_record_seq.max(rec.seq);
        self.first_utc_ms.get_or_insert(rec.at.utc_ms);
        self.last_utc_ms = Some(rec.at.utc_ms);
        match &rec.body {
            RecordBody::Checkpoint { .. } => {
                self.since_checkpoint = 0;
                self.last_checkpoint_seq = Some(rec.seq);
            }
            RecordBody::ServiceStop { .. } => {
                self.clean_stop = Some(true);
                self.since_checkpoint = self.since_checkpoint.saturating_add(1);
            }
            _ => {
                self.clean_stop = Some(false);
                self.since_checkpoint = self.since_checkpoint.saturating_add(1);
            }
        }
        self.prev = Some(rec);
        verified
    }

    /// Records an unreadable line (a break) and resynchronises.
    pub(crate) fn on_unreadable(&mut self, seg: &SegmentInfo, line: u64) {
        self.breaks.push(BreakAt { segment: seg.name.clone(), line, seq: None, kind: BreakKind::Unreadable });
        if self.expect.is_none() {
            self.resync_at_start = true;
        } else {
            self.expect = Some(Expect::Resync);
        }
        // Times are not compared across a hole.
        self.prev = None;
    }

    fn anchor_status(&self) -> AnchorStatus {
        let Some(anchor) = self.probe else { return AnchorStatus::NotProvided };
        let anchor_seq = anchor.seq;
        if self.probe_diverged {
            return AnchorStatus::Diverged { anchor_seq };
        }
        if self.probe_match {
            return AnchorStatus::Matches;
        }
        // No stored record carries the anchored sequence number.
        let base = self.base();
        if anchor_seq == base.seq {
            return if anchor.hash == base.hash {
                AnchorStatus::Matches
            } else {
                AnchorStatus::Diverged { anchor_seq }
            };
        }
        let last_seq = self.max_record_seq.max(base.seq);
        if anchor_seq > last_seq {
            return AnchorStatus::TailTruncated { anchor_seq, last_seq };
        }
        let first_seq = self.first_seq.unwrap_or(base.seq.saturating_add(1));
        if anchor_seq < first_seq && !matches!(self.start, Start::Genesis) {
            return AnchorStatus::BeforeRetained { anchor_seq, first_seq };
        }
        AnchorStatus::Diverged { anchor_seq }
    }
}

/// Walks every segment of `dir` and verifies the chain. `probe`, when given,
/// is compared with the stored record of the same sequence number. Reads
/// only; never modifies the directory.
pub(crate) fn scan(dir: &Path, probe: Option<&Anchor>) -> Result<Scan, JournalError> {
    scan_with(dir, probe, None)
}

/// The walk of [`scan`] that also feeds `lookup` with every parsed record
/// and completes it with the end state of the walk (for
/// `crate::witness::verify_witness`).
pub(crate) fn scan_with_lookup(dir: &Path, lookup: &mut SeqLookup) -> Result<(), JournalError> {
    scan_with(dir, None, Some(lookup)).map(|_| ())
}

fn scan_with(dir: &Path, probe: Option<&Anchor>, lookup: Option<&mut SeqLookup>) -> Result<Scan, JournalError> {
    let segments = list_segments(dir)?;
    let start = read_start(dir)?;
    let mut walker = Walker::new(probe, start);
    walker.lookup = lookup;
    let mut torn = None;
    let mut tail = None;
    let last_index = segments.len().checked_sub(1);

    for (index, seg) in segments.iter().enumerate() {
        let is_last = Some(index) == last_index;
        let file = File::open(&seg.path).map_err(|e| JournalError::io("open segment", &seg.path, e))?;
        let mut reader = LineReader::new(BufReader::with_capacity(READ_BUFFER_BYTES, file));
        let mut line_no = 0u64;
        let mut has_records = false;
        // In the last segment an unreadable line is held back until it is
        // known whether another line follows: the very last one is the torn
        // tail, any other is a break.
        let mut held: Option<(u64, u64)> = None;
        loop {
            let line = match reader.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) => return Err(JournalError::io("read segment", &seg.path, e)),
            };
            line_no += 1;
            if let Some((held_line, _)) = held.take() {
                walker.on_unreadable(seg, held_line);
            }
            let parsed = if line.oversized || !line.terminated {
                None
            } else {
                serde_json::from_slice::<JournalRecord>(line.bytes).ok()
            };
            match parsed {
                Some(rec) => {
                    walker.on_record(seg, line_no, !has_records, line.bytes, rec);
                    has_records = true;
                }
                None if is_last => held = Some((line_no, line.start)),
                None => walker.on_unreadable(seg, line_no),
            }
        }
        let end = reader.offset();
        let mut complete_len = end;
        if let Some((_, start_offset)) = held {
            complete_len = start_offset;
            torn = Some(TornTail {
                path: seg.path.clone(),
                keep_len: start_offset,
                bytes: end.saturating_sub(start_offset),
            });
        }
        if is_last {
            tail = Some(Tail { path: seg.path.clone(), first_seq: seg.first_seq, len: complete_len, has_records });
        }
    }

    let base_seq = walker.base().seq;
    let max_name_seq = segments.last().map_or(0, |s| s.first_seq);
    let pruned_prefix = match walker.start {
        Start::Genesis => false,
        Start::Pruned(_) | Start::PruneAnchorUnreadable => walker.first_seq.is_none_or(|s| s > 1),
    };
    let anchor = walker.anchor_status();
    let base = walker.base();
    let pruned_start = !matches!(walker.start, Start::Genesis);
    if let Some(lookup) = walker.lookup.take() {
        lookup.finish(base, pruned_start, walker.max_record_seq, walker.first_seq);
    }
    Ok(Scan {
        segments: segments.len(),
        records: walker.records,
        first_seq: walker.first_seq,
        max_seq_seen: walker.max_record_seq.max(max_name_seq).max(base_seq),
        last_verified: walker.last_verified,
        first_utc_ms: walker.first_utc_ms,
        last_utc_ms: walker.last_utc_ms,
        clean_stop: walker.clean_stop,
        since_checkpoint: walker.since_checkpoint,
        last_checkpoint_seq: walker.last_checkpoint_seq,
        breaks: walker.breaks,
        anomalies: walker.anomalies,
        torn,
        tail,
        pruned_prefix,
        anchor,
    })
}
