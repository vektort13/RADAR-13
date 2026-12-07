//! Retention: removing the oldest segments.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

use r13_model::JournalRecord;

use crate::chain::is_hash;
use crate::error::JournalError;
use crate::store::PRUNE_ANCHOR_FILE;
use crate::store::anchor::{Anchor, read_optional_anchor, write_anchor};
use crate::store::segment::{LineReader, list_segments};

/// Read buffer per segment file.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// What [`prune`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneReport {
    /// Number of segment files removed by this call.
    pub deleted_segments: usize,
    /// Their total size in bytes.
    pub deleted_bytes: u64,
    /// Number of segment files that remain.
    pub remaining_segments: usize,
    /// Their total size in bytes, as listed at the start of the call (a
    /// writer may have appended to the newest one meanwhile).
    pub remaining_bytes: u64,
    /// The prune anchor now in force: the last record that retention removed
    /// (by this or an earlier call). `None` when nothing was ever pruned.
    pub anchor: Option<Anchor>,
    /// The sequence numbers this call removed, both ends included, by the
    /// segment file names: from the first number of the oldest removed
    /// segment to the number before the first kept segment. `None` when
    /// nothing was removed.
    pub removed_seqs: Option<(u64, u64)>,
    /// The first record of the oldest segment that remains (its `seq`, `hash`
    /// and wall clock), read after the removal: the chain is verifiable from
    /// it on, and its `prev` is the hash of [`anchor`](Self::anchor). `None`
    /// when nothing was removed or that segment holds no record with a
    /// well-formed hash.
    pub first_kept: Option<Anchor>,
    /// The error that stopped the call after it had removed at least one
    /// segment (an error before any removal is returned as `Err`): the
    /// removed segments stay removed and this report says which; the rest
    /// was not done. `None` when the call completed.
    pub stopped_by: Option<String>,
}

/// The anchor of the first (`first = true`) or the last record in a segment
/// file whose `hash` field is a well-formed hash; `None` when the file
/// contains no such record.
fn record_anchor(path: &Path, first: bool) -> Result<Option<Anchor>, JournalError> {
    let file = File::open(path).map_err(|e| JournalError::io("open segment", path, e))?;
    let mut reader = LineReader::new(BufReader::with_capacity(READ_BUFFER_BYTES, file));
    let mut found = None;
    loop {
        let line = match reader.next_line() {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => return Err(JournalError::io("read segment", path, e)),
        };
        if line.oversized || !line.terminated {
            continue;
        }
        if let Ok(record) = serde_json::from_slice::<JournalRecord>(line.bytes)
            && is_hash(&record.hash)
        {
            found = Some(Anchor { seq: record.seq, hash: record.hash, utc_ms: record.at.utc_ms });
            if first {
                break;
            }
        }
    }
    Ok(found)
}

/// Retention: removes whole segments, oldest first, while the segments
/// together are larger than `keep_bytes` and more than one segment exists.
/// The same as [`prune_protecting`] with nothing protected.
///
/// For each segment to be removed, `prune-anchor.json` is first replaced
/// (atomically) with the anchor — `seq`, `hash`, wall clock — of the last
/// record in that segment, and only then is the file deleted. The first
/// remaining record names exactly that hash as its `prev`, so the remaining
/// chain verifies from the anchor and reports `pruned_prefix = true`. The
/// anchor only ever moves forward.
///
/// Guarantees and limits:
///
/// * The newest segment is never removed, whatever `keep_bytes` says, so the
///   call is safe while a writer is open on the directory. Do not run two
///   prunes on the same directory at the same time.
/// * A crash between the two steps leaves a segment that the anchor already
///   covers. Verification tolerates this (`AnomalyKind::PruneLeftover`) and
///   the next call removes the file.
/// * Sizes are whole files: the result can be up to one segment above
///   `keep_bytes`, and nothing is removed from inside a segment.
/// * The chain is not verified first. Pruning removes evidence, including
///   evidence of breaks inside the removed segments. If a removed segment
///   contains no record with a well-formed hash, the anchor is left
///   unchanged and the remaining chain then reports a sequence gap at its
///   start — the damage stays visible.
/// * After pruning, an external anchor that refers to a removed record can
///   no longer be checked (`AnchorStatus::BeforeRetained`).
///
/// Errors: [`JournalError::Io`] when the directory cannot be listed, a
/// segment cannot be read or deleted, or the anchor cannot be written,
/// before any segment was removed. An error after a removal ends the call
/// with `Ok`: the report names what was removed and the error in
/// [`PruneReport::stopped_by`], so that the caller can record the removal.
/// The directory is consistent after an error; segments removed before it
/// stay removed.
pub fn prune(dir: impl AsRef<Path>, keep_bytes: u64) -> Result<PruneReport, JournalError> {
    prune_protecting(dir, keep_bytes, None)
}

/// [`prune`], except that the segment holding the record numbered
/// `protected_seq` is never removed, and so neither is any later segment.
/// A segment holds the numbers from its own first number (its file name)
/// to the one before the next segment's first number.
///
/// [`JournalWriter::prune`](crate::store::JournalWriter::prune) passes the
/// newest checkpoint record, so that `checkpoint.json` always names a
/// record that is still stored and the local anchor stays checkable. With
/// `None` nothing beyond the newest segment is protected.
///
/// Guarantees, limits and errors as for [`prune`].
pub fn prune_protecting(
    dir: impl AsRef<Path>,
    keep_bytes: u64,
    protected_seq: Option<u64>,
) -> Result<PruneReport, JournalError> {
    let dir = dir.as_ref();
    let segments = list_segments(dir)?;
    let anchor_path = dir.join(PRUNE_ANCHOR_FILE);
    let mut anchor = match read_optional_anchor(&anchor_path) {
        Ok(anchor) => anchor,
        // An unusable anchor is replaced by the next one written below.
        Err(JournalError::BadAnchorFile { .. }) => None,
        Err(e) => return Err(e),
    };

    let mut remaining_bytes = segments.iter().fold(0u64, |sum, s| sum.saturating_add(s.len));
    let mut report = PruneReport {
        deleted_segments: 0,
        deleted_bytes: 0,
        remaining_segments: segments.len(),
        remaining_bytes,
        anchor: None,
        removed_seqs: None,
        first_kept: None,
        stopped_by: None,
    };
    // Every segment but the newest has a successor; the successor's first
    // number ends the segment.
    for (seg, next) in segments.iter().zip(segments.iter().skip(1)) {
        if remaining_bytes <= keep_bytes {
            break;
        }
        if protected_seq.is_some_and(|protected| protected < next.first_seq) {
            // This segment holds the protected record (or comes after it).
            break;
        }
        if let Err(e) = remove_segment(&seg.path, &anchor_path, &mut anchor) {
            if report.deleted_segments == 0 {
                return Err(e);
            }
            report.stopped_by = Some(e.to_string());
            break;
        }
        remaining_bytes = remaining_bytes.saturating_sub(seg.len);
        report.deleted_segments += 1;
        report.deleted_bytes = report.deleted_bytes.saturating_add(seg.len);
        report.remaining_segments = report.remaining_segments.saturating_sub(1);
        report.remaining_bytes = remaining_bytes;
        let to = next.first_seq.saturating_sub(1);
        report.removed_seqs = Some(report.removed_seqs.map_or((seg.first_seq, to), |(from, _)| (from, to)));
    }
    if report.deleted_segments > 0
        && let Some(first_kept) = segments.get(report.deleted_segments)
    {
        match record_anchor(&first_kept.path, true) {
            Ok(found) => report.first_kept = found,
            Err(e) => {
                report.stopped_by.get_or_insert_with(|| e.to_string());
            }
        }
    }
    report.anchor = anchor;
    Ok(report)
}

/// Moves the prune anchor to the last record of the segment at `path` (when
/// that is later than the current one), then deletes the segment.
fn remove_segment(path: &Path, anchor_path: &Path, anchor: &mut Option<Anchor>) -> Result<(), JournalError> {
    if let Some(last) = record_anchor(path, false)?
        && anchor.as_ref().is_none_or(|current| last.seq > current.seq)
    {
        write_anchor(anchor_path, &last)?;
        *anchor = Some(last);
    }
    fs::remove_file(path).map_err(|e| JournalError::io("delete segment", path, e))
}
