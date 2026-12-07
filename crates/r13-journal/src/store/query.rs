//! Read-only operations on a journal directory: verification and paging.

use std::collections::VecDeque;
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use r13_model::{JournalRecord, MAX_EVENTS_PER_REPLY, MAX_FRAME_BYTES};

use crate::error::JournalError;
use crate::store::anchor::Anchor;
use crate::store::scan::scan;
use crate::store::segment::{LineReader, list_segments};
use crate::store::{AnchorStatus, AnomalyAt, BreakAt, MAX_PAGE_LIMIT, MAX_RECORD_BYTES};

/// Read buffer per segment file.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// Result of [`verify_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    /// Number of lines that parsed as records (whether or not they verified).
    pub records: u64,
    /// `seq` of the first stored record, `None` when there is none.
    pub first_seq: Option<u64>,
    /// `seq` of the last record that verified. 0 for an empty journal; the
    /// prune anchor's `seq` when nothing after it verified.
    pub last_seq: u64,
    /// Hash of the last record that verified (the genesis hash, or the prune
    /// anchor's hash, when none did).
    pub head: String,
    /// The first breaks in file order, at most
    /// [`MAX_REPORTED`](crate::store::MAX_REPORTED).
    pub breaks: Vec<BreakAt>,
    /// The number of breaks found, which may exceed `breaks.len()`.
    pub breaks_total: u64,
    /// The first anomalies in file order, at most
    /// [`MAX_REPORTED`](crate::store::MAX_REPORTED).
    pub anomalies: Vec<AnomalyAt>,
    /// The number of anomalies found, which may exceed `anomalies.len()`.
    pub anomalies_total: u64,
    /// The last line of the last segment is an interrupted write. It is not
    /// counted as a break and, unlike `JournalWriter::open`, verification
    /// does not remove it.
    pub torn_tail: bool,
    /// The beginning of the journal is absent: verification started from
    /// `prune-anchor.json`, not from the first record ever written.
    pub pruned_prefix: bool,
    /// Result of comparing with the anchor passed to [`verify_dir`].
    pub anchor: AnchorStatus,
    /// Number of segment files read.
    pub segments: usize,
}

impl VerifyReport {
    /// No break was found. On its own this proves only what the
    /// [store documentation](crate::store) lists under "without any anchor".
    pub fn chain_intact(&self) -> bool {
        self.breaks_total == 0
    }

    /// No break was found **and** the anchor matches: the stored history up
    /// to the anchored record is the one the anchor was taken from, to the
    /// extent that the anchor itself is trustworthy.
    pub fn anchored(&self) -> bool {
        self.breaks_total == 0 && self.anchor == AnchorStatus::Matches
    }
}

/// Verifies the journal stored in `dir` without changing anything, and —
/// when `anchor` is given — compares it with that anchor.
///
/// The walk, the checks and their order are described in the
/// [store documentation](crate::store), as is what a clean report proves.
/// To repeat the essential limits here:
///
/// * A clean report without an anchor shows that every stored record is
///   unmodified and in order **unless the hashes after a change were
///   recomputed**; the hash is not keyed.
/// * Removal of the newest records is detected **only** with an anchor that
///   was kept outside the directory ([`AnchorStatus::TailTruncated`]).
/// * A rollback of the directory together with every anchor the verifier is
///   given cannot be detected.
///
/// The anchor is compared with the stored record of the same `seq`; when no
/// such record exists the status says why (see [`AnchorStatus`]).
/// `checkpoint.json` inside the directory is not consulted here: pass it
/// explicitly (after [`read_anchor`](crate::store::read_anchor)) if that is
/// wanted.
///
/// It is safe to run while a writer is appending; the record being written
/// at that moment may then show up as a torn tail.
///
/// Errors: only [`JournalError::Io`] / [`JournalError::TooManySegments`]
/// when the directory or a segment cannot be read. Damage is reported in the
/// result, not as an error.
pub fn verify_dir(dir: impl AsRef<Path>, anchor: Option<&Anchor>) -> Result<VerifyReport, JournalError> {
    let found = scan(dir.as_ref(), anchor)?;
    Ok(VerifyReport {
        records: found.records,
        first_seq: found.first_seq,
        last_seq: found.last_verified.seq,
        head: found.last_verified.hash,
        breaks: found.breaks.items,
        breaks_total: found.breaks.total,
        anomalies: found.anomalies.items,
        anomalies_total: found.anomalies.total,
        torn_tail: found.torn.is_some(),
        pruned_prefix: found.pruned_prefix,
        anchor: found.anchor,
        segments: found.segments,
    })
}

/// Upper bound of the bytes of a `ServerMessage::Events` reply that are not
/// its records. The envelope
/// `{"type":"events","request":18446744073709551615,"records":[],"more":false}`
/// is 73 bytes with the longest possible request number; 128 leaves a margin
/// and is checked against the real encoding by a test.
pub const EVENTS_REPLY_ENVELOPE_BYTES: usize = 128;

/// Smallest byte budget with which a page is guaranteed not to exceed it:
/// twice [`MAX_RECORD_BYTES`]. One stored line is at most `MAX_RECORD_BYTES`
/// long, and its re-encoding is longer than the line only by the `null`s of
/// optional fields the line left out — a few hundred bytes at most.
pub const MIN_GUARANTEED_PAGE_BYTES: usize = 2 * MAX_RECORD_BYTES;

/// A page that has less than this many bytes left is treated as full without
/// reading older segments: no record this build writes is that short (the
/// two hashes alone are 128 characters).
const MIN_RECORD_BYTES: usize = 200;

const _: () = assert!(MAX_FRAME_BYTES - EVENTS_REPLY_ENVELOPE_BYTES >= MIN_GUARANTEED_PAGE_BYTES);
const _: () = assert!(MAX_EVENTS_PER_REPLY as usize <= MAX_PAGE_LIMIT);

/// How large a page may be: a number of records and a number of encoded
/// bytes. The page ends at whichever is reached first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PageLimit {
    /// Largest number of records. Clamped to [`MAX_PAGE_LIMIT`]; 0 reads
    /// nothing.
    pub records: usize,
    /// Largest [`Page::encoded_bytes`]: the size of the page's records as
    /// compact JSON, joined by commas.
    pub encoded_bytes: usize,
}

impl PageLimit {
    /// A limit on both the number of records and the encoded size.
    pub const fn new(records: usize, encoded_bytes: usize) -> Self {
        Self { records, encoded_bytes }
    }

    /// A limit on the number of records only. The page can then be as large
    /// as `records` times [`MAX_RECORD_BYTES`] and more: use it for local
    /// processing, never for a reply that must fit a frame.
    pub const fn records(records: usize) -> Self {
        Self { records, encoded_bytes: usize::MAX }
    }

    /// The limit of one `ServerMessage::Events` reply to a `GetEvents` that
    /// asked for `limit` records: at most `r13_model::MAX_EVENTS_PER_REPLY`
    /// records, and at most `r13_model::MAX_FRAME_BYTES` minus
    /// [`EVENTS_REPLY_ENVELOPE_BYTES`] bytes, so that the reply built from
    /// the page always fits one frame.
    pub const fn for_events_reply(limit: u32) -> Self {
        let records = if limit > MAX_EVENTS_PER_REPLY { MAX_EVENTS_PER_REPLY } else { limit };
        Self { records: records as usize, encoded_bytes: MAX_FRAME_BYTES - EVENTS_REPLY_ENVELOPE_BYTES }
    }
}

/// One page of records, newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Matching records in descending `seq` order (as stored: descending
    /// file order).
    pub records: Vec<JournalRecord>,
    /// `false` guarantees that no older matching record exists. `true` means
    /// that an older matching record was seen and did not fit the page, or
    /// that older segments were not examined because the page was already
    /// full.
    pub more: bool,
    /// Lines that were skipped because they are not records (unterminated,
    /// too long, or not parsable).
    pub skipped_lines: u64,
    /// Size of `records` as this build encodes them: the sum of the compact
    /// JSON length of every record plus one comma between neighbours — what
    /// stands between `[` and `]` when the page is sent as a JSON array. 0
    /// for an empty page.
    pub encoded_bytes: usize,
}

/// A sink that only counts what is written to it.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Length of the compact JSON of `record` as this build writes it, or `None`
/// if it cannot be encoded (not reachable with the model types).
pub(crate) fn encoded_len(record: &JournalRecord) -> Option<usize> {
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, record).ok()?;
    Some(count.0)
}

/// Reads the newest records for which `predicate` returns `true`, newest
/// first, up to `limit`, considering only records with `seq < before_seq`
/// when `before_seq` is given. To page backwards, pass the `seq` of the last
/// record of the previous page as `before_seq`.
///
/// # The limit
///
/// 1. `limit.records` is clamped to [`MAX_PAGE_LIMIT`]. With 0 nothing is
///    read and `more` is `true` when any segment exists.
/// 2. Every matching record costs its encoded length (compact JSON as this
///    build writes the typed record, which for a verified journal is the
///    stored line) plus one byte for the comma that separates it from its
///    neighbour. The page holds the longest run of newest matching records
///    whose count is at most `limit.records` and whose
///    [`Page::encoded_bytes`] is at most `limit.encoded_bytes`.
/// 3. The run is never broken: a record that does not fit ends the page, and
///    no older record is taken instead of it. `more` is then `true`.
/// 4. **A page is never empty because of the byte limit.** If the newest
///    matching record alone is larger than `limit.encoded_bytes`, the page
///    consists of that one record and `Page::encoded_bytes` shows the
///    excess; otherwise a reader could never page past it. This cannot
///    happen when `limit.encoded_bytes` is at least
///    [`MIN_GUARANTEED_PAGE_BYTES`], which holds for
///    [`PageLimit::for_events_reply`] (checked at compile time): a page read
///    with that limit always fits a frame.
///
/// # How it works
///
/// Segments are visited from the newest to the oldest. A segment whose file
/// name states a first `seq` that is not below `before_seq` is skipped
/// without being read. Every other visited segment is read from its
/// beginning, keeping the newest matching records in a window that satisfies
/// what is left of both limits. When a segment had more matching records
/// than its window kept, or the page is full (the record count is reached,
/// or fewer bytes are left than any record needs), older segments are not
/// read. Memory use is bounded by the page; time is linear in the size of
/// the visited segments.
///
/// # Limits
///
/// The chain is **not** verified — records are returned as stored, and lines
/// that are not records are skipped and counted. Skipping by file name
/// relies on the names being truthful (verification reports a segment whose
/// name is not). When run while a writer appends, the record being written
/// may be missed. `more = true` after a page that is full does not prove
/// that an older matching record exists: the next page may be empty.
pub fn read_page(
    dir: impl AsRef<Path>,
    before_seq: Option<u64>,
    limit: PageLimit,
    mut predicate: impl FnMut(&JournalRecord) -> bool,
) -> Result<Page, JournalError> {
    let segments = list_segments(dir.as_ref())?;
    let max_records = limit.records.min(MAX_PAGE_LIMIT);
    let mut page = Page { records: Vec::new(), more: false, skipped_lines: 0, encoded_bytes: 0 };
    if max_records == 0 {
        page.more = !segments.is_empty();
        return Ok(page);
    }
    // Everything is counted in "cost": encoded length plus one comma. A page
    // of n records has n - 1 commas, hence the allowance of one extra byte.
    let allowance = limit.encoded_bytes.saturating_add(1);
    let mut page_cost = 0usize;

    for (index, seg) in segments.iter().enumerate().rev() {
        if before_seq.is_some_and(|before| seg.first_seq >= before) {
            continue;
        }
        let room = max_records.saturating_sub(page.records.len());
        let bytes_left = allowance.saturating_sub(page_cost);
        // Rule 4: only the very first record of the page may exceed the bytes.
        let keep_at_least = usize::from(page.records.is_empty());
        let file = File::open(&seg.path).map_err(|e| JournalError::io("open segment", &seg.path, e))?;
        let mut reader = LineReader::new(BufReader::with_capacity(READ_BUFFER_BYTES, file));
        // The newest matching records of this segment that fit, with their cost.
        let mut window: VecDeque<(JournalRecord, usize)> = VecDeque::new();
        let mut window_cost = 0usize;
        let mut matched = 0u64;
        loop {
            let line = match reader.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) => return Err(JournalError::io("read segment", &seg.path, e)),
            };
            let parsed = if line.oversized || !line.terminated {
                None
            } else {
                serde_json::from_slice::<JournalRecord>(line.bytes).ok()
            };
            let Some(record) = parsed else {
                page.skipped_lines = page.skipped_lines.saturating_add(1);
                continue;
            };
            if before_seq.is_some_and(|before| record.seq >= before) || !predicate(&record) {
                continue;
            }
            let Some(length) = encoded_len(&record) else {
                page.skipped_lines = page.skipped_lines.saturating_add(1);
                continue;
            };
            matched = matched.saturating_add(1);
            let cost = length.saturating_add(1);
            window.push_back((record, cost));
            window_cost = window_cost.saturating_add(cost);
            // The window is the longest run of the newest matching records
            // seen so far that satisfies both limits.
            while window.len() > keep_at_least && (window.len() > room || window_cost > bytes_left) {
                if let Some((_, dropped)) = window.pop_front() {
                    window_cost = window_cost.saturating_sub(dropped);
                }
            }
        }
        let left_out = matched > window.len() as u64;
        page_cost = page_cost.saturating_add(window_cost);
        page.records.extend(window.into_iter().rev().map(|(record, _)| record));
        if left_out {
            page.more = true;
            break;
        }
        let full = page.records.len() >= max_records || allowance.saturating_sub(page_cost) < MIN_RECORD_BYTES;
        if full {
            if index > 0 {
                page.more = true;
            }
            break;
        }
    }
    page.encoded_bytes = page_cost.saturating_sub(1);
    Ok(page)
}
