//! Reading the journal forwards, oldest first, verifying as it goes:
//! [`read_forward`].

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use r13_model::JournalRecord;

use crate::error::JournalError;
use crate::store::query::{PageLimit, encoded_len};
use crate::store::scan::{Start, Walker, read_start};
use crate::store::segment::{LineReader, list_segments};
use crate::store::{AnomalyAt, BreakAt, MAX_PAGE_LIMIT, MAX_REPORTED};

/// Read buffer per segment file.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// Where a [`ForwardPage`] starts, relative to the cursor `after_seq` it was
/// asked for. See [`read_forward`] for how the cursor is resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ForwardStart {
    /// The page continues directly after the cursor: after the stored record
    /// whose `seq` is `after_seq`, after the genesis position (`after_seq` =
    /// 0 on a journal that was never pruned), or after the prune point
    /// (`after_seq` = the prune anchor's `seq`).
    AfterCursor,
    /// Retention removed the beginning of the journal: the records after
    /// `after_seq` up to and including `anchor_seq` (the prune anchor) are
    /// gone. The page starts at the first retained record. This is not a
    /// break.
    Pruned {
        /// The `seq` of the last record that retention removed.
        anchor_seq: u64,
    },
    /// No stored record carries `after_seq`, although records with a larger
    /// `seq` are stored: the page starts at the first of them. Unless the
    /// chain happens to continue there, a break is reported at that record
    /// (for example `journal.seq_gap` when the cursor record was removed).
    /// Also the answer for `after_seq` = 0 when the beginning of the journal
    /// is missing and `prune-anchor.json` cannot explain it.
    CursorMissing,
    /// No stored record has a `seq` of `after_seq` or more: the page is
    /// empty. When `after_seq` came from an earlier page, the newest records
    /// were removed since; only an [`Anchor`](crate::store::Anchor) kept
    /// elsewhere proves that.
    BeyondEnd {
        /// The largest `seq` any stored record claims from the segment the
        /// walk started in onwards (or the prune anchor's `seq`; 0 for an
        /// empty journal).
        last_seq: u64,
    },
}

/// One page of [`read_forward`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardPage {
    /// Verified records after the cursor, oldest first (file order, which is
    /// ascending `seq` in an intact journal).
    pub records: Vec<JournalRecord>,
    /// The cursor for the next call: the `seq` of the last record in
    /// `records`, or the `after_seq` that was asked for when `records` is
    /// empty.
    pub next_after_seq: u64,
    /// `true`: a verified record after the last one in `records` exists and
    /// did not fit the page — call again with `next_after_seq`. `false`: the
    /// end of the stored journal was reached.
    pub more: bool,
    /// How the cursor was resolved.
    pub start: ForwardStart,
    /// Breaks found after the cursor, in file order, at most
    /// [`MAX_REPORTED`]: up to the last record of the page when `more` is
    /// `true`, up to the end of the journal otherwise. A break at the cursor
    /// record itself is included. Records at which a break is reported are
    /// not in `records`.
    pub breaks: Vec<BreakAt>,
    /// Number of such breaks, which may exceed `breaks.len()`.
    pub breaks_total: u64,
    /// Anomalies found in the same range (time going backwards, re-anchored
    /// segments, prune leftovers), at most [`MAX_REPORTED`].
    pub anomalies: Vec<AnomalyAt>,
    /// Number of such anomalies, which may exceed `anomalies.len()`.
    pub anomalies_total: u64,
    /// The last line of the last segment is an interrupted write (only
    /// reported when the page reached the end, `more == false`). It is not a
    /// break and is not removed here.
    pub torn_tail: bool,
    /// Size of `records` as this build encodes them: compact JSON joined by
    /// commas, as [`Page::encoded_bytes`](crate::store::Page::encoded_bytes).
    pub encoded_bytes: usize,
}

/// A list that keeps the first [`MAX_REPORTED`] items and counts all, and
/// can be rolled back to an earlier length.
#[derive(Debug)]
struct Found<T> {
    items: Vec<T>,
    total: u64,
}

impl<T> Found<T> {
    const fn new() -> Self {
        Self { items: Vec::new(), total: 0 }
    }

    fn extend(&mut self, more: Vec<T>, count: u64) {
        self.total = self.total.saturating_add(count);
        let room = MAX_REPORTED.saturating_sub(self.items.len());
        self.items.extend(more.into_iter().take(room));
    }

    fn mark(&self) -> (usize, u64) {
        (self.items.len(), self.total)
    }

    fn roll_back(&mut self, (len, total): (usize, u64)) {
        self.items.truncate(len);
        self.total = total;
    }
}

/// Where a parsed record lies relative to the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Position {
    /// Before the cursor: walked, not reported.
    Before,
    /// The cursor record itself: its breaks are reported, its anomalies (which
    /// an earlier page reported with it) are not, and it is not returned.
    Cursor,
    /// After the cursor: reported, and returned when it verifies.
    After,
}

/// The state of one [`read_forward`] call.
struct Forward<'w> {
    walker: Walker<'w>,
    after_seq: u64,
    /// The cursor position has been passed: what follows belongs to the page.
    past: bool,
    /// Breaks found before the first record of a walk from the beginning (an
    /// unparsable prune anchor): reported only when the page starts there.
    initial_breaks: Option<crate::store::Capped<BreakAt>>,
    start: Option<ForwardStart>,
    /// The walk began at the start of the journal (not in a later segment).
    from_beginning: bool,
    /// No record was walked yet.
    first_record: bool,
    max_records: usize,
    /// Byte budget plus one: every record costs its length plus a comma.
    allowance: usize,
    cost: usize,
    records: Vec<JournalRecord>,
    breaks: Found<BreakAt>,
    anomalies: Found<AnomalyAt>,
    /// Marks of `breaks` and `anomalies` after the last record taken.
    marks: ((usize, u64), (usize, u64)),
    /// A verified record did not fit: the page is complete.
    full: bool,
}

impl Forward<'_> {
    /// Moves what the walker found on the last line into the page (dropping
    /// the anomalies of the cursor record), or drops it all while the cursor
    /// has not been passed.
    fn collect_findings(&mut self, position: Position) {
        let breaks = std::mem::replace(&mut self.walker.breaks, crate::store::Capped::new());
        let anomalies = std::mem::replace(&mut self.walker.anomalies, crate::store::Capped::new());
        if position != Position::Before {
            self.breaks.extend(breaks.items, breaks.total);
        }
        if position == Position::After {
            self.anomalies.extend(anomalies.items, anomalies.total);
        }
    }

    /// The position of a line that is not a record.
    const fn line_position(&self) -> Position {
        if self.past { Position::After } else { Position::Before }
    }

    /// Decides, before a parsed record is walked, where it lies relative to
    /// the cursor (steps 1 to 3 of *The cursor* in [`read_forward`]).
    fn position_of(&mut self, seq: u64) -> Position {
        let first = std::mem::replace(&mut self.first_record, false);
        if self.past {
            if first && self.start.is_none() {
                self.start = Some(self.start_at_beginning(seq));
            }
            return Position::After;
        }
        if seq < self.after_seq {
            return Position::Before;
        }
        self.past = true;
        if seq == self.after_seq {
            self.start = Some(ForwardStart::AfterCursor);
            return Position::Cursor;
        }
        // The page starts at the first record of the journal: what was found
        // before it (an unparsable prune anchor) belongs to this page. When
        // the first record is the cursor, the page before reported it.
        if first && let Some(initial) = self.initial_breaks.take() {
            self.breaks.extend(initial.items, initial.total);
        }
        self.start = Some(match &self.walker.start {
            Start::Pruned(anchor) if self.from_beginning && first && self.after_seq <= anchor.seq => {
                if self.after_seq == anchor.seq {
                    ForwardStart::AfterCursor
                } else {
                    ForwardStart::Pruned { anchor_seq: anchor.seq }
                }
            }
            Start::Pruned(_) | Start::Genesis | Start::PruneAnchorUnreadable => ForwardStart::CursorMissing,
        });
        Position::After
    }

    /// How a walk with `after_seq` = 0 starts, given the first record.
    fn start_at_beginning(&self, first_seq: u64) -> ForwardStart {
        match &self.walker.start {
            Start::Genesis => ForwardStart::AfterCursor,
            _ if first_seq == 1 => ForwardStart::AfterCursor,
            Start::Pruned(anchor) => ForwardStart::Pruned { anchor_seq: anchor.seq },
            Start::PruneAnchorUnreadable => ForwardStart::CursorMissing,
        }
    }

    /// Offers a verified record after the cursor to the page.
    fn offer(&mut self, record: JournalRecord) {
        let Some(length) = encoded_len(&record) else { return };
        let cost = length.saturating_add(1);
        let fits_count = self.records.len() < self.max_records;
        // A page is never empty because of the byte limit.
        let fits_bytes = self.records.is_empty() || self.cost.saturating_add(cost) <= self.allowance;
        if fits_count && fits_bytes {
            self.cost = self.cost.saturating_add(cost);
            self.records.push(record);
            self.marks = (self.breaks.mark(), self.anomalies.mark());
        } else {
            self.full = true;
        }
    }

    /// The start for a walk that ended without passing the cursor.
    fn start_at_end(&self) -> ForwardStart {
        if self.after_seq == 0 {
            return match &self.walker.start {
                Start::Genesis => ForwardStart::AfterCursor,
                Start::Pruned(anchor) => ForwardStart::Pruned { anchor_seq: anchor.seq },
                Start::PruneAnchorUnreadable => ForwardStart::CursorMissing,
            };
        }
        let base = self.walker.base();
        if self.from_beginning && self.after_seq == base.seq {
            return ForwardStart::AfterCursor;
        }
        ForwardStart::BeyondEnd { last_seq: self.walker.max_record_seq.max(base.seq) }
    }
}

/// Reads the next page of the journal in `dir` **oldest first**, returning
/// only records that pass the same verification as [`verify_dir`](crate::store::verify_dir) and
/// `JournalWriter::open` (the walk of the [store documentation](crate::store)),
/// starting after the cursor `after_seq`.
///
/// # The cursor
///
/// `after_seq` = 0 starts at the beginning of the retained journal. To read
/// everything, call with 0, then again with [`ForwardPage::next_after_seq`]
/// while [`ForwardPage::more`] is `true`. A later call with the last
/// `next_after_seq` returns what was appended in the meantime.
///
/// The cursor is resolved by walking the segments from the one whose file
/// name states the largest first `seq` not above `after_seq` (from the first
/// segment when there is none, or when `after_seq` = 0):
///
/// 1. records with a `seq` below `after_seq` are walked (verified, so that the
///    chain position is known) but not reported;
/// 2. the first record with `seq == after_seq` is the cursor record: it is
///    checked like any other (a break there is reported) but not returned,
///    and the page continues after it ([`ForwardStart::AfterCursor`]);
/// 3. when the first record reached has a larger `seq` instead, the page
///    starts with it: [`ForwardStart::Pruned`] when it is the first retained
///    record after a prune and `after_seq` is at or before the prune anchor,
///    [`ForwardStart::CursorMissing`] otherwise;
/// 4. when no record has a `seq` of `after_seq` or more, the page is empty
///    ([`ForwardStart::BeyondEnd`]; [`ForwardStart::AfterCursor`] when
///    `after_seq` is the prune anchor's `seq` or the journal is empty and
///    `after_seq` = 0).
///
/// # Verification
///
/// Every line after the cursor is checked as the verifier checks it: schema,
/// own hash, canonical line, link to the record before it (or an accepted
/// re-anchor at the start of a segment), segment name; unreadable lines are
/// breaks, and after a break the walk resynchronises exactly as the verifier
/// does. A record at which a break is reported is **not** returned — also
/// when only its segment name or the prune anchor disagrees with it while
/// its link is intact; the break is in [`ForwardPage::breaks`] and the
/// records after it that verify again are returned. The last line of the last segment that is not a
/// record is the torn tail ([`ForwardPage::torn_tail`]), not a break.
///
/// When the walk starts in a later segment (`after_seq` > 0), the first
/// record of that segment is checked on its own, as after a break: the link
/// from the segment before it is not checked again. Whether the journal up
/// to the cursor is intact is what [`verify_dir`](crate::store::verify_dir), `JournalWriter::open` or
/// the earlier pages of the same reading said.
///
/// # The limit
///
/// As for [`read_page`](crate::store::read_page): `limit.records` is clamped
/// to [`MAX_PAGE_LIMIT`]; every record costs its encoded length plus one
/// comma; the page is the longest run of verified records after the cursor
/// within both limits, never broken by skipping a record that does not fit;
/// and a page is never empty because of the byte limit (the first record is
/// taken even when it alone is larger). With `limit.records` = 0 the page is
/// empty and `more` says whether a verified record follows the cursor.
///
/// # Errors
///
/// * [`JournalError::Io`] when the directory cannot be listed (a missing
///   directory included), a segment cannot be opened or read, or
///   `prune-anchor.json` exists but cannot be read at all;
/// * [`JournalError::TooManySegments`] when the directory holds more than
///   [`MAX_SEGMENTS`](crate::store::MAX_SEGMENTS) segment files.
///
/// Damage is reported in the page, not as an error: a `prune-anchor.json`
/// that can be read but not parsed is the break
/// `journal.prune_anchor_unreadable` (reported when the page starts at the
/// beginning of the journal), exactly as in [`verify_dir`](crate::store::verify_dir).
///
/// # Limits
///
/// * Cost: the start segment is read from its beginning on every call, so a
///   page costs at most one segment (at most `max_segment_bytes` plus one
///   record) more than its own records; reading the whole journal page by
///   page costs about one extra segment per page.
/// * Finding the start segment relies on segment names being truthful, as
///   [`read_page`](crate::store::read_page) does; the verifier reports a
///   segment whose name is not ([`BreakKind::SegmentNameMismatch`](crate::store::BreakKind)).
/// * A resumed walk does not know the sequence numbers claimed in earlier
///   segments, so it may accept a re-anchor that the full verifier refuses
///   because a planted line before the cursor claimed a larger `seq`.
/// * When the cursor `seq` is stored more than once (only in a tampered
///   journal), the first occurrence from the start segment on is the cursor.
/// * When run while a writer appends, the record being written may show up
///   as the torn tail and is returned by the next call.
/// * The same holds as for every reader without an anchor: a journal whose
///   hashes were recomputed after a change verifies.
pub fn read_forward(dir: impl AsRef<Path>, after_seq: u64, limit: PageLimit) -> Result<ForwardPage, JournalError> {
    let dir = dir.as_ref();
    let segments = list_segments(dir)?;
    let start = read_start(dir)?;
    let resume_at = if after_seq == 0 { None } else { segments.iter().rposition(|seg| seg.first_seq <= after_seq) };
    let (first_index, walker, from_beginning) = match resume_at {
        Some(index) if index > 0 => (index, Walker::resume(), false),
        Some(_) | None => (0, Walker::new(None, start), true),
    };
    let mut forward = Forward {
        walker,
        after_seq,
        past: after_seq == 0,
        initial_breaks: None,
        start: None,
        from_beginning,
        first_record: true,
        max_records: limit.records.min(MAX_PAGE_LIMIT),
        allowance: limit.encoded_bytes.saturating_add(1),
        cost: 0,
        records: Vec::new(),
        breaks: Found::new(),
        anomalies: Found::new(),
        marks: ((0, 0), (0, 0)),
        full: false,
    };
    // A construction-time break (an unparsable prune anchor) belongs to the
    // page only when the page starts at the beginning.
    if forward.past {
        forward.collect_findings(Position::After);
    } else if from_beginning {
        forward.initial_breaks = Some(std::mem::replace(&mut forward.walker.breaks, crate::store::Capped::new()));
    } else {
        forward.collect_findings(Position::Before);
    }

    let mut torn_tail = false;
    let last_index = segments.len().checked_sub(1);
    'segments: for (index, seg) in segments.iter().enumerate().skip(first_index) {
        let is_last = Some(index) == last_index;
        let file = File::open(&seg.path).map_err(|e| JournalError::io("open segment", &seg.path, e))?;
        let mut reader = LineReader::new(BufReader::with_capacity(READ_BUFFER_BYTES, file));
        let mut line_no = 0u64;
        let mut has_records = false;
        // As in the verifier: in the last segment an unreadable line waits
        // until it is known whether another line follows it.
        let mut held: Option<u64> = None;
        loop {
            let line = match reader.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) => return Err(JournalError::io("read segment", &seg.path, e)),
            };
            line_no += 1;
            if let Some(held_line) = held.take() {
                forward.walker.on_unreadable(seg, held_line);
                forward.collect_findings(forward.line_position());
            }
            let parsed = if line.oversized || !line.terminated {
                None
            } else {
                serde_json::from_slice::<JournalRecord>(line.bytes).ok()
            };
            match parsed {
                Some(record) => {
                    let position = forward.position_of(record.seq);
                    let verified = forward.walker.on_record(seg, line_no, !has_records, line.bytes, record);
                    // A record can verify and still carry a break (a segment
                    // name that does not match it, a prune leftover that
                    // differs from the prune anchor): it is not returned.
                    let clean = verified && forward.walker.breaks.total == 0;
                    has_records = true;
                    forward.collect_findings(position);
                    if position == Position::After
                        && clean
                        && let Some(record) = forward.walker.prev.clone()
                    {
                        forward.offer(record);
                        if forward.full {
                            break 'segments;
                        }
                    }
                }
                None if is_last => held = Some(line_no),
                None => {
                    forward.walker.on_unreadable(seg, line_no);
                    forward.collect_findings(forward.line_position());
                }
            }
        }
        torn_tail = held.is_some();
    }

    if forward.full {
        let (breaks, anomalies) = forward.marks;
        forward.breaks.roll_back(breaks);
        forward.anomalies.roll_back(anomalies);
        torn_tail = false;
    }
    let start = match forward.start {
        Some(start) => start,
        None => forward.start_at_end(),
    };
    let next_after_seq = forward.records.last().map_or(after_seq, |record| record.seq);
    Ok(ForwardPage {
        next_after_seq,
        more: forward.full,
        start,
        breaks: forward.breaks.items,
        breaks_total: forward.breaks.total,
        anomalies: forward.anomalies.items,
        anomalies_total: forward.anomalies.total,
        torn_tail,
        encoded_bytes: forward.cost.saturating_sub(1),
        records: forward.records,
    })
}
