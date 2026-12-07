//! Segment files: naming, listing and bounded line reading.

use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use crate::error::JournalError;
use crate::store::{MAX_RECORD_BYTES, MAX_SEGMENTS};

const SEGMENT_PREFIX: &str = "journal-";
const SEGMENT_SUFFIX: &str = ".jsonl";
const SEGMENT_DIGITS: usize = 20;

/// File name of the segment whose first record has sequence number
/// `first_seq`: `journal-` + `first_seq` as exactly 20 decimal digits +
/// `.jsonl`. Twenty digits hold every `u64`, so names sort like numbers.
pub fn segment_file_name(first_seq: u64) -> String {
    format!("{SEGMENT_PREFIX}{first_seq:0width$}{SEGMENT_SUFFIX}", width = SEGMENT_DIGITS)
}

/// The sequence number in a segment file name, or `None` when `name` is not a
/// segment name (wrong prefix or suffix, not exactly 20 digits, or a number
/// that does not fit `u64`).
pub(crate) fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(SEGMENT_PREFIX)?.strip_suffix(SEGMENT_SUFFIX)?;
    if digits.len() != SEGMENT_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// One segment file as found in the directory.
#[derive(Clone, Debug)]
pub(crate) struct SegmentInfo {
    /// The sequence number in the file name.
    pub(crate) first_seq: u64,
    /// File name without directory.
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    /// Size in bytes when the directory was listed.
    pub(crate) len: u64,
}

/// Lists the segment files of `dir`, ordered by the number in their names.
/// Entries that are not regular files or do not have a segment name are
/// ignored. Fails when there are more than [`MAX_SEGMENTS`].
pub(crate) fn list_segments(dir: &Path) -> Result<Vec<SegmentInfo>, JournalError> {
    list_segments_capped(dir, MAX_SEGMENTS)
}

/// [`list_segments`] with an explicit limit (separate so that the refusal
/// can be tested without creating a hundred thousand files).
fn list_segments_capped(dir: &Path, max: usize) -> Result<Vec<SegmentInfo>, JournalError> {
    let entries = fs::read_dir(dir).map_err(|e| JournalError::io("list directory", dir, e))?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| JournalError::io("list directory", dir, e))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else { continue };
        let Some(first_seq) = parse_segment_name(name) else { continue };
        let path = entry.path();
        let meta = entry.metadata().map_err(|e| JournalError::io("stat segment", &path, e))?;
        if !meta.is_file() {
            continue;
        }
        if out.len() >= max {
            return Err(JournalError::TooManySegments { max });
        }
        out.push(SegmentInfo { first_seq, name: name.to_string(), path, len: meta.len() });
    }
    out.sort_by_key(|s| s.first_seq);
    Ok(out)
}

/// One line of a segment.
#[derive(Debug)]
pub(crate) struct Line<'a> {
    /// The line without its line feed. Empty when `oversized`.
    pub(crate) bytes: &'a [u8],
    /// The line ended with a line feed (otherwise the file ended first).
    pub(crate) terminated: bool,
    /// The line was longer than [`MAX_RECORD_BYTES`]; its content was skipped.
    pub(crate) oversized: bool,
    /// Byte offset of the first byte of the line in the file.
    pub(crate) start: u64,
}

/// Reads lines without ever buffering more than [`MAX_RECORD_BYTES`] of one
/// line: longer lines are consumed and flagged, not stored.
#[derive(Debug)]
pub(crate) struct LineReader<R> {
    inner: R,
    offset: u64,
    buf: Vec<u8>,
}

impl<R: BufRead> LineReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self { inner, offset: 0, buf: Vec::new() }
    }

    /// Number of bytes consumed so far.
    pub(crate) fn offset(&self) -> u64 {
        self.offset
    }

    /// The next line, or `None` at the end of the file.
    pub(crate) fn next_line(&mut self) -> io::Result<Option<Line<'_>>> {
        self.buf.clear();
        let start = self.offset;
        let mut oversized = false;
        let mut terminated = false;
        let mut any = false;
        loop {
            let available = match self.inner.fill_buf() {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if available.is_empty() {
                break;
            }
            any = true;
            let newline = available.iter().position(|&b| b == b'\n');
            let chunk = match newline {
                Some(i) => available.get(..i).unwrap_or(available),
                None => available,
            };
            if !oversized {
                if self.buf.len() + chunk.len() > MAX_RECORD_BYTES {
                    oversized = true;
                    self.buf.clear();
                } else {
                    self.buf.extend_from_slice(chunk);
                }
            }
            let used = chunk.len() + usize::from(newline.is_some());
            self.inner.consume(used);
            self.offset += used as u64;
            if newline.is_some() {
                terminated = true;
                break;
            }
        }
        if !any {
            return Ok(None);
        }
        Ok(Some(Line { bytes: &self.buf, terminated, oversized, start }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn names_are_twenty_digits_and_round_trip() {
        assert_eq!(segment_file_name(1), "journal-00000000000000000001.jsonl");
        assert_eq!(segment_file_name(u64::MAX), "journal-18446744073709551615.jsonl");
        for seq in [0, 1, 42, 1_000_000, u64::MAX] {
            assert_eq!(parse_segment_name(&segment_file_name(seq)), Some(seq));
        }
    }

    #[test]
    fn names_sort_like_numbers() {
        let mut names: Vec<String> = [100, 9, 1, 10_000_000_000].iter().map(|&s| segment_file_name(s)).collect();
        names.sort();
        let seqs: Vec<u64> = names.iter().filter_map(|n| parse_segment_name(n)).collect();
        assert_eq!(seqs, vec![1, 9, 100, 10_000_000_000]);
    }

    #[test]
    fn foreign_names_are_not_segments() {
        for name in [
            "journal-1.jsonl",
            "journal-0000000000000000001.jsonl",
            "journal-000000000000000000001.jsonl",
            "journal-0000000000000000000a.jsonl",
            "journal-+0000000000000000001.jsonl",
            "journal-99999999999999999999.jsonl",
            "journal-00000000000000000001.jsonl.tmp",
            "journal-00000000000000000001.json",
            "Journal-00000000000000000001.jsonl",
            "checkpoint.json",
            "",
        ] {
            assert_eq!(parse_segment_name(name), None, "{name}");
        }
    }

    #[test]
    fn listing_orders_by_number_ignores_foreign_entries_and_is_capped() {
        use crate::store::testdir::TestDir;
        let dir = TestDir::new("segment_listing");
        for seq in [30u64, 4, 200] {
            fs::write(dir.path().join(segment_file_name(seq)), vec![b'x'; seq as usize]).unwrap();
        }
        fs::write(dir.path().join("notes.txt"), b"hello").unwrap();
        fs::write(dir.path().join("journal-5.jsonl"), b"short name").unwrap();
        // A directory with a segment name is not a segment.
        fs::create_dir(dir.path().join(segment_file_name(7))).unwrap();

        let found = list_segments(dir.path()).unwrap();
        let seqs: Vec<(u64, u64)> = found.iter().map(|s| (s.first_seq, s.len)).collect();
        assert_eq!(seqs, vec![(4, 4), (30, 30), (200, 200)]);
        assert_eq!(found[0].name, segment_file_name(4));
        assert_eq!(found[0].path, dir.path().join(segment_file_name(4)));

        assert_eq!(list_segments_capped(dir.path(), 3).unwrap().len(), 3);
        assert!(matches!(list_segments_capped(dir.path(), 2), Err(JournalError::TooManySegments { max: 2 })));
        assert!(matches!(
            list_segments(&dir.path().join("missing")),
            Err(JournalError::Io { op: "list directory", .. })
        ));
    }

    fn read_all(data: &[u8], chunk: usize) -> Vec<(Vec<u8>, bool, bool, u64)> {
        let mut reader = LineReader::new(BufReader::with_capacity(chunk, data));
        let mut out = Vec::new();
        while let Some(line) = reader.next_line().unwrap() {
            out.push((line.bytes.to_vec(), line.terminated, line.oversized, line.start));
        }
        assert_eq!(reader.offset(), data.len() as u64);
        out
    }

    #[test]
    fn lines_offsets_and_termination() {
        for chunk in [1, 2, 3, 64] {
            let lines = read_all(b"ab\n\ncdef\nxyz", chunk);
            assert_eq!(
                lines,
                vec![
                    (b"ab".to_vec(), true, false, 0),
                    (b"".to_vec(), true, false, 3),
                    (b"cdef".to_vec(), true, false, 4),
                    (b"xyz".to_vec(), false, false, 9),
                ],
                "chunk {chunk}"
            );
        }
        assert!(read_all(b"", 8).is_empty());
        assert_eq!(read_all(b"\n", 8), vec![(Vec::new(), true, false, 0)]);
    }

    #[test]
    fn oversized_lines_are_skipped_not_buffered() {
        let mut data = Vec::new();
        data.extend_from_slice(b"first\n");
        data.extend(std::iter::repeat_n(b'x', MAX_RECORD_BYTES + 1));
        data.extend_from_slice(b"\nlast\n");
        let mut reader = LineReader::new(BufReader::with_capacity(4096, data.as_slice()));

        let line = reader.next_line().unwrap().unwrap();
        assert_eq!((line.bytes, line.oversized), (&b"first"[..], false));

        let line = reader.next_line().unwrap().unwrap();
        assert!(line.oversized);
        assert!(line.terminated);
        assert!(line.bytes.is_empty());
        assert_eq!(line.start, 6);
        assert!(reader.buf.capacity() <= 2 * MAX_RECORD_BYTES, "buffer must stay bounded");

        let line = reader.next_line().unwrap().unwrap();
        assert_eq!((line.bytes, line.oversized, line.terminated), (&b"last"[..], false, true));
        assert!(reader.next_line().unwrap().is_none());
    }

    #[test]
    fn a_line_of_exactly_the_limit_is_accepted() {
        let mut data = vec![b'y'; MAX_RECORD_BYTES];
        data.push(b'\n');
        let mut reader = LineReader::new(BufReader::with_capacity(8192, data.as_slice()));
        let line = reader.next_line().unwrap().unwrap();
        assert!(!line.oversized);
        assert_eq!(line.bytes.len(), MAX_RECORD_BYTES);
    }

    #[test]
    fn oversized_unterminated_tail() {
        let data = vec![0u8; MAX_RECORD_BYTES + 100];
        let mut reader = LineReader::new(BufReader::with_capacity(8192, data.as_slice()));
        let line = reader.next_line().unwrap().unwrap();
        assert!(line.oversized);
        assert!(!line.terminated);
        assert_eq!(line.start, 0);
        assert!(reader.next_line().unwrap().is_none());
        assert_eq!(reader.offset(), data.len() as u64);
    }
}
