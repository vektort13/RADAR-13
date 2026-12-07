//! Anchor files: a `(seq, hash)` pair written outside the chain.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::chain::is_hash;
use crate::error::JournalError;

/// Largest anchor file that is read. A real anchor is about 120 bytes.
const MAX_ANCHOR_FILE_BYTES: u64 = 4096;

/// A statement "the journal record number `seq` has hash `hash`".
///
/// An anchor is what makes tail truncation and history rewriting detectable:
/// see the [store documentation](crate::store). It is only as trustworthy as
/// the place it is kept in. The JSON form is exactly
/// `{"seq":…,"hash":"…","utc_ms":…}`; unknown fields are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// Sequence number of the anchored record (0 anchors an empty journal).
    pub seq: u64,
    /// Hash of the anchored record, 64 lower-case hex characters.
    pub hash: String,
    /// Wall clock of the anchored record, Unix milliseconds. Informational:
    /// it is not checked during verification.
    pub utc_ms: i64,
}

/// Reads and validates an anchor file (for example an exported checkpoint).
///
/// Fails with [`JournalError::Io`] when the file cannot be read (including
/// "not found") and with [`JournalError::BadAnchorFile`] when it is larger
/// than 4096 bytes, is not the JSON of an [`Anchor`], or its hash is not 64
/// lower-case hex characters.
pub fn read_anchor(path: impl AsRef<Path>) -> Result<Anchor, JournalError> {
    let path = path.as_ref();
    let bad = |reason: String| JournalError::BadAnchorFile { path: path.to_path_buf(), reason };
    let file = File::open(path).map_err(|e| JournalError::io("open anchor", path, e))?;
    let mut bytes = Vec::new();
    file.take(MAX_ANCHOR_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| JournalError::io("read anchor", path, e))?;
    if bytes.len() as u64 > MAX_ANCHOR_FILE_BYTES {
        return Err(bad(format!("larger than {MAX_ANCHOR_FILE_BYTES} bytes")));
    }
    let anchor: Anchor = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    if !is_hash(&anchor.hash) {
        return Err(bad("hash is not 64 lower-case hex characters".to_string()));
    }
    Ok(anchor)
}

/// Reads an anchor file that may legitimately be absent.
///
/// `Ok(None)`: the file does not exist. `Err`: it exists but is unusable, or
/// could not be read.
pub(crate) fn read_optional_anchor(path: &Path) -> Result<Option<Anchor>, JournalError> {
    match read_anchor(path) {
        Ok(anchor) => Ok(Some(anchor)),
        Err(JournalError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn temp_path_for(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Writes an anchor file atomically: the JSON is written to `<path>.tmp` in
/// the same directory, synced, and renamed over `path`. A reader therefore
/// sees either the old complete file or the new complete file.
///
/// Fails with [`JournalError::BadAnchorFile`] when `anchor.hash` is not a
/// canonical hash (nothing is written) and with [`JournalError::Io`] when the
/// file system refuses; in that case the temporary file is removed again on a
/// best-effort basis and an existing `path` is left as it was.
pub fn write_anchor(path: impl AsRef<Path>, anchor: &Anchor) -> Result<(), JournalError> {
    let path = path.as_ref();
    if !is_hash(&anchor.hash) {
        return Err(JournalError::BadAnchorFile {
            path: path.to_path_buf(),
            reason: "hash is not 64 lower-case hex characters".to_string(),
        });
    }
    let json = serde_json::to_vec(anchor).map_err(|e| JournalError::Encode { reason: e.to_string() })?;
    let tmp = temp_path_for(path);
    let written = (|| -> io::Result<()> {
        let mut file = File::create(&tmp)?;
        file.write_all(&json)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(JournalError::io("write anchor", &tmp, e));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(JournalError::io("replace anchor", path, e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testdir::TestDir;

    fn sample() -> Anchor {
        Anchor { seq: 42, hash: "ab".repeat(32), utc_ms: 1_796_515_200_000 }
    }

    #[test]
    fn round_trip_and_exact_json() {
        let dir = TestDir::new("anchor_round_trip");
        let path = dir.path().join("a.json");
        write_anchor(&path, &sample()).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!(r#"{{"seq":42,"hash":"{}","utc_ms":1796515200000}}"#, "ab".repeat(32)));
        assert_eq!(read_anchor(&path).unwrap(), sample());
        assert!(!temp_path_for(&path).exists(), "temporary file must not stay behind");
    }

    #[test]
    fn replaces_an_existing_file() {
        let dir = TestDir::new("anchor_replace");
        let path = dir.path().join("a.json");
        write_anchor(&path, &sample()).unwrap();
        let newer = Anchor { seq: 43, ..sample() };
        write_anchor(&path, &newer).unwrap();
        assert_eq!(read_anchor(&path).unwrap(), newer);
    }

    #[test]
    fn missing_file_is_io_not_found_and_optional_none() {
        let dir = TestDir::new("anchor_missing");
        let path = dir.path().join("nope.json");
        match read_anchor(&path) {
            Err(JournalError::Io { source, .. }) => assert_eq!(source.kind(), io::ErrorKind::NotFound),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(read_optional_anchor(&path).unwrap(), None);
    }

    #[test]
    fn rejects_garbage_unknown_fields_bad_hash_and_oversize() {
        let dir = TestDir::new("anchor_reject");
        let path = dir.path().join("a.json");
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"not json".to_vec(),
            b"[1,2,3]".to_vec(),
            format!(r#"{{"seq":1,"hash":"{}"}}"#, "ab".repeat(32)).into_bytes(),
            format!(r#"{{"seq":1,"hash":"{}","utc_ms":0,"extra":1}}"#, "ab".repeat(32)).into_bytes(),
            format!(r#"{{"seq":1,"hash":"{}","utc_ms":0}}"#, "AB".repeat(32)).into_bytes(),
            br#"{"seq":1,"hash":"abc","utc_ms":0}"#.to_vec(),
            format!(r#"{{"seq":-1,"hash":"{}","utc_ms":0}}"#, "ab".repeat(32)).into_bytes(),
            vec![b' '; MAX_ANCHOR_FILE_BYTES as usize + 1],
        ];
        for (i, content) in cases.iter().enumerate() {
            fs::write(&path, content).unwrap();
            assert!(matches!(read_anchor(&path), Err(JournalError::BadAnchorFile { .. })), "case {i} was not rejected");
            assert!(read_optional_anchor(&path).is_err(), "case {i}");
        }
    }

    #[test]
    fn refuses_to_write_a_malformed_hash() {
        let dir = TestDir::new("anchor_bad_write");
        let path = dir.path().join("a.json");
        let bad = Anchor { hash: "xyz".to_string(), ..sample() };
        assert!(matches!(write_anchor(&path, &bad), Err(JournalError::BadAnchorFile { .. })));
        assert!(!path.exists());
    }

    #[test]
    fn failed_write_leaves_the_old_anchor_and_no_temp_file() {
        let dir = TestDir::new("anchor_failed_write");
        // The destination is a directory: the rename cannot replace it.
        let path = dir.path().join("a.json");
        fs::create_dir(&path).unwrap();
        let err = write_anchor(&path, &sample()).unwrap_err();
        assert!(matches!(err, JournalError::Io { .. }), "{err:?}");
        assert!(path.is_dir());
        assert!(!temp_path_for(&path).exists());
    }
}
