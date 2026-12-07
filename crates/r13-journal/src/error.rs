//! The error type of the file store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use r13_model::reason;

use crate::chain::SealError;

/// Why a journal operation failed.
///
/// Problems *found in* a journal (broken chain, torn tail, missing anchor)
/// are not errors: they are data in `OpenReport` and `VerifyReport`. This
/// type is for operations that could not be carried out.
#[derive(Debug)]
pub enum JournalError {
    /// A file system operation failed.
    Io {
        /// What was being done, e.g. `"write segment"`, `"sync segment"`.
        op: &'static str,
        /// The file or directory concerned.
        path: PathBuf,
        /// The operating system error.
        source: io::Error,
    },
    /// The writer is in the failed state after an earlier I/O error and
    /// refuses to append. `cause` is the text of the original error. Drop the
    /// writer and open the directory again to recover.
    WriterFailed {
        /// Text of the error that put the writer into the failed state.
        cause: String,
    },
    /// Another writer holds the lock of this journal directory.
    Locked {
        /// The journal directory.
        dir: PathBuf,
    },
    /// A configuration value is unusable.
    InvalidConfig {
        /// Which value and why.
        reason: &'static str,
    },
    /// The record's JSON line would be longer than the store accepts. Nothing
    /// was written and the writer stays usable.
    RecordTooLarge {
        /// Size of the encoded record in bytes.
        bytes: usize,
        /// The limit, `MAX_RECORD_BYTES`.
        max: usize,
    },
    /// The caller tried to append a `RecordBody::Checkpoint`. Checkpoint
    /// records are written by the store only, so that their content is always
    /// the real head of the chain. Nothing was written.
    CheckpointBodyReserved,
    /// The journal has reached its last sequence number,
    /// [`MAX_SEQ`](crate::chain::MAX_SEQ) (2^53 - 1).
    SeqExhausted,
    /// A record could not be encoded as JSON (not reachable with the current
    /// model types).
    Encode {
        /// Encoder message.
        reason: String,
    },
    /// The directory holds more segment files than the store is willing to
    /// index in memory.
    TooManySegments {
        /// The limit, `MAX_SEGMENTS`.
        max: usize,
    },
    /// An anchor file exists but is not a valid anchor (too large, not JSON,
    /// unknown fields, hash not 64 lower-case hex characters).
    BadAnchorFile {
        /// The anchor file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
}

impl JournalError {
    pub(crate) fn io(op: &'static str, path: &Path, source: io::Error) -> Self {
        JournalError::Io { op, path: path.to_path_buf(), source }
    }

    /// Stable machine-readable code from [`r13_model::reason`] for health
    /// reasons and logs, e.g. `journal.io`, `journal.writer_failed`,
    /// `journal.locked`.
    pub const fn code(&self) -> &'static str {
        match self {
            JournalError::Io { .. } => reason::JOURNAL_IO,
            JournalError::WriterFailed { .. } => reason::JOURNAL_WRITER_FAILED,
            JournalError::Locked { .. } => reason::JOURNAL_LOCKED,
            JournalError::InvalidConfig { .. } => reason::JOURNAL_INVALID_CONFIG,
            JournalError::RecordTooLarge { .. } => reason::JOURNAL_RECORD_TOO_LARGE,
            JournalError::CheckpointBodyReserved => reason::JOURNAL_CHECKPOINT_BODY_RESERVED,
            JournalError::SeqExhausted => reason::JOURNAL_SEQ_EXHAUSTED,
            JournalError::Encode { .. } => reason::JOURNAL_ENCODE,
            JournalError::TooManySegments { .. } => reason::JOURNAL_TOO_MANY_SEGMENTS,
            JournalError::BadAnchorFile { .. } => reason::JOURNAL_BAD_ANCHOR_FILE,
        }
    }
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JournalError::Io { op, path, source } => {
                write!(f, "journal I/O error: {op} {}: {source}", path.display())
            }
            JournalError::WriterFailed { cause } => {
                write!(f, "journal writer is in the failed state: {cause}")
            }
            JournalError::Locked { dir } => {
                write!(f, "journal directory {} is locked by another writer", dir.display())
            }
            JournalError::InvalidConfig { reason } => write!(f, "invalid journal configuration: {reason}"),
            JournalError::RecordTooLarge { bytes, max } => {
                write!(f, "record of {bytes} bytes exceeds the limit of {max} bytes")
            }
            JournalError::CheckpointBodyReserved => f.write_str("checkpoint records are written by the journal itself"),
            JournalError::SeqExhausted => f.write_str("journal sequence numbers are exhausted"),
            JournalError::Encode { reason } => write!(f, "record cannot be encoded: {reason}"),
            JournalError::TooManySegments { max } => {
                write!(f, "journal directory holds more than {max} segment files")
            }
            JournalError::BadAnchorFile { path, reason } => {
                write!(f, "anchor file {} is not usable: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for JournalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            JournalError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<SealError> for JournalError {
    fn from(e: SealError) -> Self {
        match e {
            SealError::SeqExhausted => JournalError::SeqExhausted,
            SealError::MalformedPrev => JournalError::Encode { reason: e.to_string() },
            SealError::Encode(reason) => JournalError::Encode { reason },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn display_and_source() {
        let e = JournalError::io("write segment", Path::new("x/journal.jsonl"), io::Error::other("disk full"));
        let text = e.to_string();
        assert!(text.contains("write segment"), "{text}");
        assert!(text.contains("disk full"), "{text}");
        assert!(e.source().is_some());
        assert_eq!(e.code(), "journal.io");

        let e = JournalError::RecordTooLarge { bytes: 10, max: 5 };
        assert_eq!(e.to_string(), "record of 10 bytes exceeds the limit of 5 bytes");
        assert!(e.source().is_none());
    }

    #[test]
    fn seal_errors_convert() {
        assert!(matches!(JournalError::from(SealError::SeqExhausted), JournalError::SeqExhausted));
        assert!(matches!(JournalError::from(SealError::Encode("x".into())), JournalError::Encode { .. }));
        assert!(matches!(JournalError::from(SealError::MalformedPrev), JournalError::Encode { .. }));
    }
}
