//! Every reason code this crate produces by itself belongs to the model's
//! vocabulary, `r13_model::reason::ALL`, and every `journal.*`, `link.*` and
//! `coverage.*` code of that vocabulary is produced here, except the
//! `link.*` codes that the UI host produces by itself (`HOST_LINK_CODES`).
//!
//! Each `every_*` function lists all variants of one type and matches them
//! without a wildcard, so that a new variant does not compile until it is
//! added to the list.

use std::io;
use std::path::PathBuf;

use crate::chain::{ChainAnomaly, ChainBreak};
use crate::coverage::{COVERAGE_REASONS, HISTORY_UNKNOWN};
use crate::error::JournalError;
use crate::freshness::UntrustedReason;
use crate::health::{LOSS_REASONS, MONITOR_REASONS};
use crate::store::{AnomalyKind, BreakKind};
use r13_model::reason;

fn every_chain_break() -> Vec<ChainBreak> {
    let all = vec![
        ChainBreak::BadSchema { found: 2 },
        ChainBreak::MalformedHash,
        ChainBreak::HashMismatch,
        ChainBreak::SeqGap { expected: 1, found: 2 },
        ChainBreak::PrevMismatch,
    ];
    for item in &all {
        match item {
            ChainBreak::BadSchema { .. }
            | ChainBreak::MalformedHash
            | ChainBreak::HashMismatch
            | ChainBreak::SeqGap { .. }
            | ChainBreak::PrevMismatch => {}
        }
    }
    all
}

fn every_chain_anomaly() -> Vec<ChainAnomaly> {
    let all = vec![
        ChainAnomaly::WallClockBackwards { seq: 2, prev_utc_ms: 2, utc_ms: 1 },
        ChainAnomaly::MonotonicBackwards { seq: 2, prev_mono_ns: 2, mono_ns: 1 },
    ];
    for item in &all {
        match item {
            ChainAnomaly::WallClockBackwards { .. } | ChainAnomaly::MonotonicBackwards { .. } => {}
        }
    }
    all
}

fn every_journal_error() -> Vec<JournalError> {
    let all = vec![
        JournalError::Io { op: "write segment", path: PathBuf::from("x"), source: io::Error::other("e") },
        JournalError::WriterFailed { cause: "e".to_string() },
        JournalError::Locked { dir: PathBuf::from("x") },
        JournalError::InvalidConfig { reason: "e" },
        JournalError::RecordTooLarge { bytes: 2, max: 1 },
        JournalError::CheckpointBodyReserved,
        JournalError::SeqExhausted,
        JournalError::Encode { reason: "e".to_string() },
        JournalError::TooManySegments { max: 1 },
        JournalError::BadAnchorFile { path: PathBuf::from("x"), reason: "e".to_string() },
    ];
    for item in &all {
        match item {
            JournalError::Io { .. }
            | JournalError::WriterFailed { .. }
            | JournalError::Locked { .. }
            | JournalError::InvalidConfig { .. }
            | JournalError::RecordTooLarge { .. }
            | JournalError::CheckpointBodyReserved
            | JournalError::SeqExhausted
            | JournalError::Encode { .. }
            | JournalError::TooManySegments { .. }
            | JournalError::BadAnchorFile { .. } => {}
        }
    }
    all
}

fn every_break_kind() -> Vec<BreakKind> {
    let mut all: Vec<BreakKind> = every_chain_break().into_iter().map(BreakKind::Chain).collect();
    all.extend([
        BreakKind::Unreadable,
        BreakKind::NonCanonical,
        BreakKind::SegmentNameMismatch { name_seq: 1, first_seq: 2 },
        BreakKind::PruneAnchorUnreadable,
        BreakKind::PruneAnchorMismatch { anchor_seq: 1 },
        BreakKind::LocalAnchorTailTruncated { anchor_seq: 2, last_seq: 1 },
        BreakKind::LocalAnchorDiverged { anchor_seq: 1 },
    ]);
    for item in &all {
        match item {
            BreakKind::Chain(_)
            | BreakKind::Unreadable
            | BreakKind::NonCanonical
            | BreakKind::SegmentNameMismatch { .. }
            | BreakKind::PruneAnchorUnreadable
            | BreakKind::PruneAnchorMismatch { .. }
            | BreakKind::LocalAnchorTailTruncated { .. }
            | BreakKind::LocalAnchorDiverged { .. } => {}
        }
    }
    all
}

fn every_anomaly_kind() -> Vec<AnomalyKind> {
    let mut all: Vec<AnomalyKind> = every_chain_anomaly().into_iter().map(AnomalyKind::Time).collect();
    all.extend([
        AnomalyKind::Reanchored { seq: 3, onto_seq: 1 },
        AnomalyKind::PruneLeftover { anchor_seq: 2, first_seq: 1 },
        AnomalyKind::LocalAnchorUnreadable,
    ]);
    for item in &all {
        match item {
            AnomalyKind::Time(_)
            | AnomalyKind::Reanchored { .. }
            | AnomalyKind::PruneLeftover { .. }
            | AnomalyKind::LocalAnchorUnreadable => {}
        }
    }
    all
}

/// Every code the crate can produce by itself, with where it comes from.
fn every_code() -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    out.extend(every_chain_break().iter().map(|b| (b.code(), format!("{b:?}"))));
    out.extend(every_chain_anomaly().iter().map(|a| (a.code(), format!("{a:?}"))));
    out.extend(every_journal_error().iter().map(|e| (e.code(), format!("{e:?}"))));
    out.extend(every_break_kind().iter().map(|k| (k.code(), format!("{k:?}"))));
    out.extend(every_anomaly_kind().iter().map(|k| (k.code(), format!("{k:?}"))));
    out.extend(UntrustedReason::ALL.iter().map(|r| (r.code(), format!("{r:?}"))));
    out.extend(MONITOR_REASONS.iter().map(|code| (*code, "health::MONITOR_REASONS".to_string())));
    out.extend(COVERAGE_REASONS.iter().map(|code| (*code, "coverage::COVERAGE_REASONS".to_string())));
    out
}

/// The `link.*` codes of the model that the UI host produces by itself
/// (pipe and connection handling), not the freshness guard of this crate.
const HOST_LINK_CODES: [&str; 7] = [
    reason::LINK_ENCODE_FAILED,
    reason::LINK_HELD_OVERFLOW,
    reason::LINK_NO_WELCOME,
    reason::LINK_RANDOM_FAILED,
    reason::LINK_REFUSED,
    reason::LINK_UI_BACKLOG,
    reason::LINK_UNDECODABLE_FRAMES,
];

#[test]
fn every_code_the_crate_produces_is_in_the_model_vocabulary() {
    let codes = every_code();
    assert!(codes.len() > 50, "the walk found only {} codes", codes.len());
    for (code, origin) in &codes {
        assert!(reason::ALL.contains(code), "{code} (from {origin}) is not in r13_model::reason::ALL");
    }
    // The coverage code is the model's own constant (model v3), and the
    // loss codes of the health monitor are model codes it produces.
    assert_eq!(HISTORY_UNKNOWN, reason::COVERAGE_HISTORY_UNKNOWN);
    for code in LOSS_REASONS {
        assert!(MONITOR_REASONS.contains(&code) && reason::ALL.contains(&code), "{code}");
    }
}

#[test]
fn every_journal_and_link_code_of_the_model_is_produced_here() {
    let produced: Vec<&str> = every_code().into_iter().map(|(code, _)| code).collect();
    for code in reason::ALL {
        if HOST_LINK_CODES.contains(code) {
            assert!(!produced.contains(code), "{code} is a UI-host code, yet r13-journal produces it");
            continue;
        }
        if code.starts_with("journal.") || code.starts_with("link.") || code.starts_with("coverage.") {
            assert!(produced.contains(code), "the model lists {code}, but nothing in r13-journal produces it");
        }
    }
}
