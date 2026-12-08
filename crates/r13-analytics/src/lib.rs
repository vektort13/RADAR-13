//! Explainable, deterministic analytics for RADAR-13.
//!
//! This crate turns the facts reported by the sensors into things a person
//! can act on, and it can always say *why*. It is pure logic: no Windows API,
//! no I/O, no clock, no randomness, no threads, no `unsafe`. Every time is a
//! parameter, so each result is a function of the inputs alone and every test
//! is deterministic.
//!
//! | module | question it answers | main entry point |
//! |---|---|---|
//! | [`risk`] | how much attention does this observation deserve, and why? | [`risk::assess`], [`risk::assess_inbound`] |
//! | [`dossier`] | what has this application done before, and does that complete a pattern? | [`dossier::DossierBook::apply`] |
//! | [`activity`] | how many records of each capability and level were written per interval? | [`activity::ActivityIndex::query`] |
//! | [`scan`] | is a network source probing the ports of this computer? | [`scan::ScanDetector::observe`], [`scan::ScanDetector::port_scan`] |
//! | [`grouping`] | should the user be interrupted now, or is this a repeat or a digest entry? | [`grouping::IncidentGrouper::offer`] |
//! | [`repeats`] | is this call a repeat of one already journaled, to be counted into one summary? | [`repeats::RepeatFolder::fold`] |
//! | [`catalog`] | which codes can a person be shown, with which weight and explanation? | [`catalog::catalog`] |
//!
//! # How the modules fit together
//!
//! ```text
//! Observation, AppIdentity ──> DossierBook::apply ──> DossierDelta { patterns, same_capability_last_hour, .. }
//!                                              │  delta.history()
//!                                              v
//!                     risk::assess(RiskInput) ──> RiskSummary { score, level, reasons, alternatives }
//!                                              │  level                        │
//!                                              v                               v
//!                  IncidentGrouper::offer(Candidate)          JournalRecord (observation, identity, risk)
//!                    ──> ShowNew | UpdateExisting | Digest       │
//!                                                                ├──> DossierBook::apply_record ──> summaries (get_apps)
//!                                                                └──> ActivityIndex::apply_record ──> query (get_activity)
//!
//! inbound drops by other filters (source wfp_inbound)
//!   ──> scan::is_reply_shaped? yes: counted by the caller, not fed (since model v4b)
//!   ──> no: ScanDetector::observe ──> ScanAlert
//!   (a NetworkAttempt observation: ScanDetector::observe_record, which ignores records
//!    that are not inbound or lack the remote address, local port or protocol)
//!                                              │  ScanDetector::port_scan
//!                                              v
//!          PortScan observation ──> risk::assess_inbound ──> RiskSummary (net.scan_lan | net.scan_internet)
//!          InboundSummary observation (one per minute, built by the service) ──> risk::assess_inbound (info)
//! ```
//!
//! A `PortScan` or `InboundSummary` record is about traffic that reached
//! this computer, not about one of its programs: the dossier skips it, the
//! activity index counts it under `net`.
//!
//! The dossier and the activity index are rebuilt after a restart by
//! replaying the journal through the same `apply_record` entry points the
//! live service uses, so their state is a function of the journal alone.
//!
//! # Invariants
//!
//! * **Privacy.** Nothing here receives, stores or derives clipboard content,
//!   keystrokes, key states, screen pixels or audio. The inputs are metadata:
//!   which process called which API, when, and with which flags.
//! * **Honesty.** A score is "how much attention", never "is malware". A
//!   pattern is a hypothesis with alternative explanations, never a proven
//!   fact. Each module documents what its output does *not* prove.
//! * **Presentation is not policy.** Nothing in this crate allows, denies or
//!   changes a rule. Grouping only decides how loudly something is shown.
//! * **Bounded memory.** Every collection that grows with outside input has a
//!   constant cap and a documented, tested behaviour at the cap (eviction or
//!   refusal). The caps are public constants of each module.
//! * **No panics on input.** Public functions are total: any combination of
//!   field values, including extreme timestamps and clocks that run
//!   backwards, yields a defined result.
//!
//! # Time
//!
//! Times are Unix milliseconds (UTC) supplied by the caller. Wall-clock time
//! can jump; where a jump could matter the module says what happens. A
//! negative difference between two times is never treated as "recent enough"
//! for a detection.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod capset;
mod classify;
mod recency;

pub mod activity;
pub mod catalog;
pub mod dossier;
pub mod grouping;
pub mod repeats;
pub mod risk;
pub mod scan;
pub mod security;

/// Milliseconds from `then` to `now`; `None` when `then` is later than `now`
/// (the events arrived out of order or the wall clock went backwards).
pub(crate) fn elapsed_ms(now: i64, then: i64) -> Option<u64> {
    u64::try_from(i128::from(now) - i128::from(then)).ok()
}

#[cfg(test)]
mod tests {
    use super::elapsed_ms;

    #[test]
    fn elapsed_is_none_for_negative_differences_and_never_overflows() {
        assert_eq!(elapsed_ms(10, 10), Some(0));
        assert_eq!(elapsed_ms(11, 10), Some(1));
        assert_eq!(elapsed_ms(10, 11), None);
        assert_eq!(elapsed_ms(i64::MAX, i64::MIN), Some(u64::MAX));
        assert_eq!(elapsed_ms(i64::MIN, i64::MAX), None);
        assert_eq!(elapsed_ms(i64::MAX, 0), Some(i64::MAX as u64));
    }
}
