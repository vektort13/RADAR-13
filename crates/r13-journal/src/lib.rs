//! The audit journal of RADAR-13 and the state machines that keep its health
//! reporting honest.
//!
//! The crate has six parts. Only one of them reaches Windows: the Event Log
//! witness ([`witness::EventLogWitness`]), which writes and reads through
//! `r13_winsec::eventlog`; the crate itself has no unsafe code, the store
//! uses `std::fs` only, and nothing has a clock or a source of randomness:
//! every time is a parameter, so everything else is unit-testable and
//! deterministic.
//!
//! | Module | What it is |
//! |---|---|
//! | [`chain`] | The hash chain of [`r13_model::JournalRecord`]s: how a record is hashed, sealed and checked against its predecessor. Pure functions. |
//! | [`store`] | The journal on disk: append-only segment files, crash recovery, verification, checkpoints (anchors, kept in a configurable anchor directory), paging newest first (by record count and by encoded size), verified reading oldest first ([`read_forward`]) and retention. |
//! | [`witness`] | The external witness of checkpoints: the [`Witness`] the writer states every checkpoint to ([`EventLogWitness`] for the Windows Application log, [`MemoryWitness`] for tests) and [`verify_witness`], the check of a journal against what the witness holds. |
//! | [`health`] | [`HealthMonitor`]: one state machine per sensor that turns sensor signals into [`r13_model::SourceHealth`], state transitions and coverage gaps, including the gaps of lost events (one rule for every source, and for observations the service suppressed: partial for the freshness window, a gap from the previous loss check; see *Lost events* in [`health`]). |
//! | [`coverage`] | [`CoverageLog`]: fed from the health monitor, it remembers when each sensor was not working (a loss as `Partial`) and answers the `coverage` part of an `Activity` reply; [`CoverageReplay`] rebuilds it from the journal at a start. |
//! | [`freshness`] | [`FreshnessGuard`]: the UI-side check that a `Welcome`/`Status`/`Heartbeat` is fresh, in order and meant for this connection, and the `{ fresh, reason, age_ms }` summary for a JavaScript front-end. |
//!
//! # Reason codes
//!
//! Every machine-readable code this crate produces by itself — the `code()`
//! of [`ChainBreak`], [`ChainAnomaly`], [`JournalError`],
//! [`store::BreakKind`], [`store::AnomalyKind`] and [`UntrustedReason`], and
//! the codes the health monitor and the coverage log assign — is a constant
//! of [`r13_model::reason`] (re-exported here as [`reason`]);
//! [`coverage::HISTORY_UNKNOWN`] is the model's
//! `coverage.history_unknown`. A test walks all of them. The link freshness
//! words of [`LinkSummary`] are the model's [`r13_model::LinkFreshness`],
//! re-exported as [`LinkReason`]. Reason codes that callers pass in
//! (`HealthMonitor::on_error` and friends) are stored as given, cut to
//! [`health::MAX_CODE_BYTES`].
//!
//! # What the journal proves, in one paragraph
//!
//! Records are chained with an **unkeyed** SHA-256. Verification therefore
//! detects accidental damage and any edit that does not recompute the chain:
//! a changed, removed, inserted, duplicated or reordered record. It does
//! **not** by itself detect an attacker with write access who rewrites
//! records and recomputes every later hash, removes the newest records, or
//! replaces the whole directory with an older copy. Those are detected only
//! by comparing with an [`Anchor`] (sequence number + hash) that was stored
//! where the attacker could not change it: `checkpoint.json` in a separate
//! anchor directory, an exported anchor, or the checkpoint events of a
//! [`witness`]. The details and the tests that demonstrate each statement
//! are in [`store`] and [`witness`]; what a witness does **not** prove (an
//! administrator can forge its events or clear the log) is in [`witness`].
//!
//! The witness outcomes and verdicts have stable words of their own
//! ([`WitnessOutcome::word`], [`WitnessVerdict::word`]); they are not codes
//! of [`r13_model::reason`], which has none for the witness in this version.
//!
//! # Privacy
//!
//! The journal stores what `r13-model` defines: metadata about who used which
//! API and when. Nothing in this crate reads, logs or stores clipboard
//! content, keystrokes, key states, screen pixels or audio, and the crate has
//! no means to obtain them.
//!
//! # Errors and limits
//!
//! Library code does not panic on bad input from disk or from the peer; the
//! fallible operations return [`JournalError`], [`chain::SealError`],
//! [`chain::ChainBreak`], [`health::HealthError`],
//! [`freshness::UntrustedReason`] or [`WitnessError`] (a witness that could
//! not record or read; never the journal's own failure). Every buffer and
//! list that grows from outside input is capped; the caps are public
//! constants of the module that applies them (for the witness:
//! [`witness::MAX_WITNESS_EVENTS`] and [`witness::MAX_STORED_PER_SEQ`]).
#![forbid(unsafe_code)]

pub mod chain;
pub mod coverage;
mod error;
pub mod freshness;
pub mod health;
pub mod store;
pub mod witness;

#[cfg(test)]
mod vocabulary_tests;

pub use chain::{ChainAnomaly, ChainBreak, ChainPoint, RecordParts, SealError, seal, verify_link};
pub use coverage::{CoverageDetail, CoverageLog, CoverageReplay, RebuildSummary};
pub use error::JournalError;
pub use freshness::{Accepted, FreshnessConfig, FreshnessGuard, LinkReason, LinkState, LinkSummary, UntrustedReason};
pub use health::{GapClosed, HealthError, HealthEvent, HealthMonitor, SourceConfig, Transition};
pub use r13_model::reason;
pub use store::{
    Anchor, AnchorStatus, Checkpointed, Config, ForwardPage, ForwardStart, Integrity, JournalWriter, OpenReport, Page,
    PageLimit, PruneReport, VerifyReport, WriterState, prune, prune_protecting, read_forward, read_page, verify_dir,
};
pub use witness::{
    EventLogWitness, MemoryWitness, Witness, WitnessError, WitnessErrorKind, WitnessOutcome, WitnessRead,
    WitnessReport, WitnessVerdict, WitnessWrite, verify_witness,
};
