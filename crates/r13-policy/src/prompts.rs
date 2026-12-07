//! Issuing prompts and validating the answers: [`PromptBook`].
//!
//! A prompt is a question the service pushes to the UI about one journal
//! record. The answer comes back as a `DecisionCommand` from a process the
//! service does not control, so nothing in it is believed: the book remembers
//! what it issued and accepts an answer only if it is one of the offered
//! choices, for the same record and subject, in time, once.
//!
//! The book uses no clock and no randomness: `now_utc_ms` and the nonce are
//! parameters. The nonce must come from a cryptographic random generator with
//! at least 128 bits of entropy; the book checks its shape, not its quality.
//!
//! # Constants
//!
//! | constant | value | meaning |
//! |---|---|---|
//! | [`MIN_TTL_MS`] ..= [`MAX_TTL_MS`] | 1 000 ..= 600 000 | life of a prompt: 1 s to 10 min |
//! | [`MAX_LIVE_PROMPTS`] | 1024 | open prompts; the oldest is evicted |
//! | [`MAX_OFFERS`] | 16 | choices in one prompt |
//! | [`MAX_WITHHELD`] | 16 | withheld choices in one prompt (as many as could be offered) |
//! | [`MIN_NONCE_BYTES`] ..= [`MAX_NONCE_BYTES`] | 16 ..= 128 | nonce length, printable ASCII without spaces |
//! | [`RETIRED_NONCE_MEMORY`] | 4096 | dead nonces remembered to refuse re-issue |
//! | [`MAX_UNREPORTED`] | 1024 | ended prompts waiting for `sweep` before `issue` refuses |
//!
//! # Issuing — [`PromptBook::issue`], [`PromptBook::issue_withholding`]
//!
//! `issue_withholding(request, withheld, capabilities)` checks, in this
//! order, and changes nothing unless every check passes. `issue(request,
//! capabilities)` is the same with no withheld choice.
//!
//! 1. `on_timeout` must not be `Allow`: silence never grants anything
//!    → [`PromptError::TimeoutWouldAllow`]. `on_timeout == Deny` claims
//!    that something stays held back, so it needs the same backing as a
//!    `Deny` offer (step 4): the enforcement of the record's `capability`
//!    must be `RestrictAfter` or `PreventBefore`
//!    → [`PromptError::TimeoutDenyNotEnforceable`]. `Ask` is always
//!    accepted.
//! 2. `ttl_ms` must be within `MIN_TTL_MS ..= MAX_TTL_MS`
//!    → [`PromptError::TtlOutOfRange`]; `expires_utc_ms = now_utc_ms + ttl_ms`
//!    must not overflow → [`PromptError::ClockOutOfRange`].
//! 3. The nonce must be `MIN_NONCE_BYTES ..= MAX_NONCE_BYTES` bytes of
//!    printable ASCII (0x21..=0x7E) → [`PromptError::BadNonce`].
//! 4. There must be 1..=`MAX_OFFERS` offers → [`PromptError::NoOffers`],
//!    [`PromptError::TooManyOffers`]. For every offer:
//!    * its term must be well-formed → [`PromptError::InvalidRule`], and a
//!      `Term::Until` must end *after* the prompt expires, so that an answer
//!      given in time never yields a term that is already over
//!      → [`PromptError::OfferEndsBeforePrompt`];
//!    * **a `Deny` offer needs something behind it**: the enforcement of the
//!      offered capability, looked up in `capabilities` (the table the
//!      service publishes in its heartbeat), must be `RestrictAfter` or
//!      `PreventBefore`. With `None`, `Observe` or `Warn` — or a capability
//!      missing from the table — the offer is refused
//!      → [`PromptError::DenyNotEnforceable`]. This holds for every timing,
//!      in particular `After` and `Suspicion`: the UI is never handed a
//!      button that claims to forbid what the product cannot forbid. What can
//!      be offered there instead is a `Deny` for *another* capability that
//!      can be restricted, for example `Net`. If the table lists a capability
//!      more than once, the weakest entry counts;
//!    * it must not repeat an earlier offer → [`PromptError::DuplicateOffer`].
//! 5. **Withheld choices** (`WithheldOffer`: a choice the service would
//!    normally offer for this timing but cannot honour now, model v3): at
//!    most `MAX_WITHHELD` → [`PromptError::TooManyWithheld`]. For every
//!    withheld choice:
//!    * its `reason` must be one of the codes of `r13_model::reason::ALL`,
//!      exactly (no suffix) → [`PromptError::UnknownWithheldReason`]: the UI
//!      localises it by code;
//!    * its `(capability, decision)` must not be the `(capability,
//!      decision)` of any offer, whatever the offer's term — a withheld
//!      choice is not among the offers → [`PromptError::WithheldIsOffered`];
//!    * it must not repeat the `(capability, decision)` of an earlier
//!      withheld choice → [`PromptError::DuplicateWithheld`].
//! 6. The subject must be well-formed → [`PromptError::InvalidRule`], and it
//!    must apply to the application shown in the prompt (same key; service,
//!    content hash and signer equal where the subject sets them)
//!    → [`PromptError::SubjectNotForApp`]. What the user sees is what the
//!    rule will cover.
//! 7. The nonce must not be *known*: neither the nonce of a live prompt nor
//!    one of the last `RETIRED_NONCE_MEMORY` dead ones
//!    → [`PromptError::NonceReused`].
//! 8. Fewer than `MAX_UNREPORTED` ended prompts may be waiting for
//!    [`PromptBook::sweep`] → [`PromptError::SweepOverdue`].
//!
//! Then:
//!
//! 9. **One prompt per record.** A live prompt with the same `seq` is
//!    removed and its nonce dies. It is not reported as unanswered — the
//!    question lives on in the new prompt — and reports still waiting for
//!    that `seq` are dropped for the same reason. No `PromptClosed` is due
//!    for it (see *Closing*).
//! 10. **Capacity.** If `MAX_LIVE_PROMPTS` prompts are live, the oldest
//!     (earliest issued) is removed, its nonce dies, and it is reported by
//!     the next `sweep` with [`PromptEnd::Evicted`].
//! 11. The prompt is recorded and returned, ready to be sent to the UI. Its
//!     `capability` is the request's: the capability the record is about,
//!     which offers may differ from (after a clipboard read the only
//!     restriction on offer can be the network). Its `withheld` list is the
//!     one passed in, in the same order (empty for `issue`). The book keeps
//!     no copy of it: a withheld choice is not an offer, so a `Decide`
//!     naming it is refused with `NotOffered` by step 5 of *Validating*.
//!
//! # Validating — [`PromptBook::validate_with`]
//!
//! `validate_with(command, now_utc_ms, current_policy_version, gate)` checks
//! in exactly this order; the first failing check decides the error:
//!
//! 1. `command.nonce` must be the nonce of a live prompt. An unknown nonce
//!    and one that was already used look the same → `Replay`.
//! 2. `now_utc_ms >= expires_utc_ms` → `Expired`. The prompt is removed (a
//!    clock that later jumps back cannot revive it) and reported by the next
//!    `sweep` with [`PromptEnd::Expired`].
//! 3. `command.seq` must equal the issued `seq` → `Mismatch`.
//! 4. `command.subject` must equal the issued subject → `Mismatch`.
//! 5. `(command.capability, command.decision, command.term)` must equal one
//!    of the offers exactly → `NotOffered`.
//! 6. `command.policy_version` must equal `current_policy_version`
//!    → `StalePolicy`.
//! 7. `gate(&decision)` — the caller's own condition on the decision that is
//!    about to be accepted (authorization, the policy store's dry run) —
//!    must return `Ok`; otherwise its error is returned.
//!
//! On success the prompt is removed, the nonce is dead, and a
//! [`ValidatedDecision`] is returned. On `Mismatch` and `NotOffered` the
//! prompt is removed as well — somebody altered the command, so the question
//! is closed rather than left open for further tries — and reported by the
//! next `sweep` with [`PromptEnd::Rejected`]. On `StalePolicy` and on a
//! refusal by the gate the prompt stays live: the UI refreshes its view of
//! the policy, or repeats the command over the elevated path, and answers
//! again with the same nonce.
//!
//! [`PromptBook::validate`] is `validate_with` with a gate that accepts
//! everything.
//!
//! # Sweeping — [`PromptBook::sweep`]
//!
//! `sweep(now_utc_ms)` removes every live prompt with `now_utc_ms >=
//! expires_utc_ms` and returns one [`Unanswered`] `{ seq, on_timeout, cause }`
//! for every prompt that ended without an accepted answer since the previous
//! sweep: expired (found here or by `validate`), evicted, or rejected. Each
//! prompt is reported at most once. `on_timeout` is the decision that stays
//! in force for that record; it is never `Allow`.
//!
//! # Closing — `ServerMessage::PromptClosed`
//!
//! Every way a prompt stops being open is one [`PromptEnd`], and
//! [`PromptEnd::closed_reason`] maps each one to exactly one
//! [`PromptClosedReason`] (a bijection; the match has no wildcard, so a new
//! variant on either side does not compile until it is mapped). The service
//! pushes [`PromptEnd::closed_message`] to every client that was shown the
//! prompt:
//!
//! | How it ended | Where the service learns it | `PromptEnd` | `reason` on the wire | `on_timeout` in force |
//! |---|---|---|---|---|
//! | a valid answer was accepted | `validate_with` returns `Ok` | `Answered` | `answered` | no: the answer is |
//! | nobody answered in time | `sweep` (also after `validate_with` returned `Expired`) | `Expired` | `expired` | yes |
//! | the service took it back | `withdraw` returns `true` | `Withdrawn` | `withdrawn` | no |
//! | the book was full and it was the oldest | `sweep` | `Evicted` | `evicted` | yes |
//! | an answer with its nonce was altered | `sweep` (after `validate_with` returned `Mismatch` or `NotOffered`) | `Rejected` | `rejected` | yes |
//!
//! **Replacement is not a closing.** When `issue` replaces the live prompt
//! of the same record (step 9), no `PromptEnd` exists for the old one and
//! nothing must be pushed: `PromptClosed` names a record by `seq`, so it
//! would close the replacement too. The new `Prompt`, with the same `seq`,
//! is the notice; a client that already shows that `seq` replaces it.
//!
//! # Limits
//!
//! * **A valid answer is not a human answer.** Every UI client connected to
//!   the pipe receives the prompt with its nonce. A program in the user's
//!   session can answer it, or click the real UI. The book prevents replayed
//!   and altered answers, nothing more; weakening decisions in strict mode
//!   are gated by [`crate::authz`], not here.
//! * **Any pipe client can close a prompt** by sending an altered command
//!   with its nonce (`Mismatch` / `NotOffered`). The effect is the timeout
//!   decision, never `Allow`.
//! * **Refuse inside the gate, not after it.** An accepted answer consumes
//!   the nonce. If the service refused for missing elevation *after*
//!   validating, the elevated retry would be a replay. That is what the gate
//!   of `validate_with` is for.
//! * **The application key is taken as given.** The book checks that the
//!   subject applies to `app.key`; it does not check that `app.key` belongs
//!   to the `app.path` the user is shown.
//! * **Wall clock.** Expiry is judged against the `now_utc_ms` the caller
//!   supplies. A clock set back before a prompt was seen expired extends its
//!   life; a clock set forward shortens it.
//! * **Nonce memory is finite.** A dead nonce is refused for re-issue only
//!   while it is among the last `RETIRED_NONCE_MEMORY`; beyond that the
//!   protection is the randomness of the nonce.
//! * **`capability` is taken as given.** The book checks `on_timeout`
//!   against the enforcement of the capability the caller names; it cannot
//!   check that the record is really about that capability.
//! * **Withheld choices are taken as given.** The book checks their shape
//!   (cap, known reason code, not offered, not repeated), not their truth:
//!   that the product really cannot honour the choice now, and that the
//!   reason names the real cause, is the service's statement. Nor does the
//!   book check that the service withheld everything it should have: a
//!   choice that is neither offered nor withheld is simply absent.
//! * **The book does not push anything.** It names the ending; sending
//!   `PromptClosed`, and not sending it for a replacement, is the service's
//!   job. Endings found by `validate_with` (`Expired`, `Rejected`) wait for
//!   the next `sweep`; a service that wants them on the wire at once calls
//!   `sweep` right after the refusal.
//! * The book lives in memory. After a service restart every outstanding
//!   nonce is unknown and every late answer is a `Replay`.

use std::collections::{HashSet, VecDeque};
use std::fmt;

use r13_model::{
    AppIdentity, Capability, CapabilityStatus, Decision, DecisionCommand, Enforcement, IpcError, IpcErrorCode, Offer,
    PathClass, Prompt, PromptClosedReason, PromptTiming, RiskSummary, ServerMessage, SubjectMatch, Term, WithheldOffer,
};

use crate::store::{self, NewRule, PolicyError, SubjectMismatch};

/// Shortest life of a prompt: 1 second.
pub const MIN_TTL_MS: u64 = 1_000;

/// Longest life of a prompt: 10 minutes.
pub const MAX_TTL_MS: u64 = 600_000;

/// Largest number of prompts open at once. Issuing one more evicts the
/// oldest.
pub const MAX_LIVE_PROMPTS: usize = 1024;

/// Largest number of offers in one prompt.
pub const MAX_OFFERS: usize = 16;

/// Largest number of withheld choices in one prompt: as many as could have
/// been offered, since each one stands for a choice the service would
/// normally offer.
pub const MAX_WITHHELD: usize = MAX_OFFERS;

/// Shortest accepted nonce, in bytes. 16 printable characters cannot carry
/// 128 bits of entropy; the bound only catches obviously weak values. Use at
/// least 22 base64 or 32 hex characters of cryptographic randomness.
pub const MIN_NONCE_BYTES: usize = 16;

/// Longest accepted nonce, in bytes.
pub const MAX_NONCE_BYTES: usize = 128;

/// Number of dead nonces remembered so that they are refused if issued again.
pub const RETIRED_NONCE_MEMORY: usize = 4096;

/// Number of ended prompts that may wait for [`PromptBook::sweep`] before
/// [`PromptBook::issue`] refuses with [`PromptError::SweepOverdue`]. The
/// waiting list itself never exceeds `MAX_UNREPORTED + MAX_LIVE_PROMPTS`.
pub const MAX_UNREPORTED: usize = 1024;

/// Everything the service decides about a prompt it wants to issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueRequest {
    /// Journal sequence number of the record the prompt is about.
    pub seq: u64,
    /// Fresh single-use random string chosen by the caller.
    pub nonce: String,
    /// Current time, Unix milliseconds UTC.
    pub now_utc_ms: i64,
    /// Life of the prompt in milliseconds, [`MIN_TTL_MS`]..=[`MAX_TTL_MS`].
    pub ttl_ms: u64,
    /// Policy version at the time of issuing; copied into the prompt.
    pub policy_version: u64,
    /// When, relative to the action, the user is being told.
    pub timing: PromptTiming,
    /// The capability the record is about; copied into the prompt. Offers
    /// may concern other capabilities. A `Deny` timeout decision is checked
    /// against its enforcement.
    pub capability: Capability,
    /// The application shown to the user.
    pub app: AppIdentity,
    /// The subject every offered rule would have. Must apply to `app`.
    pub subject: SubjectMatch,
    /// Risk estimate shown with the prompt, if any.
    pub risk: Option<RiskSummary>,
    /// The choices offered, at least one.
    pub offers: Vec<Offer>,
    /// What stays in force if nobody answers in time. Never `Allow`.
    pub on_timeout: Decision,
}

/// Why a prompt was not issued. A refused request changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromptError {
    /// `on_timeout` is `Allow`.
    TimeoutWouldAllow,
    /// `on_timeout` is `Deny`, but the product can neither prevent nor
    /// restrict the capability the record is about: nothing would be held
    /// back.
    TimeoutDenyNotEnforceable {
        /// The capability of the request.
        capability: Capability,
        /// Its enforcement according to the table passed to `issue`
        /// (`Enforcement::None` when the table does not list it).
        enforcement: Enforcement,
    },
    /// `ttl_ms` is outside [`MIN_TTL_MS`]..=[`MAX_TTL_MS`].
    TtlOutOfRange {
        /// The value asked for.
        ttl_ms: u64,
    },
    /// `now_utc_ms + ttl_ms` does not fit the time type.
    ClockOutOfRange,
    /// The nonce is too short, too long or not printable ASCII.
    BadNonce {
        /// Length of the nonce in bytes.
        len: usize,
    },
    /// The nonce belongs to a live prompt or was used recently.
    NonceReused,
    /// The request has no offers.
    NoOffers,
    /// The request has more than [`MAX_OFFERS`] offers.
    TooManyOffers {
        /// Number of offers in the request.
        count: usize,
    },
    /// Two offers are identical.
    DuplicateOffer {
        /// Position (0-based) of the second one.
        index: usize,
    },
    /// An offer has `Term::Until` ending at or before the prompt's expiry.
    OfferEndsBeforePrompt {
        /// Position (0-based) of the offer.
        index: usize,
    },
    /// An offer would show a "deny" button for a capability the product can
    /// neither prevent nor restrict.
    DenyNotEnforceable {
        /// The offered capability.
        capability: Capability,
        /// Its enforcement according to the table passed to `issue`
        /// (`Enforcement::None` when the table does not list it).
        enforcement: Enforcement,
    },
    /// More than [`MAX_WITHHELD`] withheld choices.
    TooManyWithheld {
        /// Number of withheld choices in the request.
        count: usize,
    },
    /// The reason of a withheld choice is not a code of
    /// `r13_model::reason::ALL`.
    UnknownWithheldReason {
        /// Position (0-based) of the withheld choice.
        index: usize,
    },
    /// A withheld choice has the capability and decision of an offer: it
    /// would be shown both as available and as unavailable.
    WithheldIsOffered {
        /// Position (0-based) of the withheld choice.
        index: usize,
    },
    /// Two withheld choices have the same capability and decision.
    DuplicateWithheld {
        /// Position (0-based) of the second one.
        index: usize,
    },
    /// The subject or an offered term would be refused by the policy store.
    InvalidRule(PolicyError),
    /// The subject would not apply to the application shown in the prompt.
    SubjectNotForApp(SubjectMismatch),
    /// Too many ended prompts wait to be collected: call
    /// [`PromptBook::sweep`] first.
    SweepOverdue,
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PromptError::TimeoutWouldAllow => f.write_str("a prompt must not allow on timeout"),
            PromptError::TimeoutDenyNotEnforceable { capability, enforcement } => write!(
                f,
                "a prompt about {} cannot deny on timeout: its enforcement is {enforcement:?}",
                capability.as_str()
            ),
            PromptError::TtlOutOfRange { ttl_ms } => {
                write!(f, "prompt lifetime of {ttl_ms} ms is outside {MIN_TTL_MS}..={MAX_TTL_MS} ms")
            }
            PromptError::ClockOutOfRange => f.write_str("prompt expiry time is out of range"),
            PromptError::BadNonce { len } => {
                write!(f, "nonce of {len} bytes is not {MIN_NONCE_BYTES}..={MAX_NONCE_BYTES} bytes of printable ASCII")
            }
            PromptError::NonceReused => f.write_str("nonce was already issued"),
            PromptError::NoOffers => f.write_str("a prompt needs at least one offer"),
            PromptError::TooManyOffers { count } => {
                write!(f, "{count} offers exceed the limit of {MAX_OFFERS}")
            }
            PromptError::DuplicateOffer { index } => {
                write!(f, "offer {index} repeats an earlier offer")
            }
            PromptError::OfferEndsBeforePrompt { index } => {
                write!(f, "the term of offer {index} ends before the prompt expires")
            }
            PromptError::DenyNotEnforceable { capability, enforcement } => {
                write!(f, "denying {} cannot be offered: its enforcement is {enforcement:?}", capability.as_str())
            }
            PromptError::TooManyWithheld { count } => {
                write!(f, "{count} withheld choices exceed the limit of {MAX_WITHHELD}")
            }
            PromptError::UnknownWithheldReason { index } => {
                write!(f, "the reason of withheld choice {index} is not a known reason code")
            }
            PromptError::WithheldIsOffered { index } => {
                write!(f, "withheld choice {index} is also offered")
            }
            PromptError::DuplicateWithheld { index } => {
                write!(f, "withheld choice {index} repeats an earlier withheld choice")
            }
            PromptError::InvalidRule(error) => {
                write!(f, "the prompt would lead to an invalid rule: {error}")
            }
            PromptError::SubjectNotForApp(mismatch) => {
                write!(f, "the subject does not apply to the application shown: {mismatch} differs")
            }
            PromptError::SweepOverdue => f.write_str("too many ended prompts wait to be collected by sweep"),
        }
    }
}

impl std::error::Error for PromptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PromptError::InvalidRule(error) => Some(error),
            _ => None,
        }
    }
}

/// An answer that passed every check of [`PromptBook::validate`]. Its fields
/// are the values the service issued, not the client's copies (the two are
/// equal, that is what was checked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedDecision {
    /// Journal sequence number of the record the prompt was about.
    pub seq: u64,
    /// Subject of the rule to create.
    pub subject: SubjectMatch,
    /// Capability of the chosen offer.
    pub capability: Capability,
    /// Decision of the chosen offer.
    pub decision: Decision,
    /// Term of the chosen offer.
    pub term: Term,
    /// Timing of the prompt that was answered.
    pub timing: PromptTiming,
    /// Path class of the application the prompt showed, for
    /// [`crate::PolicyStore::add_rule`].
    pub app_path_class: PathClass,
}

impl ValidatedDecision {
    /// The rule this decision asks for, with `origin_seq` set to the
    /// prompt's record.
    pub fn new_rule(&self, note: Option<String>) -> NewRule {
        NewRule {
            subject: self.subject.clone(),
            capability: self.capability,
            decision: self.decision,
            term: self.term.clone(),
            origin_seq: Some(self.seq),
            note,
        }
    }
}

/// Every way a prompt stops being open. See *Closing* in the
/// [module documentation](self) for where each one is learned. Replacement
/// by a new prompt for the same record is deliberately not among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PromptEnd {
    /// A valid answer was accepted ([`PromptBook::validate_with`] returned
    /// `Ok`).
    Answered,
    /// Nobody answered before `expires_utc_ms`.
    Expired,
    /// The service took the question back ([`PromptBook::withdraw`]
    /// returned `true`).
    Withdrawn,
    /// The book was full and this was the oldest prompt.
    Evicted,
    /// An answer carried the prompt's nonce but did not match what was
    /// issued (`Mismatch` or `NotOffered`); the prompt was closed.
    Rejected,
}

impl PromptEnd {
    /// Every variant, in declaration order.
    pub const ALL: [PromptEnd; 5] =
        [PromptEnd::Answered, PromptEnd::Expired, PromptEnd::Withdrawn, PromptEnd::Evicted, PromptEnd::Rejected];

    /// The reason sent in `ServerMessage::PromptClosed`. Total and
    /// one-to-one: each ending has its own reason and each reason its own
    /// ending.
    pub const fn closed_reason(self) -> PromptClosedReason {
        match self {
            PromptEnd::Answered => PromptClosedReason::Answered,
            PromptEnd::Expired => PromptClosedReason::Expired,
            PromptEnd::Withdrawn => PromptClosedReason::Withdrawn,
            PromptEnd::Evicted => PromptClosedReason::Evicted,
            PromptEnd::Rejected => PromptClosedReason::Rejected,
        }
    }

    /// The `ServerMessage::PromptClosed` to push for the prompt of record
    /// `seq` that ended this way.
    pub fn closed_message(self, seq: u64) -> ServerMessage {
        ServerMessage::PromptClosed { seq, reason: self.closed_reason() }
    }

    /// Whether the prompt's `on_timeout` decision stays in force: true for
    /// the endings without an answer (`Expired`, `Evicted`, `Rejected`),
    /// false for `Answered` (the answer applies) and `Withdrawn` (the
    /// question no longer needs an answer).
    pub const fn timeout_applies(self) -> bool {
        match self {
            PromptEnd::Expired | PromptEnd::Evicted | PromptEnd::Rejected => true,
            PromptEnd::Answered | PromptEnd::Withdrawn => false,
        }
    }
}

/// A prompt that ended without an accepted answer, as reported by
/// [`PromptBook::sweep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Unanswered {
    /// Journal sequence number of the record the prompt was about.
    pub seq: u64,
    /// The decision that stays in force for it. Never `Allow`.
    pub on_timeout: Decision,
    /// Why the prompt ended: always one for which
    /// [`PromptEnd::timeout_applies`] holds (`Expired`, `Evicted` or
    /// `Rejected`).
    pub cause: PromptEnd,
}

impl Unanswered {
    /// The `ServerMessage::PromptClosed` to push for this ending.
    pub fn closed_message(&self) -> ServerMessage {
        self.cause.closed_message(self.seq)
    }
}

/// What the book remembers about an open prompt: everything an answer is
/// checked against, and nothing else (no application details, no risk text).
struct LivePrompt {
    nonce: String,
    seq: u64,
    subject: SubjectMatch,
    offers: Vec<Offer>,
    expires_utc_ms: i64,
    on_timeout: Decision,
    timing: PromptTiming,
    app_path_class: PathClass,
}

/// The set of open prompts. The algorithms are specified in the
/// [module documentation](self).
///
/// Memory is bounded: at most [`MAX_LIVE_PROMPTS`] open prompts (each holding
/// a subject within the policy store's field caps and at most [`MAX_OFFERS`]
/// offers), [`RETIRED_NONCE_MEMORY`] dead nonces and
/// `MAX_UNREPORTED + MAX_LIVE_PROMPTS` unreported endings.
///
/// The `Debug` output shows counts only, never nonces.
#[derive(Default)]
pub struct PromptBook {
    /// Open prompts, oldest first.
    live: Vec<LivePrompt>,
    /// Dead nonces, for membership tests.
    retired: HashSet<String>,
    /// The same nonces, oldest first, for forgetting.
    retired_order: VecDeque<String>,
    /// Endings not yet returned by `sweep`, oldest first.
    unreported: Vec<Unanswered>,
}

impl fmt::Debug for PromptBook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptBook")
            .field("live", &self.live.len())
            .field("retired_nonces", &self.retired_order.len())
            .field("unreported", &self.unreported.len())
            .finish()
    }
}

impl PromptBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of open prompts (at most [`MAX_LIVE_PROMPTS`]). Prompts past
    /// their expiry count until [`PromptBook::sweep`] or
    /// [`PromptBook::validate`] notices them.
    pub fn len(&self) -> usize {
        self.live.len()
    }

    /// Whether no prompt is open.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Issues a prompt. The checks and effects are *Issuing* in the
    /// [module documentation](self).
    ///
    /// `capabilities` is the enforcement table the service currently reports
    /// in its heartbeat; it decides which `Deny` offers are honest.
    ///
    /// On success the returned [`Prompt`] is exactly what was recorded; send
    /// it unchanged. On error nothing was recorded and no nonce died.
    ///
    /// The prompt's `withheld` list is empty; use
    /// [`PromptBook::issue_withholding`] when a choice that would normally be
    /// offered cannot be honoured now.
    pub fn issue(&mut self, request: IssueRequest, capabilities: &[CapabilityStatus]) -> Result<Prompt, PromptError> {
        self.issue_withholding(request, Vec::new(), capabilities)
    }

    /// Issues a prompt that also names the choices the service would
    /// normally offer for this timing but cannot honour now (model v3
    /// `Prompt.withheld`; for example a network block while the filtering
    /// platform is down, with reason `wfp.engine_unavailable`, or a choice
    /// whose enforcement is too weak, with `offer.not_enforceable`). The
    /// checks and effects are *Issuing* in the [module documentation](self);
    /// the withheld choices are checked in step 5 and copied into the prompt
    /// in the given order.
    ///
    /// Everything [`PromptBook::issue`] guarantees holds here too.
    pub fn issue_withholding(
        &mut self,
        request: IssueRequest,
        withheld: Vec<WithheldOffer>,
        capabilities: &[CapabilityStatus],
    ) -> Result<Prompt, PromptError> {
        if request.on_timeout == Decision::Allow {
            return Err(PromptError::TimeoutWouldAllow);
        }
        if request.on_timeout == Decision::Deny {
            let enforcement = enforcement_of(capabilities, request.capability);
            if enforcement < Enforcement::RestrictAfter {
                return Err(PromptError::TimeoutDenyNotEnforceable { capability: request.capability, enforcement });
            }
        }
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&request.ttl_ms) {
            return Err(PromptError::TtlOutOfRange { ttl_ms: request.ttl_ms });
        }
        let expires_utc_ms = i64::try_from(request.ttl_ms)
            .ok()
            .and_then(|ttl| request.now_utc_ms.checked_add(ttl))
            .ok_or(PromptError::ClockOutOfRange)?;
        if !nonce_is_well_formed(&request.nonce) {
            return Err(PromptError::BadNonce { len: request.nonce.len() });
        }
        check_offers(&request.offers, expires_utc_ms, capabilities)?;
        check_withheld(&withheld, &request.offers)?;
        store::validate_subject(&request.subject).map_err(PromptError::InvalidRule)?;
        store::match_subject(&request.subject, &request.app).map_err(PromptError::SubjectNotForApp)?;
        if self.find_live(&request.nonce).is_some() || self.retired.contains(&request.nonce) {
            return Err(PromptError::NonceReused);
        }
        if self.unreported.len() >= MAX_UNREPORTED {
            return Err(PromptError::SweepOverdue);
        }

        // One prompt per record: the new one replaces the old one silently.
        if let Some(position) = self.live.iter().position(|prompt| prompt.seq == request.seq) {
            let replaced = self.live.remove(position);
            self.retire(replaced.nonce);
        }
        self.unreported.retain(|ended| ended.seq != request.seq);

        // Capacity: the oldest prompt makes room and is reported as evicted.
        if self.live.len() >= MAX_LIVE_PROMPTS {
            let evicted = self.live.remove(0);
            self.unreported.push(Unanswered {
                seq: evicted.seq,
                on_timeout: evicted.on_timeout,
                cause: PromptEnd::Evicted,
            });
            self.retire(evicted.nonce);
        }

        self.live.push(LivePrompt {
            nonce: request.nonce.clone(),
            seq: request.seq,
            subject: request.subject.clone(),
            offers: request.offers.clone(),
            expires_utc_ms,
            on_timeout: request.on_timeout,
            timing: request.timing,
            app_path_class: request.app.path_class,
        });
        Ok(Prompt {
            seq: request.seq,
            nonce: request.nonce,
            expires_utc_ms,
            policy_version: request.policy_version,
            timing: request.timing,
            capability: request.capability,
            app: request.app,
            subject: request.subject,
            risk: request.risk,
            offers: request.offers,
            withheld,
            on_timeout: request.on_timeout,
            scope: None,
        })
    }

    /// Validates an answer with no further condition: the same as
    /// [`PromptBook::validate_with`] with a gate that accepts everything.
    ///
    /// Use it only where nothing else can refuse the decision afterwards.
    /// When the decision still has to pass authorization or the policy
    /// store's checks, use `validate_with`, so that such a refusal does not
    /// cost the nonce.
    pub fn validate(
        &mut self,
        command: &DecisionCommand,
        now_utc_ms: i64,
        current_policy_version: u64,
    ) -> Result<ValidatedDecision, IpcError> {
        self.validate_with(command, now_utc_ms, current_policy_version, |_| Ok(()))
    }

    /// Validates an answer. The checks, their order and their effects are
    /// *Validating* in the [module documentation](self).
    ///
    /// `gate` is called last, only for a command that passed every other
    /// check, with the decision that is about to be accepted. If it returns
    /// an error, that error is returned and the prompt stays open, exactly
    /// as for `StalePolicy`; if it returns `Ok`, the nonce is consumed. Put
    /// authorization ([`crate::authz::authorize`]) and the store's dry run
    /// ([`crate::PolicyStore::check_add_rule`]) there.
    ///
    /// Errors of the book itself carry one of the codes `Replay`, `Expired`,
    /// `Mismatch`, `NotOffered`, `StalePolicy` and a diagnostic message that
    /// never contains the nonce.
    ///
    /// On `Ok` the prompt has ended with [`PromptEnd::Answered`]: push
    /// `PromptEnd::Answered.closed_message(decision.seq)`. The endings this
    /// function causes on `Expired`, `Mismatch` and `NotOffered` are queued
    /// for [`PromptBook::sweep`].
    ///
    /// Guaranteed: a nonce yields `Ok` at most once; an `Ok` result names an
    /// offer that was issued for exactly this record and subject, was
    /// answered before expiry at the current policy version, and was
    /// accepted by `gate`. Not guaranteed: that a human gave the answer (see
    /// *Limits* in the module documentation).
    pub fn validate_with<G>(
        &mut self,
        command: &DecisionCommand,
        now_utc_ms: i64,
        current_policy_version: u64,
        gate: G,
    ) -> Result<ValidatedDecision, IpcError>
    where
        G: FnOnce(&ValidatedDecision) -> Result<(), IpcError>,
    {
        let Some((position, prompt)) = self.find_live(&command.nonce) else {
            return Err(refusal(IpcErrorCode::Replay, "nonce is unknown or was already used"));
        };

        if now_utc_ms >= prompt.expires_utc_ms {
            self.close(position, PromptEnd::Expired);
            return Err(refusal(IpcErrorCode::Expired, "the prompt has expired"));
        }
        if command.seq != prompt.seq {
            self.close(position, PromptEnd::Rejected);
            return Err(refusal(IpcErrorCode::Mismatch, "sequence number differs from the prompt"));
        }
        if command.subject != prompt.subject {
            self.close(position, PromptEnd::Rejected);
            return Err(refusal(IpcErrorCode::Mismatch, "subject differs from the prompt"));
        }
        let offered = prompt.offers.iter().any(|offer| {
            offer.capability == command.capability && offer.decision == command.decision && offer.term == command.term
        });
        if !offered {
            self.close(position, PromptEnd::Rejected);
            return Err(refusal(IpcErrorCode::NotOffered, "this choice was not offered in the prompt"));
        }
        if command.policy_version != current_policy_version {
            return Err(refusal(IpcErrorCode::StalePolicy, "the policy changed since the client looked at it"));
        }

        let decision = ValidatedDecision {
            seq: prompt.seq,
            subject: prompt.subject.clone(),
            capability: command.capability,
            decision: command.decision,
            term: command.term.clone(),
            timing: prompt.timing,
            app_path_class: prompt.app_path_class,
        };
        gate(&decision)?;

        let answered = self.live.remove(position);
        self.retire(answered.nonce);
        Ok(decision)
    }

    /// Removes the prompts that have expired by `now_utc_ms` and returns
    /// every prompt that ended without an accepted answer since the last
    /// call, oldest ending first. See *Sweeping* in the
    /// [module documentation](self). Push [`Unanswered::closed_message`] for
    /// each one and apply its `on_timeout`.
    ///
    /// Call it regularly: [`PromptBook::issue`] refuses once
    /// [`MAX_UNREPORTED`] endings are waiting.
    #[must_use = "each returned ending carries a timeout decision that now applies"]
    pub fn sweep(&mut self, now_utc_ms: i64) -> Vec<Unanswered> {
        let mut position = 0;
        while let Some(prompt) = self.live.get(position) {
            if now_utc_ms >= prompt.expires_utc_ms {
                self.close(position, PromptEnd::Expired);
            } else {
                position += 1;
            }
        }
        std::mem::take(&mut self.unreported)
    }

    /// Withdraws the open prompt for a record, if there is one: its nonce
    /// dies and `sweep` reports nothing for it (no timeout decision applies).
    /// Returns whether a prompt was open; when it was, push
    /// `PromptEnd::Withdrawn.closed_message(seq)`. Use it when the question
    /// no longer needs an answer.
    pub fn withdraw(&mut self, seq: u64) -> bool {
        let Some(position) = self.live.iter().position(|prompt| prompt.seq == seq) else {
            return false;
        };
        let withdrawn = self.live.remove(position);
        self.retire(withdrawn.nonce);
        true
    }

    /// The live prompt with this nonce and its position. Every live nonce is
    /// compared in full (no early exit), so the time taken does not depend
    /// on how much of a guess is right.
    fn find_live(&self, nonce: &str) -> Option<(usize, &LivePrompt)> {
        if nonce.len() > MAX_NONCE_BYTES {
            return None;
        }
        let mut found = None;
        for (position, prompt) in self.live.iter().enumerate() {
            if nonce_eq(&prompt.nonce, nonce) {
                found = Some((position, prompt));
            }
        }
        found
    }

    /// Removes a live prompt that ended without an accepted answer and
    /// queues its report.
    fn close(&mut self, position: usize, cause: PromptEnd) {
        if position >= self.live.len() {
            return;
        }
        let ended = self.live.remove(position);
        self.unreported.push(Unanswered { seq: ended.seq, on_timeout: ended.on_timeout, cause });
        self.retire(ended.nonce);
    }

    /// Remembers a dead nonce, forgetting the oldest beyond the memory size.
    fn retire(&mut self, nonce: String) {
        if self.retired.insert(nonce.clone()) {
            self.retired_order.push_back(nonce);
        }
        while self.retired_order.len() > RETIRED_NONCE_MEMORY {
            if let Some(forgotten) = self.retired_order.pop_front() {
                self.retired.remove(&forgotten);
            }
        }
    }
}

fn refusal(code: IpcErrorCode, message: &str) -> IpcError {
    IpcError { code, message: message.to_string() }
}

fn nonce_is_well_formed(nonce: &str) -> bool {
    (MIN_NONCE_BYTES..=MAX_NONCE_BYTES).contains(&nonce.len()) && nonce.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Compares two nonces without stopping at the first difference. Best
/// effort: the compiler is free to optimise, and the nonce is not a secret
/// from other clients of the pipe anyway.
fn nonce_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    left.len() == right.len() && left.iter().zip(right).fold(0_u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// The enforcement of a capability according to the table: the weakest entry
/// that names it, `Enforcement::None` when no entry does.
fn enforcement_of(capabilities: &[CapabilityStatus], capability: Capability) -> Enforcement {
    capabilities
        .iter()
        .filter(|status| status.capability == capability)
        .map(|status| status.enforcement)
        .min()
        .unwrap_or(Enforcement::None)
}

/// Step 4 of issuing: the offers.
fn check_offers(offers: &[Offer], expires_utc_ms: i64, capabilities: &[CapabilityStatus]) -> Result<(), PromptError> {
    if offers.is_empty() {
        return Err(PromptError::NoOffers);
    }
    if offers.len() > MAX_OFFERS {
        return Err(PromptError::TooManyOffers { count: offers.len() });
    }
    for (index, offer) in offers.iter().enumerate() {
        store::validate_term_text(&offer.term).map_err(PromptError::InvalidRule)?;
        if let Term::Until { utc_ms } = offer.term
            && utc_ms <= expires_utc_ms
        {
            return Err(PromptError::OfferEndsBeforePrompt { index });
        }
        if offer.decision == Decision::Deny {
            let enforcement = enforcement_of(capabilities, offer.capability);
            if enforcement < Enforcement::RestrictAfter {
                return Err(PromptError::DenyNotEnforceable { capability: offer.capability, enforcement });
            }
        }
        if offers.iter().take(index).any(|earlier| earlier == offer) {
            return Err(PromptError::DuplicateOffer { index });
        }
    }
    Ok(())
}

/// Step 5 of issuing: the withheld choices.
fn check_withheld(withheld: &[WithheldOffer], offers: &[Offer]) -> Result<(), PromptError> {
    if withheld.len() > MAX_WITHHELD {
        return Err(PromptError::TooManyWithheld { count: withheld.len() });
    }
    for (index, choice) in withheld.iter().enumerate() {
        if !r13_model::reason::ALL.contains(&choice.reason.as_str()) {
            return Err(PromptError::UnknownWithheldReason { index });
        }
        let same_choice =
            |capability: Capability, decision: Decision| capability == choice.capability && decision == choice.decision;
        if offers.iter().any(|offer| same_choice(offer.capability, offer.decision)) {
            return Err(PromptError::WithheldIsOffered { index });
        }
        if withheld.iter().take(index).any(|earlier| same_choice(earlier.capability, earlier.decision)) {
            return Err(PromptError::DuplicateWithheld { index });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
