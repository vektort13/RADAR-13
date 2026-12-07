//! The rule set and its evaluation: [`PolicyStore`].
//!
//! # State
//!
//! A store holds
//!
//! * `mode` — the [`Mode`]: what happens when no rule applies;
//! * `rules` — at most [`MAX_RULES`] rules ordered by id, with at most one
//!   rule per (subject, capability, owner): the owner of a rule of the
//!   machine scope is nobody, the owner of a rule of the user scope is its
//!   creator's SID (compared without regard to ASCII case);
//! * `next_id` — the id the next rule receives. Ids start at 1, grow by one
//!   and are never reused, not even after the rule is gone;
//! * `version` — starts at 1 and grows by exactly 1 in every call that
//!   changes the mode or the rules. A call that changes nothing (a refused
//!   call, `set_mode` to the current mode, `expire` with nothing to remove)
//!   leaves it alone. One call is one change set and one version step even
//!   when it emits two [`PolicyChange`]s (a replacement). A version is never
//!   reused within the life of a store; see *Limits* for restarts.
//!
//! Both counters are capped at [`MAX_COUNTER`] (2^53 - 1, the largest integer
//! the JavaScript front-end represents exactly). At the cap every mutation is
//! refused with [`PolicyError::CounterExhausted`]; nothing wraps around.
//!
//! # Terms
//!
//! [`term_has_ended`]`(term, now_utc_ms, boot)`:
//!
//! * `Term::Until { utc_ms }` has ended when `now_utc_ms >= utc_ms`;
//! * `Term::UntilReboot { boot: b }` has ended when `b != boot`;
//! * `Term::Forever` never ends.
//!
//! A rule whose term has not ended is *in force*. An ended rule never
//! matches, whether or not [`PolicyStore::expire`] has removed it yet.
//!
//! # Scopes
//!
//! Every rule has a [`RuleScope`] ([`scope_for`] its creator): a rule an
//! elevated administrator created is of the **machine** scope and applies to
//! the processes of every user; a rule any other client created is of the
//! **user** scope and applies only to processes that run as its creator
//! (`created_by.sid`). A machine rule decides first: a user rule applies
//! only where no machine rule matches (*Evaluation*, step 4), so a user can
//! neither escape nor change what an administrator decided for everybody,
//! and the network block list can be enforced exactly — a machine `Deny` by
//! a filter for every user, a user `Deny` by a filter for that account.
//!
//! # Evaluation
//!
//! [`PolicyStore::evaluate_for`]`(app, user, capability, now_utc_ms, boot,
//! enforcement)` reads the store and returns a [`Verdict`] for a process of
//! the program `app` that runs as the account `user` (a SID, `None` when it
//! is unknown); [`PolicyStore::evaluate`] is the same with `user = None`:
//!
//! 1. **Candidates** are the rules with `rule.capability == capability`,
//!    `rule.subject.app == app.key`, a `rule.subject.service` that is
//!    either unset or equal to `app.service`, and a scope that reaches
//!    `user`: every machine rule, and the user rules whose creator's SID
//!    equals `user` (without regard to ASCII case; none when `user` is
//!    `None`). A rule for another service of the same host process, or of
//!    another account, is about a different subject and plays no further
//!    part: it produces neither a match nor a reason.
//! 2. Candidates whose term has ended are set aside; remember *expired seen*.
//! 3. Each candidate in force is checked against the narrowing fields:
//!    * content — `subject.sha256` unset passes; set, it must equal
//!      `app.sha256` (hex digits compared without regard to ASCII case).
//!      When `app.sha256` is `None` the content could not be established and
//!      the check fails; remember *content unknown*. A different known hash
//!      fails; remember *content changed*;
//!    * signer — `subject.signer` unset passes; set, the identity must say
//!      `signature == SignatureState::Trusted` **and** carry `app.signer`
//!      with `trusted == true` and exactly this subject string. When
//!      `app.signature` is `SignatureState::Unknown` the signature could not
//!      be checked this time and the check fails, whatever `app.signer`
//!      carries; remember *signer unknown*. Anything else that is not a pass
//!      — `Unsigned`, `Untrusted`, another subject, or a checked identity
//!      whose two fields disagree (`Trusted` without a trusted signer, a
//!      trusted signer under `Unsigned` / `Untrusted`) — fails; remember
//!      *signer changed*.
//!
//!    A candidate that passes both is a **match**. A failed check never
//!    applies the rule, not even in part: a pinned rule is not weakened into
//!    an unpinned one. Both checks are made for every candidate in force, so
//!    one rule that fails both contributes both reasons.
//! 4. Among the matches the greatest `(scope, specificity, tie rank, id)`
//!    wins, compared left to right: the scope is 1 for a machine rule and 0
//!    for a user rule; `specificity` is the number of narrowing fields
//!    set in the rule (`sha256`, `signer`, `service`: 0..=3); the tie rank is
//!    `Deny` (2) > `Allow` (1) > `Ask` (0); the id decides last, so the newest
//!    rule wins. The verdict is `{ decision: rule.decision, rule: Some(id),
//!    reason: Rule, enforcement }`.
//! 5. Without a match the decision is the **mode default** and `rule` is
//!    `None`. The reason is the first that applies of `ContentUnknown`
//!    (*content unknown* remembered), `ContentChanged`, `SignerUnknown`,
//!    `SignerChanged`, `RuleExpired` (*expired seen*), `ModeDefault`
//!    (nothing remembered, in particular no candidate at all) — the order
//!    the model documents on `VerdictReason`. (*Content unknown* and
//!    *content changed* exclude each other: `app.sha256` is either `None` or
//!    not, for every candidate alike. The same holds for *signer unknown*
//!    and *signer changed*: `app.signature` is `Unknown` or not. Content is
//!    named before the signer because a content pin is the narrower
//!    statement about the file.)
//!
//! Mode default:
//!
//! * `Learning` → `Allow`. Nothing is blocked or asked while a baseline is
//!   collected. This is not a rule: it grants nothing that outlives the mode.
//! * `Ask` → `Ask`.
//! * `Strict` → `Deny` when `enforcement == PreventBefore`, otherwise `Ask`:
//!   what cannot be prevented cannot honestly be called denied.
//!
//! `enforcement` is copied into the verdict unchanged. A matching `Deny` rule
//! yields `decision: Deny` at any enforcement level; the consumer must read
//! `enforcement` before claiming that anything was blocked.
//!
//! Cost: one hash lookup by application plus a binary search per rule of that
//! application; rules of other applications are not visited.
//!
//! # Adding a rule
//!
//! [`PolicyStore::add_rule`]`(new, actor, now_utc_ms, boot, app_path_class)`
//! checks, in this order, and changes nothing unless all checks pass
//! ([`PolicyStore::check_add_rule`] runs the same checks without changing
//! anything):
//!
//! 1. **Text fields** ([`validate_subject`], note, actor SID, boot id of the
//!    term): no control characters; `subject.app` 1..=[`MAX_APP_KEY_BYTES`]
//!    bytes; `subject.sha256` exactly 64 lower-case hex digits;
//!    `subject.signer` 1..=[`MAX_SIGNER_BYTES`]; `subject.service`
//!    1..=[`MAX_SERVICE_BYTES`]; `note` 0..=[`MAX_NOTE_BYTES`]; `actor.sid`
//!    1..=[`MAX_SID_BYTES`]; boot id 1..=[`MAX_BOOT_ID_BYTES`].
//!    → [`PolicyError::InvalidField`].
//! 2. **Term**: `Until { utc_ms }` needs `utc_ms > now_utc_ms`
//!    (→ [`PolicyError::TermNotInFuture`]); `UntilReboot { boot: b }` needs
//!    `b == boot` (→ [`PolicyError::TermForAnotherBoot`]). `Decision::Ask`
//!    rules are accepted: they pin "always ask".
//! 3. **Permanent trust in strict mode**: in `Mode::Strict`, a rule with
//!    `Decision::Allow` and `Term::Forever` for a program whose
//!    `app_path_class` is user-writable is refused
//!    (→ [`PolicyError::PermanentTrustOnWritablePath`]), with or without a
//!    content pin.
//! 4. **Decided for every user**: a rule of the user scope (the actor is
//!    not elevated) is refused when a machine rule in force for the same
//!    application and capability, whose subject is identical to or broader
//!    than the new subject, has another decision: that rule decides every
//!    process the new one would cover, so the new one would never apply
//!    (→ [`PolicyError::DecidedForEveryUser`], which a client receives as
//!    `ElevationRequired`). The same decision is accepted.
//! 5. **Capacity**: with [`MAX_RULES`] rules stored and no rule to replace
//!    → [`PolicyError::TooManyRules`]. Ended rules count until `expire`
//!    removes them.
//! 6. **Counters** → [`PolicyError::CounterExhausted`].
//!
//! Then, as one change set:
//!
//! 7. A stored rule with an identical subject (all four fields), the same
//!    capability and the same owner (see *State*) is removed. The change
//!    emitted for it is `RuleRevoked { id, by: actor }` when it was in
//!    force, `RuleExpired { id }` when its term had already ended. A rule of
//!    another owner is never replaced.
//! 8. The new rule gets `id = next_id`, `created_utc_ms = now_utc_ms`,
//!    `created_by = actor`, `scope = `[`scope_for`]`(actor)`; `next_id` and
//!    `version` grow by 1; `RuleAdded { rule }` is emitted last.
//!
//! # Other mutations
//!
//! * [`PolicyStore::revoke`]`(id, actor)` removes the rule (in force or not)
//!   and emits `RuleRevoked`; an unknown id is [`PolicyError::UnknownRule`].
//! * [`PolicyStore::set_mode`]`(mode, actor)` emits `ModeChanged`, or nothing
//!   when the mode is already `mode`.
//! * [`PolicyStore::expire`]`(now_utc_ms, boot)` removes every rule whose term
//!   has ended and emits one `RuleExpired` per rule in ascending id order.
//!
//! # Snapshot
//!
//! [`PolicyStore::snapshot`] copies the state into a [`PolicySnapshot`]
//! (`schema`, `version`, `mode`, `next_id`, `rules`);
//! [`PolicySnapshot::to_json`] / [`PolicySnapshot::from_json`] convert it to
//! and from JSON; [`PolicyStore::restore`] rebuilds a store. Reading fails
//! closed: [`PolicySnapshot::validate`] accepts a snapshot only if
//!
//! 1. `schema == `[`SNAPSHOT_SCHEMA`];
//! 2. `1 <= version <= `[`MAX_COUNTER`] and `1 <= next_id <= MAX_COUNTER`;
//! 3. `version >= next_id` (every rule ever added moved both by one);
//! 4. there are at most [`MAX_RULES`] rules;
//! 5. rule ids are `>= 1`, strictly ascending (hence unique) and all below
//!    `next_id`;
//! 6. every rule passes the text-field checks of *Adding a rule*, step 1;
//! 7. no two rules share subject, capability and owner (see *State*).
//!
//! and `from_json` additionally refuses input longer than
//! [`MAX_SNAPSHOT_BYTES`], anything that is not exactly one JSON document of
//! the expected shape, and unknown top-level fields. There is no partial
//! result: a snapshot is accepted whole or not at all. Rules whose term has
//! ended are accepted (the next `expire` removes them).
//!
//! # Limits
//!
//! * **Wall clock.** `Term::Until` is judged against the `now_utc_ms` the
//!   caller supplies. If the clock is set back before `expire` removed an
//!   ended rule, that rule is in force again.
//! * **Version across restarts.** A restored store continues from the
//!   snapshot's version. Versions stay unique across restarts only if the
//!   caller persists a snapshot after every change before acknowledging it.
//! * **Strict mode is not retroactive.** `set_mode(Strict)` does not revisit
//!   rules added earlier, and a restored snapshot is not re-checked against
//!   step 3: a rule does not record the path class of its program.
//! * **"Permanent" means `Term::Forever`.** A far-future `Until` is not
//!   refused by step 3; the caller decides which terms it offers.
//! * **`RuleExpired` is transient.** The reason is reported only while the
//!   ended rule is still stored; after `expire` the verdict falls back to
//!   `ModeDefault`.
//! * **What `ContentUnknown` does not prove.** It says the caller passed no
//!   hash, not why: the file may be gone, locked, too large, or replaced.
//! * **What `SignerUnknown` does not prove.** It says the identity the
//!   caller passed carries `SignatureState::Unknown` (not checked yet, or the
//!   check itself failed), not that the file is unsigned or that its signer
//!   changed. A signature check that is still running when the verdict is
//!   asked for gives this reason, not the rule; the caller decides whether
//!   to evaluate again once the check is done.
//! * **Exact strings.** Signer subjects and service names are compared
//!   byte for byte; the caller must supply one canonical spelling.
//! * **A user rule follows the account, not the person.** It applies to
//!   every process of the creator's SID, in every session, and to nothing
//!   that runs as another account (a service running as `SYSTEM`, a program
//!   started with "run as"). A process whose account the caller does not
//!   know is judged by the machine rules alone.
//! * **Older builds.** A build before model v5 does not know `Rule.scope`
//!   and reads a rule of the user scope as a rule for every user.
//! * **Nested unknown JSON fields** inside a rule: the model refuses them in
//!   `subject` and `term` (model v3, `deny_unknown_fields`), so a snapshot
//!   whose rule carries one is refused as a whole with
//!   [`SnapshotError::Json`]. At the level of the rule object itself and in
//!   `created_by` they are ignored (those model types do not refuse them).
//!   The top level of a snapshot rejects them.

use std::collections::{HashMap, HashSet};
use std::fmt;

use r13_model::{
    Actor, AppIdentity, AppKey, BootId, Capability, Decision, Enforcement, IpcErrorCode, Mode, PathClass, PolicyChange,
    Rule, RuleId, RuleScope, SignatureState, SubjectMatch, Term, Verdict, VerdictReason,
};
use serde::{Deserialize, Serialize};

use crate::authz::{PolicyAction, strictness};
use crate::bounded_text;

/// Largest number of rules a store holds. Rules whose term has ended count
/// until [`PolicyStore::expire`] removes them.
pub const MAX_RULES: usize = 10_000;

/// Largest value of the policy version and of `next_id`: 2^53 - 1, the
/// largest integer a JavaScript number represents exactly. It is the model's
/// [`r13_model::wire::MAX_SAFE_JSON_INT`], named here because the store is
/// where it is enforced.
pub const MAX_COUNTER: u64 = r13_model::wire::MAX_SAFE_JSON_INT;

/// Largest accepted `SubjectMatch::app`, in UTF-8 bytes. Covers every path of
/// `MAX_PATH` (260) characters in any script; a program at a longer path
/// cannot have a rule and falls under the mode default.
pub const MAX_APP_KEY_BYTES: usize = 1024;

/// Exact length of `SubjectMatch::sha256`: lower-case hex digits.
pub const SHA256_HEX_CHARS: usize = 64;

/// Largest accepted `SubjectMatch::signer`, in UTF-8 bytes.
pub const MAX_SIGNER_BYTES: usize = 256;

/// Largest accepted `SubjectMatch::service`, in UTF-8 bytes.
pub const MAX_SERVICE_BYTES: usize = 256;

/// Largest accepted `Rule::note`, in UTF-8 bytes.
pub const MAX_NOTE_BYTES: usize = 256;

/// Largest accepted `Actor::sid`, in UTF-8 bytes.
pub const MAX_SID_BYTES: usize = 256;

/// Largest accepted boot id inside `Term::UntilReboot`, in UTF-8 bytes.
pub const MAX_BOOT_ID_BYTES: usize = 128;

/// Value of [`PolicySnapshot::schema`] written and accepted by this version.
pub const SNAPSHOT_SCHEMA: u32 = 1;

/// Upper bound of the JSON text of one rule that passes the field checks
/// (strings at their caps with every character needing a JSON escape).
/// Verified by a unit test.
pub const MAX_RULE_JSON_BYTES: usize = 5 * 1024;

/// Largest snapshot JSON text [`PolicySnapshot::from_json`] reads and
/// [`PolicySnapshot::to_json`] writes: 64 MiB. A full store with every rule
/// at its worst-case size fits (checked at compile time), so a store that
/// exists can always be saved and read back.
pub const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

const _: () = assert!(MAX_RULES * (MAX_RULE_JSON_BYTES + 1) + 1024 <= MAX_SNAPSHOT_BYTES);

/// A text field of a rule, named in [`PolicyError::InvalidField`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleField {
    /// `SubjectMatch::app`.
    App,
    /// `SubjectMatch::sha256`.
    Sha256,
    /// `SubjectMatch::signer`.
    Signer,
    /// `SubjectMatch::service`.
    Service,
    /// `Rule::note`.
    Note,
    /// `Actor::sid` of the rule's creator.
    ActorSid,
    /// The boot id inside `Term::UntilReboot`.
    TermBoot,
}

impl fmt::Display for RuleField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RuleField::App => "subject.app",
            RuleField::Sha256 => "subject.sha256",
            RuleField::Signer => "subject.signer",
            RuleField::Service => "subject.service",
            RuleField::Note => "note",
            RuleField::ActorSid => "actor.sid",
            RuleField::TermBoot => "term.boot",
        })
    }
}

/// What is wrong with a text field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FieldProblem {
    /// The field is present but empty.
    Empty,
    /// The field is longer than its cap.
    TooLong {
        /// The cap, in UTF-8 bytes.
        max_bytes: usize,
    },
    /// The field contains a control character (Unicode category `Cc`).
    ControlCharacter,
    /// The field is not exactly 64 lower-case hex digits.
    NotSha256Hex,
}

impl fmt::Display for FieldProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FieldProblem::Empty => f.write_str("is empty"),
            FieldProblem::TooLong { max_bytes } => write!(f, "is longer than {max_bytes} bytes"),
            FieldProblem::ControlCharacter => f.write_str("contains a control character"),
            FieldProblem::NotSha256Hex => f.write_str("is not 64 lower-case hex digits"),
        }
    }
}

/// Why a store operation was refused. A refused operation changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// A text field is empty, too long or malformed.
    InvalidField {
        /// Which field.
        field: RuleField,
        /// What is wrong with it.
        problem: FieldProblem,
    },
    /// `Term::Until` does not lie in the future.
    TermNotInFuture {
        /// The end of the term that was asked for.
        until_utc_ms: i64,
        /// The current time the caller supplied.
        now_utc_ms: i64,
    },
    /// `Term::UntilReboot` names a boot other than the current one; such a
    /// rule would be dead on arrival.
    TermForAnotherBoot,
    /// Strict mode: `Allow` + `Forever` for a program in a user-writable
    /// location.
    PermanentTrustOnWritablePath,
    /// The store already holds the maximum number of rules.
    TooManyRules {
        /// The cap ([`MAX_RULES`]).
        limit: usize,
    },
    /// No rule has this id.
    UnknownRule {
        /// The id that was asked for.
        id: RuleId,
    },
    /// The version or the rule id counter reached [`MAX_COUNTER`].
    CounterExhausted,
    /// A rule of the user scope that could never apply: a rule of the
    /// machine scope in force decides everything it covers, differently
    /// (*Adding a rule*, step 4). Only an administrator can change that.
    DecidedForEveryUser {
        /// The machine-wide rule that decides it.
        id: RuleId,
    },
}

impl PolicyError {
    /// The IPC error code a client should receive for this refusal:
    ///
    /// | Error | Code | Why |
    /// |---|---|---|
    /// | `UnknownRule` | `UnknownReference` | the id names nothing |
    /// | `PermanentTrustOnWritablePath` | `PolicyRefused` | the policy refuses the rule itself |
    /// | `TermNotInFuture`, `TermForAnotherBoot` | `PolicyRefused` | the term is one the policy cannot store: it would be dead on arrival |
    /// | `TooManyRules` | `StoreFull` | the store is at [`MAX_RULES`]; removing rules helps |
    /// | `InvalidField` | `NotOffered` | a malformed subject, note or term can never be among the offers |
    /// | `CounterExhausted` | `Internal` | nothing the client can do helps |
    /// | `DecidedForEveryUser` | `ElevationRequired` | a rule for every user decides it; an elevated administrator can change that |
    pub const fn ipc_code(&self) -> IpcErrorCode {
        match self {
            PolicyError::UnknownRule { .. } => IpcErrorCode::UnknownReference,
            PolicyError::PermanentTrustOnWritablePath
            | PolicyError::TermNotInFuture { .. }
            | PolicyError::TermForAnotherBoot => IpcErrorCode::PolicyRefused,
            PolicyError::TooManyRules { .. } => IpcErrorCode::StoreFull,
            PolicyError::InvalidField { .. } => IpcErrorCode::NotOffered,
            PolicyError::CounterExhausted => IpcErrorCode::Internal,
            PolicyError::DecidedForEveryUser { .. } => IpcErrorCode::ElevationRequired,
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::InvalidField { field, problem } => write!(f, "rule field {field} {problem}"),
            PolicyError::TermNotInFuture { until_utc_ms, now_utc_ms } => {
                write!(f, "rule term ends at {until_utc_ms} ms, which is not after the current time {now_utc_ms} ms")
            }
            PolicyError::TermForAnotherBoot => f.write_str("rule term is bound to a boot other than the current one"),
            PolicyError::PermanentTrustOnWritablePath => {
                f.write_str("strict mode does not grant permanent trust to a program in a user-writable location")
            }
            PolicyError::TooManyRules { limit } => write!(f, "the rule limit of {limit} is reached"),
            PolicyError::UnknownRule { id } => write!(f, "no rule with id {}", id.0),
            PolicyError::CounterExhausted => f.write_str("the policy version or rule id counter is exhausted"),
            PolicyError::DecidedForEveryUser { id } => {
                write!(f, "rule {} for every user decides this; a rule for one account would never apply", id.0)
            }
        }
    }
}

impl std::error::Error for PolicyError {}

/// Why a snapshot was refused. Nothing of a refused snapshot is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// The JSON text is longer than [`MAX_SNAPSHOT_BYTES`].
    TooLarge {
        /// Length of the text.
        bytes: usize,
        /// The cap.
        limit: usize,
    },
    /// The text is not one JSON document of the expected shape.
    Json {
        /// 1-based line of the problem (0 when unknown).
        line: usize,
        /// 1-based column of the problem (0 when unknown).
        column: usize,
        /// Parser message, cut to 160 characters; it can quote the input.
        reason: String,
    },
    /// `schema` is not [`SNAPSHOT_SCHEMA`].
    UnsupportedSchema {
        /// The value found.
        found: u32,
    },
    /// `version` is 0 or above [`MAX_COUNTER`].
    VersionOutOfRange {
        /// The value found.
        version: u64,
    },
    /// `next_id` is 0 or above [`MAX_COUNTER`].
    NextIdOutOfRange {
        /// The value found.
        next_id: u64,
    },
    /// `version` is below `next_id`, which no sequence of changes produces.
    VersionBehindNextId {
        /// The version found.
        version: u64,
        /// The next id found.
        next_id: u64,
    },
    /// More than [`MAX_RULES`] rules.
    TooManyRules {
        /// Number of rules found.
        count: usize,
        /// The cap.
        limit: usize,
    },
    /// Rule ids are not strictly ascending from at least 1 (this includes a
    /// repeated id and id 0).
    RuleIdsNotAscending {
        /// Position (0-based) of the first offending rule.
        index: usize,
    },
    /// A rule id is not below `next_id`.
    RuleIdNotBelowNextId {
        /// The offending id.
        id: RuleId,
        /// The `next_id` of the snapshot.
        next_id: u64,
    },
    /// Two rules have the same subject, capability and owner (*Snapshot*,
    /// invariant 7).
    DuplicateSubject {
        /// Id of the second such rule.
        id: RuleId,
    },
    /// A rule fails the text-field checks.
    InvalidRule {
        /// Id of the rule.
        id: RuleId,
        /// The failed check.
        error: PolicyError,
    },
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotError::TooLarge { bytes, limit } => {
                write!(f, "policy snapshot of {bytes} bytes exceeds the limit of {limit} bytes")
            }
            SnapshotError::Json { line, column, reason } => {
                write!(f, "policy snapshot is not valid (line {line}, column {column}): {reason}")
            }
            SnapshotError::UnsupportedSchema { found } => {
                write!(f, "policy snapshot schema {found} is not supported (expected {SNAPSHOT_SCHEMA})")
            }
            SnapshotError::VersionOutOfRange { version } => {
                write!(f, "policy snapshot version {version} is outside 1..={MAX_COUNTER}")
            }
            SnapshotError::NextIdOutOfRange { next_id } => {
                write!(f, "policy snapshot next_id {next_id} is outside 1..={MAX_COUNTER}")
            }
            SnapshotError::VersionBehindNextId { version, next_id } => {
                write!(f, "policy snapshot version {version} is below next_id {next_id}")
            }
            SnapshotError::TooManyRules { count, limit } => {
                write!(f, "policy snapshot holds {count} rules, the limit is {limit}")
            }
            SnapshotError::RuleIdsNotAscending { index } => {
                write!(f, "policy snapshot rule at position {index} breaks the ascending id order")
            }
            SnapshotError::RuleIdNotBelowNextId { id, next_id } => {
                write!(f, "policy snapshot rule id {} is not below next_id {next_id}", id.0)
            }
            SnapshotError::DuplicateSubject { id } => {
                write!(f, "policy snapshot rule {} repeats the subject, capability and owner of an earlier rule", id.0)
            }
            SnapshotError::InvalidRule { id, error } => {
                write!(f, "policy snapshot rule {} is invalid: {error}", id.0)
            }
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SnapshotError::InvalidRule { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Everything the caller chooses about a rule to be added. The id, the
/// creation time and the creator are set by [`PolicyStore::add_rule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRule {
    /// Who the rule applies to.
    pub subject: SubjectMatch,
    /// The one capability the rule is about.
    pub capability: Capability,
    /// What the rule says. `Ask` pins "always ask".
    pub decision: Decision,
    /// How long the rule is in force.
    pub term: Term,
    /// Journal sequence number of the event the rule was created from.
    pub origin_seq: Option<u64>,
    /// Free single-line text shown with the rule (at most
    /// [`MAX_NOTE_BYTES`] bytes, no control characters).
    pub note: Option<String>,
}

/// The first reason a subject does not apply to an application identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SubjectMismatch {
    /// `subject.app` is not the application's key.
    App,
    /// `subject.service` is set and is not the application's service.
    Service,
    /// `subject.sha256` is set and is not the application's content hash
    /// (or the hash is unknown).
    Content,
    /// `subject.signer` is set and the application has no trusted signature
    /// with that subject (or its signature could not be checked).
    Signer,
}

impl fmt::Display for SubjectMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SubjectMismatch::App => "application path",
            SubjectMismatch::Service => "service",
            SubjectMismatch::Content => "content hash",
            SubjectMismatch::Signer => "signer",
        })
    }
}

/// Whether a term has ended: `Until { utc_ms }` when `now_utc_ms >= utc_ms`,
/// `UntilReboot { boot: b }` when `b != boot`, `Forever` never.
///
/// The answer is only as good as the clock and boot id the caller supplies.
pub fn term_has_ended(term: &Term, now_utc_ms: i64, boot: &BootId) -> bool {
    match term {
        Term::Until { utc_ms } => now_utc_ms >= *utc_ms,
        Term::UntilReboot { boot: bound } => bound != boot,
        Term::Forever => false,
    }
}

/// Checks whether a rule with this subject would apply to `app`, using the
/// same comparisons as [`PolicyStore::evaluate`]: the application key, then
/// the service, the content hash and the signer (each only when set in the
/// subject). Returns the first difference found in that order.
///
/// Terms and capabilities are not part of this check.
pub fn match_subject(subject: &SubjectMatch, app: &AppIdentity) -> Result<(), SubjectMismatch> {
    if subject.app != app.key {
        Err(SubjectMismatch::App)
    } else if !service_matches(subject, app) {
        Err(SubjectMismatch::Service)
    } else if !content_matches(subject, app) {
        Err(SubjectMismatch::Content)
    } else if !signer_matches(subject, app) {
        Err(SubjectMismatch::Signer)
    } else {
        Ok(())
    }
}

/// Checks the text fields of a subject (see *Adding a rule*, step 1, in the
/// [module documentation](self)). Passing this check is necessary, not
/// sufficient, for [`PolicyStore::add_rule`] to accept the subject.
pub fn validate_subject(subject: &SubjectMatch) -> Result<(), PolicyError> {
    check_text(RuleField::App, &subject.app.0, MAX_APP_KEY_BYTES, false)?;
    if let Some(sha256) = &subject.sha256 {
        let is_hex = sha256.len() == SHA256_HEX_CHARS && sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !is_hex {
            return Err(PolicyError::InvalidField { field: RuleField::Sha256, problem: FieldProblem::NotSha256Hex });
        }
    }
    if let Some(signer) = &subject.signer {
        check_text(RuleField::Signer, signer, MAX_SIGNER_BYTES, false)?;
    }
    if let Some(service) = &subject.service {
        check_text(RuleField::Service, service, MAX_SERVICE_BYTES, false)?;
    }
    Ok(())
}

/// Checks the text inside a term: the boot id of `UntilReboot`. Whether the
/// term lies in the future is a separate, time-dependent check.
pub(crate) fn validate_term_text(term: &Term) -> Result<(), PolicyError> {
    match term {
        Term::UntilReboot { boot } => check_text(RuleField::TermBoot, &boot.0, MAX_BOOT_ID_BYTES, false),
        Term::Until { .. } | Term::Forever => Ok(()),
    }
}

/// The scope of the rules `actor` creates (module documentation, *Scopes*):
/// [`RuleScope::Machine`] for an elevated administrator,
/// [`RuleScope::User`] for every other client.
pub const fn scope_for(actor: &Actor) -> RuleScope {
    if actor.elevated { RuleScope::Machine } else { RuleScope::User }
}

/// Whether a rule takes part in an evaluation for a process that runs as
/// `user` (*Evaluation*, step 1): every machine rule, and a user rule of
/// exactly that account.
pub fn reaches(rule: &Rule, user: Option<&str>) -> bool {
    match rule.scope {
        RuleScope::Machine => true,
        RuleScope::User => user.is_some_and(|sid| rule.created_by.sid.eq_ignore_ascii_case(sid)),
    }
}

/// Whether `rule` has the owner a rule of `scope` created by `sid` would
/// have (module documentation, *State*).
fn same_owner(rule: &Rule, scope: RuleScope, sid: &str) -> bool {
    rule.scope == scope && (scope == RuleScope::Machine || rule.created_by.sid.eq_ignore_ascii_case(sid))
}

/// The owner of a rule as a comparable value: `None` for a machine rule,
/// the creator's SID in upper case for a user rule.
fn owner_key(rule: &Rule) -> Option<String> {
    (rule.scope == RuleScope::User).then(|| rule.created_by.sid.to_ascii_uppercase())
}

/// The id of the rule a successful [`PolicyStore::add_rule`] created: the
/// rule of the `RuleAdded` change in `changes`, if there is one.
pub fn added_rule_id(changes: &[PolicyChange]) -> Option<RuleId> {
    changes.iter().rev().find_map(|change| match change {
        PolicyChange::RuleAdded { rule } => Some(rule.id),
        _ => None,
    })
}

fn check_text(field: RuleField, text: &str, max_bytes: usize, may_be_empty: bool) -> Result<(), PolicyError> {
    let problem = if text.is_empty() && !may_be_empty {
        FieldProblem::Empty
    } else if text.len() > max_bytes {
        FieldProblem::TooLong { max_bytes }
    } else if text.chars().any(char::is_control) {
        FieldProblem::ControlCharacter
    } else {
        return Ok(());
    };
    Err(PolicyError::InvalidField { field, problem })
}

fn check_note(note: Option<&str>) -> Result<(), PolicyError> {
    note.map_or(Ok(()), |text| check_text(RuleField::Note, text, MAX_NOTE_BYTES, true))
}

fn check_actor(actor: &Actor) -> Result<(), PolicyError> {
    check_text(RuleField::ActorSid, &actor.sid, MAX_SID_BYTES, false)
}

/// The text-field checks of a rule as it is stored (no time, no mode).
fn check_stored_rule(rule: &Rule) -> Result<(), PolicyError> {
    validate_subject(&rule.subject)?;
    validate_term_text(&rule.term)?;
    check_note(rule.note.as_deref())?;
    check_actor(&rule.created_by)
}

fn service_matches(subject: &SubjectMatch, app: &AppIdentity) -> bool {
    subject.service.as_deref().is_none_or(|wanted| app.service.as_deref() == Some(wanted))
}

/// Outcome of the content check of *Evaluation*, step 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentCheck {
    /// No pin, or the pinned hash equals the known hash.
    Passes,
    /// Pinned, and the identity carries no hash.
    Unknown,
    /// Pinned, and the identity carries a different hash.
    Changed,
}

fn content_check(subject: &SubjectMatch, app: &AppIdentity) -> ContentCheck {
    match (subject.sha256.as_deref(), app.sha256.as_deref()) {
        (None, _) => ContentCheck::Passes,
        (Some(_), None) => ContentCheck::Unknown,
        (Some(wanted), Some(actual)) if actual.eq_ignore_ascii_case(wanted) => ContentCheck::Passes,
        (Some(_), Some(_)) => ContentCheck::Changed,
    }
}

fn content_matches(subject: &SubjectMatch, app: &AppIdentity) -> bool {
    content_check(subject, app) == ContentCheck::Passes
}

/// Outcome of the signer check of *Evaluation*, step 3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignerCheck {
    /// No pin, or a trusted signature with exactly the pinned subject.
    Passes,
    /// Pinned, and the signature could not be checked
    /// (`SignatureState::Unknown`).
    Unknown,
    /// Pinned, and the checked identity is not a trusted signature with the
    /// pinned subject (including an identity whose two fields disagree).
    Changed,
}

/// The signer check of *Evaluation*, step 3: both the state and the signer
/// must say "trusted", so an identity whose two fields disagree fails. An
/// unchecked state is `Unknown` whatever the signer field carries.
fn signer_check(subject: &SubjectMatch, app: &AppIdentity) -> SignerCheck {
    let Some(wanted) = subject.signer.as_deref() else {
        return SignerCheck::Passes;
    };
    if app.signature == SignatureState::Unknown {
        return SignerCheck::Unknown;
    }
    let trusted_match = app.signature == SignatureState::Trusted
        && app.signer.as_ref().is_some_and(|signer| signer.trusted && signer.subject == wanted);
    if trusted_match { SignerCheck::Passes } else { SignerCheck::Changed }
}

fn signer_matches(subject: &SubjectMatch, app: &AppIdentity) -> bool {
    signer_check(subject, app) == SignerCheck::Passes
}

/// Number of narrowing fields set in a subject: 0..=3.
fn specificity(subject: &SubjectMatch) -> u8 {
    u8::from(subject.sha256.is_some()) + u8::from(subject.signer.is_some()) + u8::from(subject.service.is_some())
}

/// The order in which a matching rule decides (*Evaluation*, step 4): a
/// machine rule before a user rule, then the more specific subject, then
/// [`tie_rank`], then the newer id. The greatest key decides.
type EvaluationKey = (bool, u8, u8, u64);

/// Tie-break order of evaluation among equally specific matches:
/// `Deny` beats `Allow` beats `Ask`.
const fn tie_rank(decision: Decision) -> u8 {
    match decision {
        Decision::Ask => 0,
        Decision::Allow => 1,
        Decision::Deny => 2,
    }
}

/// Whether `existing` covers every identity `new` covers: each narrowing
/// field of `existing` is unset or equal to the one of `new`.
fn is_equal_or_broader(existing: &SubjectMatch, new: &SubjectMatch) -> bool {
    existing.app == new.app
        && (existing.sha256.is_none() || existing.sha256 == new.sha256)
        && (existing.signer.is_none() || existing.signer == new.signer)
        && (existing.service.is_none() || existing.service == new.service)
}

const fn mode_default(mode: Mode, enforcement: Enforcement) -> Decision {
    match mode {
        Mode::Learning => Decision::Allow,
        Mode::Ask => Decision::Ask,
        Mode::Strict => {
            if matches!(enforcement, Enforcement::PreventBefore) {
                Decision::Deny
            } else {
                Decision::Ask
            }
        }
    }
}

fn index_rules(rules: &[Rule]) -> HashMap<AppKey, Vec<RuleId>> {
    let mut by_app: HashMap<AppKey, Vec<RuleId>> = HashMap::new();
    for rule in rules {
        by_app.entry(rule.subject.app.clone()).or_default().push(rule.id);
    }
    by_app
}

/// The persistent form of a [`PolicyStore`]. The fields are public so the
/// snapshot can be inspected; a snapshot is only *used* after
/// [`PolicySnapshot::validate`] accepted it (both [`PolicySnapshot::from_json`]
/// and [`PolicyStore::restore`] call it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    /// Format marker: [`SNAPSHOT_SCHEMA`].
    pub schema: u32,
    /// Policy version at the time of the snapshot.
    pub version: u64,
    /// Mode at the time of the snapshot.
    pub mode: Mode,
    /// Id the next rule will receive.
    pub next_id: u64,
    /// All stored rules in ascending id order.
    pub rules: Vec<Rule>,
}

impl PolicySnapshot {
    /// Checks the invariants listed under *Snapshot* in the
    /// [module documentation](self) and reports the first one that fails.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        if self.schema != SNAPSHOT_SCHEMA {
            return Err(SnapshotError::UnsupportedSchema { found: self.schema });
        }
        if self.version == 0 || self.version > MAX_COUNTER {
            return Err(SnapshotError::VersionOutOfRange { version: self.version });
        }
        if self.next_id == 0 || self.next_id > MAX_COUNTER {
            return Err(SnapshotError::NextIdOutOfRange { next_id: self.next_id });
        }
        if self.version < self.next_id {
            return Err(SnapshotError::VersionBehindNextId { version: self.version, next_id: self.next_id });
        }
        if self.rules.len() > MAX_RULES {
            return Err(SnapshotError::TooManyRules { count: self.rules.len(), limit: MAX_RULES });
        }
        let mut seen: HashSet<(&SubjectMatch, Capability, Option<String>)> = HashSet::with_capacity(self.rules.len());
        let mut previous = 0_u64;
        for (index, rule) in self.rules.iter().enumerate() {
            let id = rule.id;
            if id.0 <= previous {
                return Err(SnapshotError::RuleIdsNotAscending { index });
            }
            previous = id.0;
            if id.0 >= self.next_id {
                return Err(SnapshotError::RuleIdNotBelowNextId { id, next_id: self.next_id });
            }
            check_stored_rule(rule).map_err(|error| SnapshotError::InvalidRule { id, error })?;
            if !seen.insert((&rule.subject, rule.capability, owner_key(rule))) {
                return Err(SnapshotError::DuplicateSubject { id });
            }
        }
        Ok(())
    }

    /// Serialises the snapshot as one JSON document.
    ///
    /// The snapshot is validated first, so text this function returns is
    /// always accepted by [`PolicySnapshot::from_json`] of the same schema.
    pub fn to_json(&self) -> Result<String, SnapshotError> {
        self.validate()?;
        let json = serde_json::to_string(self).map_err(|error| json_error(&error))?;
        if json.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::TooLarge { bytes: json.len(), limit: MAX_SNAPSHOT_BYTES });
        }
        Ok(json)
    }

    /// Parses and validates a snapshot. Fails closed: over-long input, text
    /// that is not exactly one JSON document of the expected shape (trailing
    /// data, unknown top-level fields, unknown enum values, values nested
    /// deeper than the parser's limit of 127 levels) and every violated
    /// invariant of
    /// [`PolicySnapshot::validate`] are errors, and no partial snapshot is
    /// ever returned.
    ///
    /// Memory use while parsing is proportional to the input, which is capped
    /// at [`MAX_SNAPSHOT_BYTES`]; the rule count is checked after parsing.
    pub fn from_json(json: &str) -> Result<Self, SnapshotError> {
        if json.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::TooLarge { bytes: json.len(), limit: MAX_SNAPSHOT_BYTES });
        }
        let snapshot: PolicySnapshot = serde_json::from_str(json).map_err(|error| json_error(&error))?;
        snapshot.validate()?;
        Ok(snapshot)
    }
}

fn json_error(error: &serde_json::Error) -> SnapshotError {
    SnapshotError::Json { line: error.line(), column: error.column(), reason: bounded_text(&error.to_string()) }
}

/// The rule set: mode, rules, rule id counter and policy version.
///
/// All behaviour is specified in the [module documentation](self). The store
/// is plain data: it does no I/O, reads no clock and is not synchronised —
/// the owner serialises access and persists [`PolicyStore::snapshot`].
#[derive(Clone, Debug)]
pub struct PolicyStore {
    mode: Mode,
    /// Ascending by id.
    rules: Vec<Rule>,
    /// Ids of the rules of each application, ascending. Derived from `rules`.
    by_app: HashMap<AppKey, Vec<RuleId>>,
    next_id: u64,
    version: u64,
}

impl PolicyStore {
    /// An empty store in the given mode, at version 1, whose first rule will
    /// get id 1.
    pub fn new(mode: Mode) -> Self {
        Self { mode, rules: Vec::new(), by_app: HashMap::new(), next_id: 1, version: 1 }
    }

    /// The current mode.
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// The current policy version (see *State* in the
    /// [module documentation](self)).
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// All stored rules in ascending id order, including rules whose term has
    /// ended and which [`PolicyStore::expire`] has not removed yet.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The stored rule with this id, if any.
    pub fn rule(&self, id: RuleId) -> Option<&Rule> {
        let position = self.rules.binary_search_by_key(&id, |rule| rule.id).ok()?;
        self.rules.get(position)
    }

    /// Number of stored rules (at most [`MAX_RULES`]).
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether no rule is stored.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Evaluates the policy for one application and one capability for a
    /// process whose account is not known: only the rules of the machine
    /// scope take part. The same as [`PolicyStore::evaluate_for`] with
    /// `user = None`.
    pub fn evaluate(
        &self,
        app: &AppIdentity,
        capability: Capability,
        now_utc_ms: i64,
        boot: &BootId,
        enforcement: Enforcement,
    ) -> Verdict {
        self.evaluate_for(app, None, capability, now_utc_ms, boot, enforcement)
    }

    /// Evaluates the policy for one application and one capability, for a
    /// process that runs as the account `user` (its SID; `None` when it is
    /// unknown). The algorithm is *Evaluation* in the
    /// [module documentation](self).
    ///
    /// Guaranteed: the store is not changed; the same arguments on the same
    /// store give the same verdict; `verdict.enforcement == enforcement`;
    /// `verdict.rule` is `Some` exactly when `verdict.reason` is `Rule`; a
    /// matching machine rule decides before any user rule. Not guaranteed:
    /// that the verdict is or can be enforced — that is what `enforcement`
    /// says — nor that `app` describes the code that actually runs, nor that
    /// `user` is the process's account (both come from the caller).
    pub fn evaluate_for(
        &self,
        app: &AppIdentity,
        user: Option<&str>,
        capability: Capability,
        now_utc_ms: i64,
        boot: &BootId,
        enforcement: Enforcement,
    ) -> Verdict {
        let mut best: Option<(EvaluationKey, &Rule)> = None;
        let mut expired_seen = false;
        let mut content_unknown = false;
        let mut content_changed = false;
        let mut signer_unknown = false;
        let mut signer_changed = false;

        for rule in self.rules_of(&app.key) {
            if rule.capability != capability || !service_matches(&rule.subject, app) || !reaches(rule, user) {
                continue;
            }
            if term_has_ended(&rule.term, now_utc_ms, boot) {
                expired_seen = true;
                continue;
            }
            let content = content_check(&rule.subject, app);
            let signer = signer_check(&rule.subject, app);
            content_unknown |= content == ContentCheck::Unknown;
            content_changed |= content == ContentCheck::Changed;
            signer_unknown |= signer == SignerCheck::Unknown;
            signer_changed |= signer == SignerCheck::Changed;
            if content != ContentCheck::Passes || signer != SignerCheck::Passes {
                continue;
            }
            let key = (rule.scope.is_machine(), specificity(&rule.subject), tie_rank(rule.decision), rule.id.0);
            if best.is_none_or(|(best_key, _)| key > best_key) {
                best = Some((key, rule));
            }
        }

        if let Some((_, rule)) = best {
            return Verdict {
                decision: rule.decision,
                rule: Some(rule.id),
                reason: VerdictReason::Rule,
                enforcement,
                not_asked: None,
            };
        }
        let reason = if content_unknown {
            VerdictReason::ContentUnknown
        } else if content_changed {
            VerdictReason::ContentChanged
        } else if signer_unknown {
            VerdictReason::SignerUnknown
        } else if signer_changed {
            VerdictReason::SignerChanged
        } else if expired_seen {
            VerdictReason::RuleExpired
        } else {
            VerdictReason::ModeDefault
        };
        Verdict { decision: mode_default(self.mode, enforcement), rule: None, reason, enforcement, not_asked: None }
    }

    /// Runs every check of [`PolicyStore::add_rule`] without changing the
    /// store. `Ok(())` means an `add_rule` with the same arguments on the
    /// unchanged store succeeds.
    ///
    /// Use it before consuming a prompt nonce, and when composing offers, so
    /// that the user is never offered a choice the store would refuse.
    pub fn check_add_rule(
        &self,
        new: &NewRule,
        actor: &Actor,
        now_utc_ms: i64,
        boot: &BootId,
        app_path_class: PathClass,
    ) -> Result<(), PolicyError> {
        self.check_new(new, actor, now_utc_ms, boot, app_path_class).map(|_| ())
    }

    /// Adds a rule, replacing a stored rule with the identical subject and
    /// capability. The algorithm is *Adding a rule* in the
    /// [module documentation](self).
    ///
    /// On success returns the changes to journal, `RuleAdded` last (preceded
    /// by `RuleRevoked` or `RuleExpired` for a replaced rule); the version
    /// has grown by exactly 1. On error nothing has changed.
    ///
    /// `actor` must come from the pipe client token and `app_path_class` from
    /// the application identity the service resolved, never from a message
    /// body. This function does not check authorization: see
    /// [`crate::authz::authorize`] and [`PolicyStore::action_for_add`].
    pub fn add_rule(
        &mut self,
        new: NewRule,
        actor: &Actor,
        now_utc_ms: i64,
        boot: &BootId,
        app_path_class: PathClass,
    ) -> Result<Vec<PolicyChange>, PolicyError> {
        let (replaced, version) = self.check_new(&new, actor, now_utc_ms, boot, app_path_class)?;
        let mut changes = Vec::with_capacity(2);
        if let Some(old) = replaced.and_then(|id| self.remove(id)) {
            changes.push(if term_has_ended(&old.term, now_utc_ms, boot) {
                PolicyChange::RuleExpired { id: old.id }
            } else {
                PolicyChange::RuleRevoked { id: old.id, by: actor.clone() }
            });
        }
        let rule = Rule {
            id: RuleId(self.next_id),
            subject: new.subject,
            capability: new.capability,
            decision: new.decision,
            term: new.term,
            created_utc_ms: now_utc_ms,
            created_by: actor.clone(),
            origin_seq: new.origin_seq,
            note: new.note,
            scope: scope_for(actor),
        };
        self.by_app.entry(rule.subject.app.clone()).or_default().push(rule.id);
        self.rules.push(rule.clone());
        // `check_new` verified that both counters are below `MAX_COUNTER`.
        self.next_id += 1;
        self.version = version;
        changes.push(PolicyChange::RuleAdded { rule });
        Ok(changes)
    }

    /// Removes a rule, whether or not its term has ended. Returns
    /// `[RuleRevoked { id, by: actor }]`; the version grows by 1.
    ///
    /// Errors: [`PolicyError::UnknownRule`], [`PolicyError::CounterExhausted`].
    /// Authorization is the caller's job ([`PolicyStore::action_for_revoke`]).
    pub fn revoke(&mut self, id: RuleId, actor: &Actor) -> Result<Vec<PolicyChange>, PolicyError> {
        if self.rule(id).is_none() {
            return Err(PolicyError::UnknownRule { id });
        }
        let version = self.next_version()?;
        self.remove(id);
        self.version = version;
        Ok(vec![PolicyChange::RuleRevoked { id, by: actor.clone() }])
    }

    /// Changes the mode. Returns `[ModeChanged { from, to, by }]` and grows
    /// the version by 1, or returns an empty list and changes nothing when
    /// the store already is in `mode`.
    ///
    /// Rules are not revisited (see *Limits* in the
    /// [module documentation](self)). The only error is
    /// [`PolicyError::CounterExhausted`]. Authorization is the caller's job:
    /// a mode change is always administrative.
    pub fn set_mode(&mut self, mode: Mode, actor: &Actor) -> Result<Vec<PolicyChange>, PolicyError> {
        if mode == self.mode {
            return Ok(Vec::new());
        }
        let version = self.next_version()?;
        let from = std::mem::replace(&mut self.mode, mode);
        self.version = version;
        Ok(vec![PolicyChange::ModeChanged { from, to: mode, by: actor.clone() }])
    }

    /// Removes every rule whose term has ended and returns one
    /// `RuleExpired { id }` per removed rule in ascending id order. The
    /// version grows by 1 when at least one rule was removed and stays
    /// otherwise.
    ///
    /// The only error is [`PolicyError::CounterExhausted`]; ended rules that
    /// could not be removed for that reason still never match.
    pub fn expire(&mut self, now_utc_ms: i64, boot: &BootId) -> Result<Vec<PolicyChange>, PolicyError> {
        let ended: Vec<RuleId> =
            self.rules.iter().filter(|rule| term_has_ended(&rule.term, now_utc_ms, boot)).map(|rule| rule.id).collect();
        if ended.is_empty() {
            return Ok(Vec::new());
        }
        let version = self.next_version()?;
        self.rules.retain(|rule| !term_has_ended(&rule.term, now_utc_ms, boot));
        self.by_app = index_rules(&self.rules);
        self.version = version;
        Ok(ended.into_iter().map(|id| PolicyChange::RuleExpired { id }).collect())
    }

    /// Describes the addition of a rule for [`crate::authz::authorize`].
    ///
    /// `overrides` is the strictest decision (`Allow` < `Ask` < `Deny`) among
    /// the stored rules in force for the same application and capability
    /// whose subject is identical to or broader than `subject` — the rules
    /// the new rule would replace or, being more specific, shadow. Rules that
    /// are narrower than `subject`, or narrowed by other fields, keep
    /// applying after the addition and are not counted. Rules of every scope
    /// are counted: this is the description of a rule of the machine scope,
    /// which decides before every user rule. For a rule a given actor adds
    /// use [`PolicyStore::action_for_add_by`].
    pub fn action_for_add(
        &self,
        subject: &SubjectMatch,
        capability: Capability,
        decision: Decision,
        now_utc_ms: i64,
        boot: &BootId,
    ) -> PolicyAction {
        let overrides = self
            .rules_of(&subject.app)
            .filter(|rule| {
                rule.capability == capability
                    && is_equal_or_broader(&rule.subject, subject)
                    && !term_has_ended(&rule.term, now_utc_ms, boot)
            })
            .map(|rule| rule.decision)
            .max_by_key(|decision| strictness(*decision));
        PolicyAction::AddRule { decision, overrides }
    }

    /// Describes the addition of a rule by `actor` for
    /// [`crate::authz::authorize`]. For an elevated actor (a rule of the
    /// machine scope) it is [`PolicyStore::action_for_add`]. For any other
    /// actor (a rule of the user scope) `overrides` counts only that
    /// account's own user rules: a user rule replaces or shadows no machine
    /// rule (machine rules decide first) and no rule of another account.
    /// That a machine rule would make the new rule useless is not an
    /// authorization question here; [`PolicyStore::check_add_rule`] refuses
    /// it (*Adding a rule*, step 4).
    pub fn action_for_add_by(
        &self,
        subject: &SubjectMatch,
        capability: Capability,
        decision: Decision,
        actor: &Actor,
        now_utc_ms: i64,
        boot: &BootId,
    ) -> PolicyAction {
        if actor.elevated {
            return self.action_for_add(subject, capability, decision, now_utc_ms, boot);
        }
        let overrides = self
            .rules_of(&subject.app)
            .filter(|rule| {
                rule.capability == capability
                    && same_owner(rule, RuleScope::User, &actor.sid)
                    && is_equal_or_broader(&rule.subject, subject)
                    && !term_has_ended(&rule.term, now_utc_ms, boot)
            })
            .map(|rule| rule.decision)
            .max_by_key(|decision| strictness(*decision));
        PolicyAction::AddRule { decision, overrides }
    }

    /// Describes the removal of a rule for [`crate::authz::authorize`], or
    /// `None` when no rule has this id.
    pub fn action_for_revoke(&self, id: RuleId) -> Option<PolicyAction> {
        self.rule(id).map(|rule| PolicyAction::RevokeRule { decision: rule.decision })
    }

    /// A copy of the whole state, ready for [`PolicySnapshot::to_json`].
    pub fn snapshot(&self) -> PolicySnapshot {
        PolicySnapshot {
            schema: SNAPSHOT_SCHEMA,
            version: self.version,
            mode: self.mode,
            next_id: self.next_id,
            rules: self.rules.clone(),
        }
    }

    /// Rebuilds a store from a snapshot after validating it
    /// ([`PolicySnapshot::validate`]). The store continues with the
    /// snapshot's version and `next_id`.
    pub fn restore(snapshot: PolicySnapshot) -> Result<Self, SnapshotError> {
        snapshot.validate()?;
        let by_app = index_rules(&snapshot.rules);
        Ok(Self {
            mode: snapshot.mode,
            rules: snapshot.rules,
            by_app,
            next_id: snapshot.next_id,
            version: snapshot.version,
        })
    }

    /// The stored rules whose subject names this application, ascending by id.
    fn rules_of<'a>(&'a self, app: &AppKey) -> impl Iterator<Item = &'a Rule> + use<'a> {
        self.by_app.get(app).into_iter().flatten().filter_map(|id| self.rule(*id))
    }

    /// The version after one more change, or the error when there is none.
    fn next_version(&self) -> Result<u64, PolicyError> {
        if self.version >= MAX_COUNTER { Err(PolicyError::CounterExhausted) } else { Ok(self.version + 1) }
    }

    /// All checks of `add_rule`. Returns the id of the stored rule the new
    /// one replaces (if any) and the version the store will have afterwards.
    fn check_new(
        &self,
        new: &NewRule,
        actor: &Actor,
        now_utc_ms: i64,
        boot: &BootId,
        app_path_class: PathClass,
    ) -> Result<(Option<RuleId>, u64), PolicyError> {
        validate_subject(&new.subject)?;
        validate_term_text(&new.term)?;
        check_note(new.note.as_deref())?;
        check_actor(actor)?;

        match &new.term {
            Term::Until { utc_ms } if *utc_ms <= now_utc_ms => {
                return Err(PolicyError::TermNotInFuture { until_utc_ms: *utc_ms, now_utc_ms });
            }
            Term::UntilReboot { boot: bound } if bound != boot => {
                return Err(PolicyError::TermForAnotherBoot);
            }
            Term::Until { .. } | Term::UntilReboot { .. } | Term::Forever => {}
        }

        if self.mode == Mode::Strict
            && new.decision == Decision::Allow
            && new.term == Term::Forever
            && app_path_class.user_writable()
        {
            return Err(PolicyError::PermanentTrustOnWritablePath);
        }

        let scope = scope_for(actor);
        if scope == RuleScope::User
            && let Some(machine) = self.rules_of(&new.subject.app).find(|rule| {
                rule.scope == RuleScope::Machine
                    && rule.capability == new.capability
                    && rule.decision != new.decision
                    && is_equal_or_broader(&rule.subject, &new.subject)
                    && !term_has_ended(&rule.term, now_utc_ms, boot)
            })
        {
            return Err(PolicyError::DecidedForEveryUser { id: machine.id });
        }

        let replaced = self
            .rules_of(&new.subject.app)
            .find(|rule| {
                rule.capability == new.capability && rule.subject == new.subject && same_owner(rule, scope, &actor.sid)
            })
            .map(|rule| rule.id);
        if replaced.is_none() && self.rules.len() >= MAX_RULES {
            return Err(PolicyError::TooManyRules { limit: MAX_RULES });
        }

        if self.next_id >= MAX_COUNTER {
            return Err(PolicyError::CounterExhausted);
        }
        Ok((replaced, self.next_version()?))
    }

    /// Removes a rule from `rules` and from the index.
    fn remove(&mut self, id: RuleId) -> Option<Rule> {
        let position = self.rules.binary_search_by_key(&id, |rule| rule.id).ok()?;
        let rule = self.rules.remove(position);
        if let Some(ids) = self.by_app.get_mut(&rule.subject.app) {
            ids.retain(|other| *other != id);
            if ids.is_empty() {
                self.by_app.remove(&rule.subject.app);
            }
        }
        Some(rule)
    }
}

#[cfg(test)]
mod tests;
