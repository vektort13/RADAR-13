//! RADAR-13 policy engine: the pure-logic core between the sensors, the
//! journal and the service <-> UI pipe.
//!
//! The crate contains no Windows API calls, no I/O of its own (the
//! [`frame`] helpers work on any `std::io::Read` / `Write` the caller hands
//! in), no clock and no randomness: time, boot identity and nonces are always
//! parameters. That makes every algorithm here deterministic and testable.
//!
//! # Modules
//!
//! * [`store`] — [`PolicyStore`]: the rule set, its evaluation into a
//!   [`r13_model::Verdict`], its mutations (each returning the
//!   [`r13_model::PolicyChange`]s to journal) and its JSON snapshot.
//! * [`authz`] — which policy actions need an elevated caller
//!   ([`authorize`]).
//! * [`frame`] — the wire codec of the pipe: length-prefixed UTF-8 JSON
//!   ([`encode`], [`FrameDecoder`], [`decode`], [`decode_client_message`]).
//! * [`prompts`] — [`PromptBook`]: issuing prompts and validating the
//!   answers against replay and tampering.
//!
//! # How the pieces are meant to be combined by the service
//!
//! The service owns one [`PolicyStore`] and one [`PromptBook`], and
//! establishes the [`r13_model::Actor`] of every pipe client from the client
//! token (never from a message body).
//!
//! Receiving: feed pipe reads to a [`FrameDecoder`], drain it after every
//! read, [`decode_client_message`] each body (it refuses unknown fields,
//! positional forms and every other shape but the one the model defines);
//! on any [`FrameError`] answer with its `BadFrame` code or drop the
//! connection.
//!
//! Answering a prompt (`ClientMessage::Decide { command, .. }`):
//!
//! 1. [`PromptBook::validate_with`] checks the command against what was
//!    issued (nonce, expiry, record, subject, offer, policy version). Its
//!    *gate* closure then decides whether the decision may be applied, and
//!    only if it agrees is the nonce consumed. Inside the gate:
//!    * [`PolicyStore::action_for_add`] describes the addition and [`authorize`]
//!      decides whether this actor may make it in the current mode. A
//!      refusal (`ElevationRequired`) leaves the prompt open, so the same
//!      command can be repeated over the elevated path;
//!    * [`PolicyStore::check_add_rule`] is a dry run of the insertion (term,
//!      strict-mode trust rule, capacity). A refusal leaves the prompt open
//!      for another choice.
//! 2. [`PolicyStore::add_rule`] with [`ValidatedDecision::new_rule`]. The
//!    returned changes go to the journal ([`added_rule_id`] finds the new
//!    rule's id), [`PolicyStore::version`] to the reply.
//!
//! Revoking a rule (`ClientMessage::RevokeRule`): compare the client's
//! `policy_version` with [`PolicyStore::version`] (`StalePolicy` otherwise),
//! then [`PolicyStore::action_for_revoke`], [`authorize`], [`PolicyStore::revoke`].
//!
//! Periodically: [`PolicyStore::expire`], and [`PromptBook::sweep`] to learn
//! which prompts ended unanswered.
//!
//! Closing prompts on every client: each way a prompt ends is a
//! [`PromptEnd`]; push [`PromptEnd::closed_message`] after an accepted
//! answer (`Answered`) and after [`PromptBook::withdraw`] (`Withdrawn`), and
//! [`Unanswered::closed_message`] for every ending `sweep` returns. A prompt
//! replaced by a new one for the same record is not closed: the new
//! `Prompt` with the same `seq` replaces it.
//!
//! `tests/decide_flow.rs` is this recipe as running code.
//!
//! # What this crate does not do
//!
//! * It does not enforce anything. A [`r13_model::Verdict`] is a statement of
//!   policy; whether the product can act on it is the
//!   [`r13_model::Enforcement`] value the caller passes in and gets back.
//! * It does not authenticate anyone. `Actor::elevated` is trusted as given.
//! * It never sees clipboard content, keystrokes, key states, screen pixels
//!   or audio: no type handled here can carry them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod authz;
pub mod frame;
pub mod prompts;
pub mod store;

pub use authz::{ActionClass, PolicyAction, authorize, classify, may_revoke_without_elevation};
pub use frame::{
    FrameDecoder, FrameError, FramePart, decode, decode_client_message, encode, read_frame, read_message, write_message,
};
pub use prompts::{IssueRequest, PromptBook, PromptEnd, PromptError, Unanswered, ValidatedDecision};
pub use store::{
    FieldProblem, NewRule, PolicyError, PolicySnapshot, PolicyStore, RuleField, SnapshotError, SubjectMismatch,
    added_rule_id, match_subject, reaches, scope_for, term_has_ended, validate_subject,
};

/// Largest number of characters of foreign diagnostic text kept in an error.
pub(crate) const MAX_REASON_CHARS: usize = 160;

/// Makes diagnostic text (for example a `serde_json` error message, which can
/// quote input received from outside) safe to keep in an error value and to
/// write to a log line: at most [`MAX_REASON_CHARS`] characters are kept
/// (followed by `...` when something was cut) and every control character is
/// replaced by a space, so the text cannot break a log line.
pub(crate) fn bounded_text(text: &str) -> String {
    let mut out = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index == MAX_REASON_CHARS {
            out.push_str("...");
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_text_keeps_short_text() {
        assert_eq!(bounded_text("unknown variant `x`"), "unknown variant `x`");
        assert_eq!(bounded_text(""), "");
    }

    #[test]
    fn bounded_text_cuts_at_the_limit_on_a_character_boundary() {
        let exactly = "\u{44f}".repeat(MAX_REASON_CHARS);
        assert_eq!(bounded_text(&exactly), exactly);
        let longer = "\u{44f}".repeat(MAX_REASON_CHARS + 1);
        let cut = bounded_text(&longer);
        assert_eq!(cut.chars().count(), MAX_REASON_CHARS + 3);
        assert!(cut.ends_with("..."));
    }

    #[test]
    fn bounded_text_removes_control_characters() {
        assert_eq!(bounded_text("a\r\nb\u{1b}[31m\u{0}"), "a  b [31m ");
    }

    #[test]
    fn state_types_can_be_shared_behind_a_lock() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<PolicyStore>();
        assert_send_sync::<PolicySnapshot>();
        assert_send_sync::<PromptBook>();
        assert_send_sync::<FrameDecoder>();
        assert_send_sync::<FrameError>();
        assert_send_sync::<PolicyError>();
        assert_send_sync::<SnapshotError>();
        assert_send_sync::<PromptError>();
    }
}
