//! Every way the link can fail, as a link state, a detail and a retry class.
//!
//! # Mapping
//!
//! | what happened | state | detail |
//! |---|---|---|
//! | `CreateFileW`: `ERROR_FILE_NOT_FOUND` (no pipe) | `no_service` | `pipe.not_found` |
//! | all instances busy until the connect deadline | `no_service` | `pipe.busy` |
//! | `ERROR_ACCESS_DENIED` (the DACL does not admit this user) | `no_service` | `pipe.access_denied` |
//! | any other connect error | `no_service` | `pipe.connect_failed (…)` |
//! | the name opened something that is not a pipe | `untrusted_service` | `pipe.not_a_pipe` |
//! | the pipe's owner is not LocalSystem or Administrators | `untrusted_service` | `pipe.server_identity` |
//! | the owner could not be read | `untrusted_service` | `pipe.server_unverifiable` |
//! | `Welcome` with another protocol | `protocol_mismatch` | `service N, interface 1` |
//! | `error` `unsupported_protocol` before `Welcome` | `protocol_mismatch` | `service refused interface 1` |
//! | a first message this interface cannot read | `protocol_mismatch` | `unreadable welcome, interface 1` |
//! | any other `error` before `Welcome` | `lost` | `link.refused.<code>` |
//! | a message refused by the freshness guard | `untrusted_service` | the guard's code (`link.challenge_mismatch`, `link.replay`, …) |
//! | a generation change not confirmed in time | `untrusted_service` | `link.unverified_generation` |
//! | no `Welcome` within 5 s | `lost` | `link.no_welcome` |
//! | the service closed the pipe | `lost` | `pipe.closed` |
//! | a read failed | `lost` | `pipe.read_failed (…)` |
//! | a write failed or timed out | `lost` | `pipe.write_failed` |
//! | a framing error (empty or oversized frame) | `lost` | `pipe.bad_frame` |
//! | more than 16 unreadable frames on one connection | `lost` | `link.undecodable_frames` |
//! | more than 256 messages arrived during a generation check | `lost` | `link.held_overflow` |
//! | a message to the service could not be encoded | `lost` | `link.encode_failed` |
//! | the reader thread of a connection could not be started | `lost` | `pipe.read_failed (…)` |
//! | the window side stopped draining events | `lost` | `link.ui_backlog` |
//! | the system random generator failed | `lost` | `link.random_failed` |
//!
//! # Detail codes
//!
//! 1. In every state except `protocol_mismatch` the detail is a reason code
//!    of the model: a constant of `r13_model::reason`, listed in
//!    `r13_model::reason::ALL`. This module is the only place of the host
//!    that names one; the link state machine and the worker build their
//!    failures with the constructors of [`Failure`].
//! 2. Three of them carry a suffix, as the model's reason module describes:
//!    `pipe.connect_failed (…)` and `pipe.read_failed (…)` add the operating
//!    system's error text in parentheses after one space, and
//!    `link.refused.<word>` adds the `IpcErrorCode` word the service answered
//!    `Hello` with. A dictionary looks such a detail up by its code: the text
//!    before the first space, and `link.refused` for `link.refused.<word>`.
//! 3. For `protocol_mismatch` the detail is diagnostic text that names the
//!    two protocol versions (`service 2, interface 1`); it is not a code and
//!    the page prints it as it is.
//!
//! The unit test `every_detail_is_model_vocabulary` builds every failure
//! this module can produce and checks rule 1 and rule 3, and that every
//! `link.*` and `pipe.*` code of the model is produced by some way of failing
//! (so neither list can drift from the other).
//!
//! # Retry delays ([`retry_delay`])
//!
//! `attempt` counts consecutive failures of the same class, from 0:
//!
//! | class | delay |
//! |---|---|
//! | [`RetryClass::Lost`] | 250 ms for attempt 0, then as `NoService` with `attempt - 1` |
//! | [`RetryClass::NoService`] | 500 ms × 2^attempt, at most 5 s |
//! | [`RetryClass::Untrusted`] | 10 s × 2^attempt, at most 60 s |
//! | [`RetryClass::Mismatch`] | 30 s × 2^attempt, at most 120 s |
//!
//! Why: a service that is starting should be found within seconds; a
//! squatter or a version conflict will not go away by asking often, and
//! every attempt is a new chance for the squatter to be believed.

use std::fmt::Display;
use std::time::Duration;

use r13_journal::UntrustedReason;
use r13_model::{IpcErrorCode, PROTOCOL_VERSION, reason};
use r13_winsec::WinError;
use r13_winsec::pipe::client::ServerRejected;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

use crate::bridge::{LinkState, LinkUpdate};

/// How soon, and how persistently, to try again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryClass {
    Lost,
    NoService,
    Untrusted,
    Mismatch,
}

/// One failure of the link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub state: LinkState,
    pub detail: String,
    pub retry: RetryClass,
}

impl Failure {
    fn new(state: LinkState, detail: impl Into<String>, retry: RetryClass) -> Self {
        Self { state, detail: detail.into(), retry }
    }

    fn lost_with(detail: impl Into<String>) -> Self {
        Self::new(LinkState::Lost, detail, RetryClass::Lost)
    }

    fn untrusted_with(detail: impl Into<String>) -> Self {
        Self::new(LinkState::UntrustedService, detail, RetryClass::Untrusted)
    }

    fn mismatch_with(detail: impl Into<String>) -> Self {
        Self::new(LinkState::ProtocolMismatch, detail, RetryClass::Mismatch)
    }

    fn no_service_with(detail: impl Into<String>) -> Self {
        Self::new(LinkState::NoService, detail, RetryClass::NoService)
    }

    /// An expected `lost` failure spelled out by a test.
    #[cfg(test)]
    pub fn lost(detail: &str) -> Self {
        Self::lost_with(detail)
    }

    /// An expected `untrusted_service` failure spelled out by a test.
    #[cfg(test)]
    pub fn untrusted(detail: &str) -> Self {
        Self::untrusted_with(detail)
    }

    /// An expected `protocol_mismatch` failure spelled out by a test.
    #[cfg(test)]
    pub fn mismatch(detail: &str) -> Self {
        Self::mismatch_with(detail)
    }

    /// A message refused by the freshness guard; also a generation change
    /// not confirmed in time ([`UntrustedReason::UnverifiedGeneration`]).
    pub fn guard(reason: UntrustedReason) -> Self {
        Self::untrusted_with(reason.code())
    }

    /// `Welcome` carried another protocol version.
    pub fn protocol(service: u32) -> Self {
        Self::mismatch_with(format!("service {service}, interface {PROTOCOL_VERSION}"))
    }

    /// The first frame of a connection is not a message this interface can read.
    pub fn unreadable_welcome() -> Self {
        Self::mismatch_with(format!("unreadable welcome, interface {PROTOCOL_VERSION}"))
    }

    /// An `error` arrived instead of `Welcome`.
    pub fn refused_before_welcome(error: IpcErrorCode) -> Self {
        match error {
            IpcErrorCode::UnsupportedProtocol => {
                Self::mismatch_with(format!("service refused interface {PROTOCOL_VERSION}"))
            }
            other => {
                let word = serde_json::to_value(other).ok().and_then(|v| v.as_str().map(str::to_string));
                Self::lost_with(format!("{}.{}", reason::LINK_REFUSED, word.as_deref().unwrap_or("unknown")))
            }
        }
    }

    /// No `Welcome` within the handshake timeout.
    pub fn no_welcome() -> Self {
        Self::lost_with(reason::LINK_NO_WELCOME)
    }

    /// The system random generator failed: no challenge could be made.
    pub fn random_failed() -> Self {
        Self::lost_with(reason::LINK_RANDOM_FAILED)
    }

    /// Too many unreadable frames on one connection.
    pub fn undecodable_frames() -> Self {
        Self::lost_with(reason::LINK_UNDECODABLE_FRAMES)
    }

    /// Too many messages held during a generation check.
    pub fn held_overflow() -> Self {
        Self::lost_with(reason::LINK_HELD_OVERFLOW)
    }

    /// A message to the service could not be encoded.
    pub fn encode_failed() -> Self {
        Self::lost_with(reason::LINK_ENCODE_FAILED)
    }

    /// A write to the pipe failed or timed out.
    pub fn write_failed() -> Self {
        Self::lost_with(reason::PIPE_WRITE_FAILED)
    }

    /// A read failed, or the reader could not be started; `error` is the
    /// error's text (never data).
    pub fn read_failed(error: impl Display) -> Self {
        Self::lost_with(format!("{} ({error})", reason::PIPE_READ_FAILED))
    }

    /// The window side stopped taking events.
    pub fn ui_backlog() -> Self {
        Self::lost_with(reason::LINK_UI_BACKLOG)
    }

    /// The `link` envelope for this failure.
    pub fn update(&self) -> LinkUpdate {
        LinkUpdate { state: self.state, detail: Some(self.detail.clone()) }
    }
}

/// A connect error ([`r13_winsec::pipe::client::PipeClient::connect`]).
pub fn connect_failure(error: &WinError) -> Failure {
    match error {
        WinError::TimedOut { .. } => Failure::no_service_with(reason::PIPE_BUSY),
        WinError::Unexpected { .. } => Failure::untrusted_with(reason::PIPE_NOT_A_PIPE),
        _ if error.is_win32(ERROR_FILE_NOT_FOUND) => Failure::no_service_with(reason::PIPE_NOT_FOUND),
        _ if error.is_win32(ERROR_PIPE_BUSY) => Failure::no_service_with(reason::PIPE_BUSY),
        _ if error.is_win32(ERROR_ACCESS_DENIED) => Failure::no_service_with(reason::PIPE_ACCESS_DENIED),
        _ => Failure::no_service_with(format!("{} ({error})", reason::PIPE_CONNECT_FAILED)),
    }
}

/// A server that failed verification.
pub fn rejection_failure(rejected: &ServerRejected) -> Failure {
    match rejected {
        ServerRejected::Unverifiable(_) => Failure::untrusted_with(reason::PIPE_SERVER_UNVERIFIABLE),
        ServerRejected::OwnerNotAllowed { .. }
        | ServerRejected::ImageUnknown
        | ServerRejected::ImageMismatch { .. } => Failure::untrusted_with(reason::PIPE_SERVER_IDENTITY),
    }
}

/// How the reader of a connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadEnd {
    /// End of stream: the service closed its end.
    Closed,
    /// A read failed (the text is the error, without data).
    Failed(String),
    /// A framing error: the stream position is lost.
    BadFrame,
}

/// The failure for a reader that ended.
pub fn read_failure(end: &ReadEnd) -> Failure {
    match end {
        ReadEnd::Closed => Failure::lost_with(reason::PIPE_CLOSED),
        ReadEnd::Failed(error) => Failure::read_failed(error),
        ReadEnd::BadFrame => Failure::lost_with(reason::PIPE_BAD_FRAME),
    }
}

/// The delay before the next attempt; see the [module documentation](self).
pub fn retry_delay(class: RetryClass, attempt: u32) -> Duration {
    fn doubling(base_ms: u64, cap_ms: u64, attempt: u32) -> Duration {
        let factor = 1u64.checked_shl(attempt.min(16)).unwrap_or(u64::MAX);
        Duration::from_millis(base_ms.saturating_mul(factor).min(cap_ms))
    }
    match class {
        RetryClass::Lost if attempt == 0 => Duration::from_millis(250),
        RetryClass::Lost => doubling(500, 5_000, attempt - 1),
        RetryClass::NoService => doubling(500, 5_000, attempt),
        RetryClass::Untrusted => doubling(10_000, 60_000, attempt),
        RetryClass::Mismatch => doubling(30_000, 120_000, attempt),
    }
}

/// Consecutive failures of one class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Backoff {
    last: Option<RetryClass>,
    attempt: u32,
}

impl Backoff {
    /// The delay after a failure of `class`, counting it.
    pub fn next(&mut self, class: RetryClass) -> Duration {
        if self.last == Some(class) {
            self.attempt = self.attempt.saturating_add(1);
        } else {
            self.last = Some(class);
            self.attempt = 0;
        }
        retry_delay(class, self.attempt)
    }

    /// A connection was verified: start again from the shortest delays.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Whether a retry after a failure in `previous` announces `connecting`.
/// After the two loud states it does not: they stay on screen until
/// something else is established.
pub fn announces_connecting(previous: Option<LinkState>) -> bool {
    !matches!(previous, Some(LinkState::UntrustedService | LinkState::ProtocolMismatch))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_service(detail: &str) -> Failure {
        Failure::no_service_with(detail)
    }

    #[test]
    fn connect_errors_map_to_no_service_except_a_non_pipe() {
        let api = |code| WinError::Api { api: "CreateFileW", code };
        assert_eq!(connect_failure(&api(2)), no_service("pipe.not_found"));
        assert_eq!(connect_failure(&api(231)), no_service("pipe.busy"));
        assert_eq!(connect_failure(&WinError::TimedOut { api: "WaitNamedPipeW" }), no_service("pipe.busy"));
        assert_eq!(connect_failure(&api(5)), no_service("pipe.access_denied"));
        let other = connect_failure(&api(1450));
        assert_eq!(other.state, LinkState::NoService);
        assert!(other.detail.starts_with("pipe.connect_failed (") && other.detail.contains("1450"), "{}", other.detail);
        let not_pipe =
            connect_failure(&WinError::Unexpected { api: "CreateFileW", what: "the name did not open a pipe" });
        assert_eq!(not_pipe, Failure::untrusted("pipe.not_a_pipe"));
    }

    #[test]
    fn verification_failures_are_untrusted() {
        let owner = ServerRejected::OwnerNotAllowed { owner_sid: "S-1-5-21-1-2-3-1001".to_string() };
        assert_eq!(rejection_failure(&owner), Failure::untrusted("pipe.server_identity"));
        assert_eq!(rejection_failure(&ServerRejected::ImageUnknown).detail, "pipe.server_identity");
        let unverifiable = ServerRejected::Unverifiable(WinError::Api { api: "GetSecurityInfo", code: 5 });
        assert_eq!(rejection_failure(&unverifiable), Failure::untrusted("pipe.server_unverifiable"));
        // The owner SID itself is not put into the detail the page shows.
        assert!(!rejection_failure(&owner).detail.contains("S-1-5"));
    }

    /// The code a dictionary looks a detail up by (module documentation, rule 2).
    fn dictionary_code(detail: &str) -> &str {
        let code = detail.split(' ').next().unwrap_or(detail);
        if code.starts_with("link.refused.") { reason::LINK_REFUSED } else { code }
    }

    /// Every failure this module can produce, from every constructor and
    /// mapping, over every value of their closed inputs.
    fn every_failure() -> Vec<Failure> {
        let api = |code| WinError::Api { api: "CreateFileW", code };
        let mut all = vec![
            connect_failure(&api(ERROR_FILE_NOT_FOUND.0)),
            connect_failure(&api(ERROR_PIPE_BUSY.0)),
            connect_failure(&api(ERROR_ACCESS_DENIED.0)),
            connect_failure(&api(1450)),
            connect_failure(&WinError::TimedOut { api: "WaitNamedPipeW" }),
            connect_failure(&WinError::Unexpected { api: "CreateFileW", what: "not a pipe" }),
            rejection_failure(&ServerRejected::Unverifiable(WinError::Api { api: "GetSecurityInfo", code: 5 })),
            rejection_failure(&ServerRejected::OwnerNotAllowed { owner_sid: "S-1-5-21-1-2-3-1001".to_string() }),
            rejection_failure(&ServerRejected::ImageUnknown),
            read_failure(&ReadEnd::Closed),
            read_failure(&ReadEnd::Failed("broken pipe".to_string())),
            read_failure(&ReadEnd::BadFrame),
            Failure::protocol(2),
            Failure::unreadable_welcome(),
            Failure::no_welcome(),
            Failure::random_failed(),
            Failure::undecodable_frames(),
            Failure::held_overflow(),
            Failure::encode_failed(),
            Failure::write_failed(),
            Failure::read_failed("thread limit"),
            Failure::ui_backlog(),
        ];
        all.extend(UntrustedReason::ALL.into_iter().map(Failure::guard));
        all.extend(IpcErrorCode::ALL.into_iter().map(Failure::refused_before_welcome));
        all
    }

    #[test]
    fn every_detail_is_model_vocabulary() {
        let mut produced = std::collections::BTreeSet::new();
        for failure in every_failure() {
            if failure.state == LinkState::ProtocolMismatch {
                // Rule 3: diagnostic text naming the interface's version, never a code.
                assert!(failure.detail.contains(&format!("interface {PROTOCOL_VERSION}")), "{failure:?}");
                assert!(!failure.detail.contains('.'), "{failure:?}");
                continue;
            }
            // Rule 1 and 2: a model code, possibly with its documented suffix.
            let looked_up = dictionary_code(&failure.detail);
            let Some(code) = reason::ALL.iter().copied().find(|known| *known == looked_up) else {
                panic!("{looked_up} ({failure:?}) is not in r13_model::reason::ALL");
            };
            assert!(code.starts_with("pipe.") || code.starts_with("link."), "{failure:?}");
            if code != failure.detail {
                let suffixed = [reason::PIPE_CONNECT_FAILED, reason::PIPE_READ_FAILED, reason::LINK_REFUSED];
                assert!(suffixed.contains(&code), "only the documented codes carry a suffix: {failure:?}");
            }
            produced.insert(code);
        }
        // Both ways: every link.* and pipe.* code of the model is produced here.
        let model: std::collections::BTreeSet<&str> =
            reason::ALL.iter().copied().filter(|c| c.starts_with("link.") || c.starts_with("pipe.")).collect();
        let missing: Vec<&&str> = model.difference(&produced).collect();
        assert!(missing.is_empty(), "model codes no way of failing produces: {missing:?}");
    }

    #[test]
    fn guard_reasons_keep_their_model_codes() {
        for reason in UntrustedReason::ALL {
            let failure = Failure::guard(reason);
            assert_eq!(failure.state, LinkState::UntrustedService);
            assert_eq!(failure.detail, reason.code());
            assert!(r13_model::reason::ALL.contains(&failure.detail.as_str()));
        }
    }

    #[test]
    fn protocol_failures() {
        assert_eq!(Failure::protocol(2).detail, "service 2, interface 1");
        assert_eq!(Failure::protocol(2).state, LinkState::ProtocolMismatch);
        assert_eq!(
            Failure::refused_before_welcome(IpcErrorCode::UnsupportedProtocol).state,
            LinkState::ProtocolMismatch
        );
        let refused = Failure::refused_before_welcome(IpcErrorCode::Unauthorized);
        assert_eq!(refused, Failure::lost("link.refused.unauthorized"));
    }

    #[test]
    fn reader_ends_are_lost() {
        assert_eq!(read_failure(&ReadEnd::Closed), Failure::lost("pipe.closed"));
        assert_eq!(read_failure(&ReadEnd::BadFrame), Failure::lost("pipe.bad_frame"));
        assert_eq!(read_failure(&ReadEnd::Failed("aborted".to_string())), Failure::lost("pipe.read_failed (aborted)"));
        assert_eq!(Failure::read_failed("no thread"), Failure::lost("pipe.read_failed (no thread)"));
    }

    #[test]
    fn named_failures_have_their_state_and_spelling() {
        let cases = [
            (Failure::no_welcome(), "link.no_welcome"),
            (Failure::random_failed(), "link.random_failed"),
            (Failure::undecodable_frames(), "link.undecodable_frames"),
            (Failure::held_overflow(), "link.held_overflow"),
            (Failure::encode_failed(), "link.encode_failed"),
            (Failure::write_failed(), "pipe.write_failed"),
            (Failure::ui_backlog(), "link.ui_backlog"),
        ];
        for (failure, detail) in cases {
            assert_eq!(failure, Failure::lost(detail));
            assert_eq!(failure.retry, RetryClass::Lost);
        }
        assert_eq!(Failure::unreadable_welcome(), Failure::mismatch("unreadable welcome, interface 1"));
        assert_eq!(
            Failure::guard(UntrustedReason::UnverifiedGeneration),
            Failure::untrusted("link.unverified_generation")
        );
    }

    #[test]
    fn retry_delays_follow_the_table() {
        let ms = |class, attempt| retry_delay(class, attempt).as_millis();
        assert_eq!(ms(RetryClass::Lost, 0), 250);
        assert_eq!(ms(RetryClass::Lost, 1), 500);
        assert_eq!(ms(RetryClass::Lost, 2), 1_000);
        assert_eq!(ms(RetryClass::NoService, 0), 500);
        assert_eq!(ms(RetryClass::NoService, 3), 4_000);
        assert_eq!(ms(RetryClass::NoService, 4), 5_000);
        assert_eq!(ms(RetryClass::NoService, u32::MAX), 5_000);
        assert_eq!(ms(RetryClass::Untrusted, 0), 10_000);
        assert_eq!(ms(RetryClass::Untrusted, 3), 60_000);
        assert_eq!(ms(RetryClass::Mismatch, 0), 30_000);
        assert_eq!(ms(RetryClass::Mismatch, 2), 120_000);
        assert_eq!(ms(RetryClass::Mismatch, u32::MAX), 120_000);
    }

    #[test]
    fn backoff_counts_consecutive_failures_of_one_class() {
        let mut backoff = Backoff::default();
        assert_eq!(backoff.next(RetryClass::NoService).as_millis(), 500);
        assert_eq!(backoff.next(RetryClass::NoService).as_millis(), 1_000);
        assert_eq!(backoff.next(RetryClass::Untrusted).as_millis(), 10_000, "a new class starts over");
        assert_eq!(backoff.next(RetryClass::Untrusted).as_millis(), 20_000);
        backoff.reset();
        assert_eq!(backoff.next(RetryClass::Untrusted).as_millis(), 10_000);
    }

    #[test]
    fn loud_states_are_not_replaced_by_connecting() {
        assert!(announces_connecting(None));
        assert!(announces_connecting(Some(LinkState::NoService)));
        assert!(announces_connecting(Some(LinkState::Lost)));
        assert!(!announces_connecting(Some(LinkState::UntrustedService)));
        assert!(!announces_connecting(Some(LinkState::ProtocolMismatch)));
    }
}
