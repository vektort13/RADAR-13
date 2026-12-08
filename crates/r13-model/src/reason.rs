//! The vocabulary of machine-readable reason codes.
//!
//! A reason code says *why* a source is in its state, why an interval was not
//! observed or why a journal failed verification. Codes are stable strings:
//! they are stored in the journal, sent to the UI and localised there. The UI
//! shows a code it does not know as the code itself, never hides it.
//!
//! This module owns the list. A crate that reports a reason uses a constant
//! from here; [`ALL`] is what the UI dictionaries and the documentation are
//! checked against (`lab/results/catalog/vocabulary.json`, see
//! [`crate::vocabulary`]).
//!
//! # Groups
//!
//! | prefix | meaning | produced by |
//! |---|---|---|
//! | (none) | generic source states | every sensor, the health monitor |
//! | `selftest.`, `integrity.` | self-test and integrity of a source | the service, the journal |
//! | `coverage.` | why an interval of the coverage log is not known | the coverage log |
//! | `service.` | the service's own runs and stops; `service.stop_*` are the only values of `RecordBody::ServiceStop.reason` | the service |
//! | `etw.`, `wfp.`, `wts.` | one sensor family | that sensor |
//! | `journal.` | journal verification and writing | the journal |
//! | `offer.` | why a prompt offer was withheld (`WithheldOffer::reason`) | the service |
//! | `prompt.` | why no prompt was raised about an observation that would otherwise have been asked about (`Verdict::not_asked`) | the service |
//! | `link.`, `pipe.` | why the UI side does not trust or does not have the link to the service | the UI host and its freshness guard |
//!
//! # Codes with a suffix
//!
//! Three UI-host codes are emitted with extra text after the code so that a
//! log names the cause: `pipe.connect_failed (…)` and `pipe.read_failed (…)`
//! carry the operating-system error in parentheses after one space, and
//! `link.refused.<word>` carries the [`crate::IpcErrorCode`] word the service
//! answered with (for example `link.refused.unauthorized`). A dictionary
//! looks such a detail up by its code: the text before the first space, and
//! for `link.refused.` the code `link.refused`.

/// The source is subscribed, delivering and recently self-tested.
pub const OK: &str = "ok";
/// The service has not subscribed to the source (yet, or by configuration).
pub const NOT_SUBSCRIBED: &str = "not_subscribed";
/// This build has no sensor for the source.
pub const NOT_IMPLEMENTED: &str = "not_implemented";
/// The source was stopped on purpose (service shutdown).
pub const STOPPED: &str = "stopped";
/// The source failed and no more specific code applies.
pub const FAILED: &str = "failed";
/// The source reported lost events.
pub const EVENTS_LOST: &str = "events_lost";
/// No successful self-test within the expected window.
pub const SELFTEST_OVERDUE: &str = "selftest.overdue";
/// The last self-test did not come back through the source.
pub const SELFTEST_FAILED: &str = "selftest.failed";
/// What the source produced cannot be verified.
pub const INTEGRITY_UNVERIFIED: &str = "integrity.unverified";

/// Time before the journal horizon or before the first run of the service: nothing is known about it (not "not running").
pub const COVERAGE_HISTORY_UNKNOWN: &str = "coverage.history_unknown";

/// The service was not running during the interval.
pub const SERVICE_NOT_RUNNING: &str = "service.not_running";
/// The previous run of the service did not end with a stop record.
pub const SERVICE_UNCLEAN_STOP: &str = "service.unclean_stop";
/// Stop reason: the stop was asked for through the developer control pipe (`ctl shutdown`).
pub const SERVICE_STOP_REQUESTED: &str = "service.stop_requested";
/// Stop reason: Ctrl+C, Ctrl+Break or closing the console window, in developer mode.
pub const SERVICE_STOP_CONSOLE: &str = "service.stop_console";
/// Stop reason: the service control manager asked the installed service to stop.
pub const SERVICE_STOP_SCM: &str = "service.stop_scm";
/// Stop reason: Windows is shutting down.
pub const SERVICE_STOP_SYSTEM_SHUTDOWN: &str = "service.stop_system_shutdown";
/// Stop reason: a contained panic or an unrecoverable error ended the run.
pub const SERVICE_STOP_FATAL: &str = "service.stop_fatal";

/// An offer was withheld because the product cannot carry it out for this capability right now (no more specific source code applies).
pub const OFFER_NOT_ENFORCEABLE: &str = "offer.not_enforceable";

/// No prompt: the sensor named the process by its id only, and the service
/// cannot rule out that the id belonged to another program at the time (the
/// match is not unique, or the process sensor lost events or did not work
/// since the matched instance was created). The record is journaled; it is
/// not exact enough to ask the user about. Since model v5.
pub const PROMPT_ATTRIBUTION_INEXACT: &str = "prompt.attribution_inexact";
/// No prompt: the program is a part of RADAR-13 itself (its service or its
/// window host, from the directory the service runs from). Since model v5.
pub const PROMPT_OWN_COMPONENT: &str = "prompt.own_component";
/// No prompt: the program read clipboard data that its own window had put
/// there. Since model v5.
pub const PROMPT_OWN_DATA: &str = "prompt.own_data";

/// No right to control ETW sessions.
pub const ETW_ACCESS_DENIED: &str = "etw.access_denied";
/// A session with the same name exists and may not be replaced.
pub const ETW_SESSION_EXISTS: &str = "etw.session_exists";
/// The ETW session ended or was replaced by someone else.
pub const ETW_SESSION_STOPPED: &str = "etw.session_stopped";
pub const ETW_INVALID_ARGUMENT: &str = "etw.invalid_argument";
pub const ETW_OS_ERROR: &str = "etw.os_error";
/// The consumer thread could not be started or ended unexpectedly.
pub const ETW_CONSUMER_THREAD: &str = "etw.consumer_thread";
/// ETW reported lost events or buffers.
pub const ETW_EVENTS_LOST: &str = "etw.events_lost";
/// The provider's event layout on this Windows build is not the verified one.
pub const ETW_SCHEMA_MISMATCH: &str = "etw.schema_mismatch";
/// An event could not be decoded.
pub const ETW_DECODE_FAILED: &str = "etw.decode_failed";

/// No right to open the filtering engine.
pub const WFP_ACCESS_DENIED: &str = "wfp.access_denied";
/// The filtering engine could not be opened.
pub const WFP_ENGINE_UNAVAILABLE: &str = "wfp.engine_unavailable";
/// The engine does not collect net events, so refused attempts are not reported.
pub const WFP_NET_EVENTS_DISABLED: &str = "wfp.net_events_disabled";
/// Another RADAR-13 process owns the filters.
pub const WFP_OWNED_BY_ANOTHER_SESSION: &str = "wfp.owned_by_another_session";
pub const WFP_OS_ERROR: &str = "wfp.os_error";
/// The engine does not report drops by the built-in port-scanning prevention
/// filter: bit `0x20` (`FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP`) of the
/// engine option `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` is not set. The
/// reason of `SourceId::WfpInbound` when it is `partial` (or `unavailable`,
/// see that source) for this cause. Since model v4.
pub const WFP_SCAN_EVENTS_OFF: &str = "wfp.scan_events_off";

/// Session enumeration failed.
pub const WTS_OS_ERROR: &str = "wts.os_error";

pub const JOURNAL_BAD_SCHEMA: &str = "journal.bad_schema";
pub const JOURNAL_MALFORMED_HASH: &str = "journal.malformed_hash";
pub const JOURNAL_HASH_MISMATCH: &str = "journal.hash_mismatch";
pub const JOURNAL_SEQ_GAP: &str = "journal.seq_gap";
pub const JOURNAL_PREV_MISMATCH: &str = "journal.prev_mismatch";
pub const JOURNAL_UNREADABLE_LINE: &str = "journal.unreadable_line";
pub const JOURNAL_NON_CANONICAL_LINE: &str = "journal.non_canonical_line";
pub const JOURNAL_SEGMENT_NAME_MISMATCH: &str = "journal.segment_name_mismatch";
pub const JOURNAL_PRUNE_ANCHOR_UNREADABLE: &str = "journal.prune_anchor_unreadable";
pub const JOURNAL_PRUNE_ANCHOR_MISMATCH: &str = "journal.prune_anchor_mismatch";
pub const JOURNAL_PRUNE_LEFTOVER: &str = "journal.prune_leftover";
pub const JOURNAL_TAIL_TRUNCATED: &str = "journal.tail_truncated";
pub const JOURNAL_ANCHOR_DIVERGED: &str = "journal.anchor_diverged";
pub const JOURNAL_REANCHORED: &str = "journal.reanchored";
pub const JOURNAL_LOCAL_ANCHOR_UNREADABLE: &str = "journal.local_anchor_unreadable";
pub const JOURNAL_BAD_ANCHOR_FILE: &str = "journal.bad_anchor_file";
pub const JOURNAL_WALL_CLOCK_BACKWARDS: &str = "journal.wall_clock_backwards";
pub const JOURNAL_MONOTONIC_BACKWARDS: &str = "journal.monotonic_backwards";
pub const JOURNAL_IO: &str = "journal.io";
pub const JOURNAL_LOCKED: &str = "journal.locked";
pub const JOURNAL_WRITER_FAILED: &str = "journal.writer_failed";
pub const JOURNAL_RECORD_TOO_LARGE: &str = "journal.record_too_large";
pub const JOURNAL_SEQ_EXHAUSTED: &str = "journal.seq_exhausted";
pub const JOURNAL_TOO_MANY_SEGMENTS: &str = "journal.too_many_segments";
pub const JOURNAL_ENCODE: &str = "journal.encode";
pub const JOURNAL_INVALID_CONFIG: &str = "journal.invalid_config";
pub const JOURNAL_CHECKPOINT_BODY_RESERVED: &str = "journal.checkpoint_body_reserved";

/// Reasons the UI side gives for not trusting a status it received.
pub const LINK_NO_HANDSHAKE: &str = "link.no_handshake";
pub const LINK_CHALLENGE_MISMATCH: &str = "link.challenge_mismatch";
pub const LINK_CHALLENGE_REUSED: &str = "link.challenge_reused";
pub const LINK_CHALLENGE_UNUSABLE: &str = "link.challenge_unusable";
pub const LINK_REPLAY: &str = "link.replay";
pub const LINK_UNVERIFIED_GENERATION: &str = "link.unverified_generation";

/// The UI host could not encode a message to the service; the connection is dropped.
pub const LINK_ENCODE_FAILED: &str = "link.encode_failed";
/// More messages arrived during a generation check than the host holds back (256); the connection is dropped.
pub const LINK_HELD_OVERFLOW: &str = "link.held_overflow";
/// No `Welcome` arrived within the host's deadline (5 s) after connecting.
pub const LINK_NO_WELCOME: &str = "link.no_welcome";
/// The system random generator failed, so no challenge could be made.
pub const LINK_RANDOM_FAILED: &str = "link.random_failed";
/// The service answered `Hello` with an error other than `unsupported_protocol`; emitted as `link.refused.<IpcErrorCode word>`.
pub const LINK_REFUSED: &str = "link.refused";
/// The window side stopped taking events from the link; the connection is dropped.
pub const LINK_UI_BACKLOG: &str = "link.ui_backlog";
/// More than 16 frames on one connection could not be decoded; the connection is dropped.
pub const LINK_UNDECODABLE_FRAMES: &str = "link.undecodable_frames";

/// The pipe's security descriptor does not admit this user (`ERROR_ACCESS_DENIED`).
pub const PIPE_ACCESS_DENIED: &str = "pipe.access_denied";
/// A framing error (empty or oversized frame): the position in the stream is lost.
pub const PIPE_BAD_FRAME: &str = "pipe.bad_frame";
/// Every instance of the pipe stayed busy until the connect deadline.
pub const PIPE_BUSY: &str = "pipe.busy";
/// The service closed its end of the pipe.
pub const PIPE_CLOSED: &str = "pipe.closed";
/// Opening the pipe failed with an error no other code describes; emitted as `pipe.connect_failed (<error>)`.
pub const PIPE_CONNECT_FAILED: &str = "pipe.connect_failed";
/// The pipe name opened something that is not a pipe.
pub const PIPE_NOT_A_PIPE: &str = "pipe.not_a_pipe";
/// No pipe of that name exists (`ERROR_FILE_NOT_FOUND`): the service is not running.
pub const PIPE_NOT_FOUND: &str = "pipe.not_found";
/// A read from the pipe failed; emitted as `pipe.read_failed (<error>)`.
pub const PIPE_READ_FAILED: &str = "pipe.read_failed";
/// The pipe's server is not the expected one: owner not LocalSystem or Administrators, or an unknown or other server image.
pub const PIPE_SERVER_IDENTITY: &str = "pipe.server_identity";
/// The identity of the pipe's server could not be read, so it cannot be verified.
pub const PIPE_SERVER_UNVERIFIABLE: &str = "pipe.server_unverifiable";
/// A write to the pipe failed or timed out.
pub const PIPE_WRITE_FAILED: &str = "pipe.write_failed";

/// The source samples existing state rather than observing every operation.
pub const SECURITY_SAMPLED: &str = "security.sampled";
/// Some OS security data sources or audit categories are unavailable.
pub const SECURITY_PARTIAL: &str = "security.partial";
/// A Windows event log cannot be read.
pub const SECURITY_LOG_UNAVAILABLE: &str = "security.log_unavailable";
/// Required audit categories are not enabled.
pub const SECURITY_AUDIT_UNAVAILABLE: &str = "security.audit_unavailable";
/// The optional Sysmon source is not installed or enabled.
pub const SECURITY_SYSMON_UNAVAILABLE: &str = "security.sysmon_unavailable";
/// An OS safeguard query failed.
pub const SECURITY_QUERY_FAILED: &str = "security.query_failed";
/// Directory notifications overflowed; some file changes were lost.
pub const SECURITY_WATCH_OVERFLOW: &str = "security.watch_overflow";
/// The operating system denied a security inspection.
pub const SECURITY_ACCESS_DENIED: &str = "security.access_denied";
/// A protection facility is not available on this configuration.
pub const SECURITY_NOT_AVAILABLE: &str = "security.not_available";
/// A security collector reached its bounded capacity.
pub const SECURITY_CAPACITY: &str = "security.capacity";

/// Every code above.
pub const ALL: &[&str] = &[
    OK,
    NOT_SUBSCRIBED,
    NOT_IMPLEMENTED,
    STOPPED,
    FAILED,
    EVENTS_LOST,
    SELFTEST_OVERDUE,
    SELFTEST_FAILED,
    INTEGRITY_UNVERIFIED,
    COVERAGE_HISTORY_UNKNOWN,
    SERVICE_NOT_RUNNING,
    SERVICE_UNCLEAN_STOP,
    SERVICE_STOP_REQUESTED,
    SERVICE_STOP_CONSOLE,
    SERVICE_STOP_SCM,
    SERVICE_STOP_SYSTEM_SHUTDOWN,
    SERVICE_STOP_FATAL,
    OFFER_NOT_ENFORCEABLE,
    PROMPT_ATTRIBUTION_INEXACT,
    PROMPT_OWN_COMPONENT,
    PROMPT_OWN_DATA,
    ETW_ACCESS_DENIED,
    ETW_SESSION_EXISTS,
    ETW_SESSION_STOPPED,
    ETW_INVALID_ARGUMENT,
    ETW_OS_ERROR,
    ETW_CONSUMER_THREAD,
    ETW_EVENTS_LOST,
    ETW_SCHEMA_MISMATCH,
    ETW_DECODE_FAILED,
    WFP_ACCESS_DENIED,
    WFP_ENGINE_UNAVAILABLE,
    WFP_NET_EVENTS_DISABLED,
    WFP_OWNED_BY_ANOTHER_SESSION,
    WFP_OS_ERROR,
    WFP_SCAN_EVENTS_OFF,
    WTS_OS_ERROR,
    JOURNAL_BAD_SCHEMA,
    JOURNAL_MALFORMED_HASH,
    JOURNAL_HASH_MISMATCH,
    JOURNAL_SEQ_GAP,
    JOURNAL_PREV_MISMATCH,
    JOURNAL_UNREADABLE_LINE,
    JOURNAL_NON_CANONICAL_LINE,
    JOURNAL_SEGMENT_NAME_MISMATCH,
    JOURNAL_PRUNE_ANCHOR_UNREADABLE,
    JOURNAL_PRUNE_ANCHOR_MISMATCH,
    JOURNAL_PRUNE_LEFTOVER,
    JOURNAL_TAIL_TRUNCATED,
    JOURNAL_ANCHOR_DIVERGED,
    JOURNAL_REANCHORED,
    JOURNAL_LOCAL_ANCHOR_UNREADABLE,
    JOURNAL_BAD_ANCHOR_FILE,
    JOURNAL_WALL_CLOCK_BACKWARDS,
    JOURNAL_MONOTONIC_BACKWARDS,
    JOURNAL_IO,
    JOURNAL_LOCKED,
    JOURNAL_WRITER_FAILED,
    JOURNAL_RECORD_TOO_LARGE,
    JOURNAL_SEQ_EXHAUSTED,
    JOURNAL_TOO_MANY_SEGMENTS,
    JOURNAL_ENCODE,
    JOURNAL_INVALID_CONFIG,
    JOURNAL_CHECKPOINT_BODY_RESERVED,
    LINK_NO_HANDSHAKE,
    LINK_CHALLENGE_MISMATCH,
    LINK_CHALLENGE_REUSED,
    LINK_CHALLENGE_UNUSABLE,
    LINK_REPLAY,
    LINK_UNVERIFIED_GENERATION,
    LINK_ENCODE_FAILED,
    LINK_HELD_OVERFLOW,
    LINK_NO_WELCOME,
    LINK_RANDOM_FAILED,
    LINK_REFUSED,
    LINK_UI_BACKLOG,
    LINK_UNDECODABLE_FRAMES,
    PIPE_ACCESS_DENIED,
    PIPE_BAD_FRAME,
    PIPE_BUSY,
    PIPE_CLOSED,
    PIPE_CONNECT_FAILED,
    PIPE_NOT_A_PIPE,
    PIPE_NOT_FOUND,
    PIPE_READ_FAILED,
    PIPE_SERVER_IDENTITY,
    PIPE_SERVER_UNVERIFIABLE,
    PIPE_WRITE_FAILED,
    SECURITY_SAMPLED,
    SECURITY_PARTIAL,
    SECURITY_LOG_UNAVAILABLE,
    SECURITY_AUDIT_UNAVAILABLE,
    SECURITY_SYSMON_UNAVAILABLE,
    SECURITY_QUERY_FAILED,
    SECURITY_WATCH_OVERFLOW,
    SECURITY_ACCESS_DENIED,
    SECURITY_NOT_AVAILABLE,
    SECURITY_CAPACITY,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_v3_codes_are_listed_with_their_exact_spelling() {
        let expected = [
            "coverage.history_unknown",
            "service.stop_requested",
            "service.stop_console",
            "service.stop_scm",
            "service.stop_system_shutdown",
            "service.stop_fatal",
            "offer.not_enforceable",
            "pipe.access_denied",
            "pipe.bad_frame",
            "pipe.busy",
            "pipe.closed",
            "pipe.connect_failed",
            "pipe.not_a_pipe",
            "pipe.not_found",
            "pipe.read_failed",
            "pipe.server_identity",
            "pipe.server_unverifiable",
            "pipe.write_failed",
            "link.encode_failed",
            "link.held_overflow",
            "link.no_welcome",
            "link.random_failed",
            "link.refused",
            "link.ui_backlog",
            "link.undecodable_frames",
        ];
        for code in expected {
            assert!(ALL.contains(&code), "{code} is missing from ALL");
        }
        assert_eq!(SERVICE_STOP_SYSTEM_SHUTDOWN, "service.stop_system_shutdown");
        assert_eq!(OFFER_NOT_ENFORCEABLE, "offer.not_enforceable");
    }

    #[test]
    fn the_v4_code_is_listed_with_its_exact_spelling() {
        assert_eq!(WFP_SCAN_EVENTS_OFF, "wfp.scan_events_off");
        assert!(ALL.contains(&"wfp.scan_events_off"));
    }

    #[test]
    fn the_prompt_codes_are_listed_with_their_exact_spelling() {
        for (code, spelled) in [
            (PROMPT_ATTRIBUTION_INEXACT, "prompt.attribution_inexact"),
            (PROMPT_OWN_COMPONENT, "prompt.own_component"),
            (PROMPT_OWN_DATA, "prompt.own_data"),
        ] {
            assert_eq!(code, spelled);
            assert!(ALL.contains(&spelled), "{spelled} is missing from ALL");
        }
    }

    #[test]
    fn codes_are_unique_lowercase_and_dotted_words() {
        let mut seen = std::collections::BTreeSet::new();
        for code in ALL {
            assert!(seen.insert(*code), "duplicate code {code}");
            assert!(!code.is_empty() && code.len() <= 48);
            assert!(
                code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'),
                "{code} has a character outside [a-z0-9_.]"
            );
            assert!(!code.starts_with('.') && !code.ends_with('.') && !code.contains(".."));
        }
    }
}
