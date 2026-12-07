//! The error type of the crate, the mapping from raw WFP return codes, and
//! the mapping from an error to a source-health reason code.
//!
//! # Reason codes ([`WfpError::reason`])
//!
//! The service reports the health of the `wfp` source with a stable code from
//! `r13_model::reason`. This module is the only place where a WFP failure is
//! turned into such a code:
//!
//! | failure | code |
//! |---------|------|
//! | [`WfpError::AccessDenied`] (`ERROR_ACCESS_DENIED` from any call) | `wfp.access_denied` |
//! | [`WfpError::EngineUnavailable`] (the engine could not be opened), and [`WfpError::Api`] with `RPC_S_SERVER_UNAVAILABLE` (1722), `RPC_S_CALL_FAILED` (1726), `EPT_S_NOT_REGISTERED` (1753) or `FWP_E_SESSION_ABORTED` (the engine went away under an open session) | `wfp.engine_unavailable` |
//! | [`WfpError::NetEventsDisabled`] | `wfp.net_events_disabled` |
//! | [`WfpError::OwnedByAnotherSession`] | `wfp.owned_by_another_session` |
//! | [`WfpError::OptionUnconfirmed`] | the code of the failed read it carries |
//! | everything else | `wfp.os_error` |
//!
//! What was exercised: access denied, net events disabled and "owned by
//! another session" are produced from their raw codes by unit tests, and
//! "owned by another session" also by a live test with two sessions. A
//! stopped or restarted Base Filtering Engine was **not** produced in the
//! lab (stopping it would change the configuration of the machine); the four
//! "engine went away" codes are taken from the Windows SDK, not measured.
//!
//! Some errors say something about the *request*, not about the engine: a
//! path that names no file, a refused display name, a filter id that is not
//! ours. [`WfpError::is_usage_error`] tells them apart; they must not be
//! turned into a health state of the source.

use std::fmt;

use r13_model::reason;
use windows::Win32::Foundation as win;

/// Raw return codes this crate interprets. WFP management functions return a
/// `DWORD` that is either a Win32 error code or an `FWP_E_*` HRESULT.
pub(crate) mod code {
    use super::win;

    pub const SUCCESS: u32 = 0;
    pub const FILE_NOT_FOUND: u32 = 2;
    pub const PATH_NOT_FOUND: u32 = 3;
    pub const ACCESS_DENIED: u32 = 5;
    pub const INVALID_PARAMETER: u32 = 87;

    pub const ALREADY_EXISTS: u32 = win::FWP_E_ALREADY_EXISTS.0 as u32;
    pub const FILTER_NOT_FOUND: u32 = win::FWP_E_FILTER_NOT_FOUND.0 as u32;
    pub const PROVIDER_NOT_FOUND: u32 = win::FWP_E_PROVIDER_NOT_FOUND.0 as u32;
    pub const SUBLAYER_NOT_FOUND: u32 = win::FWP_E_SUBLAYER_NOT_FOUND.0 as u32;
    pub const TXN_IN_PROGRESS: u32 = win::FWP_E_TXN_IN_PROGRESS.0 as u32;
    pub const WRONG_SESSION: u32 = win::FWP_E_WRONG_SESSION.0 as u32;
    pub const NET_EVENTS_DISABLED: u32 = win::FWP_E_NET_EVENTS_DISABLED.0 as u32;
    pub const SESSION_ABORTED: u32 = win::FWP_E_SESSION_ABORTED.0 as u32;
    /// `FWP_E_IN_USE`: the object is still referenced (a sublayer that holds
    /// filters). Reported as [`super::WfpError::Api`]; named here for tests.
    #[cfg(test)]
    pub const IN_USE: u32 = win::FWP_E_IN_USE.0 as u32;
    /// `FWP_E_DYNAMIC_SESSION_IN_PROGRESS`: the call is not allowed in a dynamic session.
    #[cfg_attr(not(test), allow(dead_code))]
    pub const DYNAMIC_SESSION_IN_PROGRESS: u32 = win::FWP_E_DYNAMIC_SESSION_IN_PROGRESS.0 as u32;

    /// `RPC_S_SERVER_UNAVAILABLE`: the Base Filtering Engine service does not answer.
    pub const RPC_SERVER_UNAVAILABLE: u32 = 1722;
    /// `RPC_S_CALL_FAILED`: the engine ended while a call was in progress.
    pub const RPC_CALL_FAILED: u32 = 1726;
    /// `EPT_S_NOT_REGISTERED`: the engine's RPC endpoint does not exist (service not running).
    pub const EPT_NOT_REGISTERED: u32 = 1753;

    /// Whether a raw code means that the engine itself is gone, as opposed to
    /// having refused one request.
    pub const fn engine_gone(code: u32) -> bool {
        matches!(code, RPC_SERVER_UNAVAILABLE | RPC_CALL_FAILED | EPT_NOT_REGISTERED | SESSION_ABORTED)
    }
}

/// What is wrong with a path given to [`crate::AppId::from_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathProblem {
    /// The path is empty.
    Empty,
    /// The path is not absolute. A rule for a relative path would depend on
    /// the current directory of whoever created it.
    NotAbsolute,
    /// The path contains a NUL character.
    ContainsNul,
    /// The path is longer than [`crate::MAX_PATH_UNITS`] UTF-16 code units.
    TooLong,
}

/// What is wrong with a filter display name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameProblem {
    /// The name is empty.
    Empty,
    /// The name contains a NUL character.
    ContainsNul,
    /// The name is longer than [`crate::MAX_NAME_UNITS`] UTF-16 code units.
    TooLong,
}

/// What is wrong with a security identifier given as a user scope
/// ([`crate::UserSid::parse`], [`crate::UserSid::from_bytes`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SidProblem {
    /// The text is empty.
    Empty,
    /// The text is longer than [`crate::MAX_SID_TEXT_CHARS`].
    TooLong,
    /// The text is not `S-1-<authority>[-<sub-authority>]...` with numbers
    /// written as Windows writes them.
    Syntax,
    /// The revision is not 1.
    Revision,
    /// The authority is not below 2^48, or a sub-authority does not fit 32
    /// bits.
    OutOfRange,
    /// More than [`crate::MAX_SUB_AUTHORITIES`] sub-authorities.
    TooManySubAuthorities,
    /// A binary SID whose length does not match its sub-authority count.
    Binary,
}

/// Everything that can go wrong in this crate.
///
/// The variants separate conditions a caller is expected to handle
/// (not elevated, net events switched off, file gone, filter gone) from the
/// catch-all [`WfpError::Api`], which carries the raw code of the failed call.
/// No variant carries data taken from network traffic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WfpError {
    /// A WFP call failed with a code that has no dedicated variant. `code` is
    /// the raw return value: a Win32 error code or an `FWP_E_*` HRESULT (see
    /// [`code_name`]).
    Api {
        /// Name of the Windows function that failed.
        call: &'static str,
        /// Its raw return value.
        code: u32,
    },
    /// The caller's token is not allowed to do this (`ERROR_ACCESS_DENIED`).
    /// Adding objects and subscribing to net events need an elevated
    /// administrator.
    AccessDenied {
        /// Name of the Windows function that failed.
        call: &'static str,
    },
    /// The filtering engine could not be opened (`FwpmEngineOpen0` failed
    /// with anything but access denied). The usual cause is that the Base
    /// Filtering Engine service is not running (`EPT_S_NOT_REGISTERED`,
    /// `RPC_S_SERVER_UNAVAILABLE`). Without an engine session nothing can be
    /// restricted and nothing is reported.
    EngineUnavailable {
        /// The raw return value of `FwpmEngineOpen0` (see [`code_name`]).
        code: u32,
    },
    /// A transaction is already open on this engine session
    /// (`FWP_E_TXN_IN_PROGRESS`). A session has at most one.
    TransactionInProgress,
    /// A filter could not be added because the RADAR-13 provider or sublayer
    /// does not exist: [`crate::Engine::ensure_provider_and_sublayer`] was not
    /// called on this engine, or the session that owned them has ended.
    NotPrepared {
        /// Name of the Windows function that failed.
        call: &'static str,
    },
    /// The object belongs to another engine session (`FWP_E_WRONG_SESSION`).
    /// Objects of a dynamic session are private to it: a second session can
    /// neither add a filter under the first session's provider and sublayer
    /// nor delete the first session's filters. In practice this means another
    /// RADAR-13 process holds the engine session.
    OwnedByAnotherSession {
        /// Name of the Windows function that failed.
        call: &'static str,
    },
    /// No filter with this run-time id exists (any more).
    FilterNotFound {
        /// The run-time filter id that was asked for.
        id: u64,
    },
    /// The filter exists but does not belong to the engine's object set (its
    /// provider key is not [`crate::WfpMode::provider_key`] of the engine's
    /// mode): it is another product's, or another RADAR-13 set's. The crate
    /// refuses to delete it.
    ForeignFilter {
        /// The run-time id of the foreign filter.
        id: u64,
    },
    /// The Lab object set may only restrict RADAR-13's own test executables,
    /// recognised by a `target` directory in their path
    /// ([`crate::lab_path_allowed`]). Nothing was changed.
    LabAppRefused {
        /// The NT path of the refused executable.
        path: String,
    },
    /// The operation exists only for a persistent object set (Installed or
    /// Lab), for example [`crate::purge()`]. The objects of the Dev set belong
    /// to their session and end with it.
    NotPersistent {
        /// The set that was named.
        mode: crate::WfpMode,
    },
    /// The engine does not collect net events (`FWP_E_NET_EVENTS_DISABLED`).
    /// The crate never changes engine options; this is reported, not fixed.
    NetEventsDisabled,
    /// The executable does not exist at the given path, so no application
    /// identifier can be derived for it.
    ImageNotFound {
        /// The path as the caller gave it.
        path: String,
    },
    /// The path cannot be used for an application identifier.
    InvalidPath {
        /// What is wrong with the path.
        reason: PathProblem,
    },
    /// The filter display name was refused.
    InvalidName {
        /// What is wrong with the name.
        reason: NameProblem,
    },
    /// The security identifier of a user scope was refused.
    InvalidSid {
        /// What is wrong with the SID.
        reason: SidProblem,
    },
    /// More own filters exist than [`crate::MAX_LISTED_FILTERS`]; the listing
    /// is refused rather than silently truncated.
    TooManyFilters {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// More targets (application and scope) were named than
    /// [`crate::MAX_BLOCKED_APPS`]. Nothing was changed: a block set is
    /// applied whole or not at all.
    TooManyApps {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// The engine returned data that violates its own contract (a null
    /// pointer where an object was promised, an impossible size).
    MalformedReply {
        /// Name of the Windows function that failed.
        call: &'static str,
    },
    /// An engine option was written, but reading it back gave another value
    /// (see [`crate::Engine::set_port_scan_drop_events`]). Another program
    /// may have changed it at the same moment; the value now in force is
    /// `found`, not the one written.
    OptionNotApplied {
        /// SDK name of the option (`FWPM_ENGINE_*`).
        option: &'static str,
        /// The value that was written.
        expected: u32,
        /// The value read back.
        found: u32,
    },
    /// An engine option was written and the engine **accepted** the write,
    /// but the value could not be read back, not even through a fresh
    /// session (see [`crate::Engine::set_port_scan_drop_events`], step 5).
    /// The option most likely holds `written` now; nobody has seen it.
    /// [`WfpError::code`] and [`WfpError::reason`] describe the failed read.
    OptionUnconfirmed {
        /// SDK name of the option (`FWPM_ENGINE_*`).
        option: &'static str,
        /// The value read before the write.
        before: u32,
        /// The value that was written.
        written: u32,
        /// Why reading it back failed.
        read_back: Box<WfpError>,
    },
}

impl WfpError {
    /// The raw WFP/Win32 code, for the variants that carry or imply one.
    pub fn code(&self) -> Option<u32> {
        match self {
            WfpError::Api { code, .. } | WfpError::EngineUnavailable { code } => Some(*code),
            WfpError::AccessDenied { .. } => Some(code::ACCESS_DENIED),
            WfpError::TransactionInProgress => Some(code::TXN_IN_PROGRESS),
            WfpError::OwnedByAnotherSession { .. } => Some(code::WRONG_SESSION),
            WfpError::NetEventsDisabled => Some(code::NET_EVENTS_DISABLED),
            WfpError::FilterNotFound { .. } => Some(code::FILTER_NOT_FOUND),
            WfpError::OptionUnconfirmed { read_back, .. } => read_back.code(),
            _ => None,
        }
    }

    /// The source-health reason code for this failure: one of the five
    /// `wfp.*` constants of `r13_model::reason`. See the table in the
    /// [module documentation](self).
    ///
    /// The function is total so that a caller never has to invent a code,
    /// but for a [usage error](WfpError::is_usage_error) the answer
    /// (`wfp.os_error`) says nothing about the engine and must not be
    /// reported as its health.
    pub fn reason(&self) -> &'static str {
        match self {
            WfpError::AccessDenied { .. } => reason::WFP_ACCESS_DENIED,
            WfpError::EngineUnavailable { .. } => reason::WFP_ENGINE_UNAVAILABLE,
            WfpError::Api { code, .. } if code::engine_gone(*code) => reason::WFP_ENGINE_UNAVAILABLE,
            WfpError::NetEventsDisabled => reason::WFP_NET_EVENTS_DISABLED,
            WfpError::OwnedByAnotherSession { .. } => reason::WFP_OWNED_BY_ANOTHER_SESSION,
            WfpError::OptionUnconfirmed { read_back, .. } => read_back.reason(),
            _ => reason::WFP_OS_ERROR,
        }
    }

    /// Whether the error describes the request (a path, a display name, a
    /// user SID, a filter id, the number of applications, the order of
    /// calls) and not the state of the filtering engine.
    ///
    /// True for [`WfpError::InvalidPath`], [`WfpError::InvalidName`],
    /// [`WfpError::InvalidSid`], [`WfpError::ImageNotFound`],
    /// [`WfpError::FilterNotFound`],
    /// [`WfpError::ForeignFilter`], [`WfpError::TooManyApps`],
    /// [`WfpError::TransactionInProgress`], [`WfpError::NotPrepared`],
    /// [`WfpError::LabAppRefused`] and [`WfpError::NotPersistent`].
    /// Such an error is reported to whoever made the request; the source
    /// keeps the health it had.
    pub fn is_usage_error(&self) -> bool {
        matches!(
            self,
            WfpError::InvalidPath { .. }
                | WfpError::InvalidName { .. }
                | WfpError::InvalidSid { .. }
                | WfpError::ImageNotFound { .. }
                | WfpError::FilterNotFound { .. }
                | WfpError::ForeignFilter { .. }
                | WfpError::TooManyApps { .. }
                | WfpError::TransactionInProgress
                | WfpError::NotPrepared { .. }
                | WfpError::LabAppRefused { .. }
                | WfpError::NotPersistent { .. }
        )
    }
}

/// Symbolic name of a raw WFP return code, for the codes this crate is likely
/// to meet. Returns `None` for anything else; the numeric value is always
/// available in [`WfpError::Api`].
pub fn code_name(code: u32) -> Option<&'static str> {
    const NAMES: [(u32, &str); 27] = [
        (2, "ERROR_FILE_NOT_FOUND"),
        (3, "ERROR_PATH_NOT_FOUND"),
        (5, "ERROR_ACCESS_DENIED"),
        (87, "ERROR_INVALID_PARAMETER"),
        (1722, "RPC_S_SERVER_UNAVAILABLE"),
        (1726, "RPC_S_CALL_FAILED"),
        (1753, "EPT_S_NOT_REGISTERED"),
        (win::FWP_E_CONDITION_NOT_FOUND.0 as u32, "FWP_E_CONDITION_NOT_FOUND"),
        (win::FWP_E_FILTER_NOT_FOUND.0 as u32, "FWP_E_FILTER_NOT_FOUND"),
        (win::FWP_E_LAYER_NOT_FOUND.0 as u32, "FWP_E_LAYER_NOT_FOUND"),
        (win::FWP_E_PROVIDER_NOT_FOUND.0 as u32, "FWP_E_PROVIDER_NOT_FOUND"),
        (win::FWP_E_SUBLAYER_NOT_FOUND.0 as u32, "FWP_E_SUBLAYER_NOT_FOUND"),
        (win::FWP_E_NOT_FOUND.0 as u32, "FWP_E_NOT_FOUND"),
        (win::FWP_E_ALREADY_EXISTS.0 as u32, "FWP_E_ALREADY_EXISTS"),
        (win::FWP_E_IN_USE.0 as u32, "FWP_E_IN_USE"),
        (win::FWP_E_DYNAMIC_SESSION_IN_PROGRESS.0 as u32, "FWP_E_DYNAMIC_SESSION_IN_PROGRESS"),
        (win::FWP_E_WRONG_SESSION.0 as u32, "FWP_E_WRONG_SESSION"),
        (win::FWP_E_NO_TXN_IN_PROGRESS.0 as u32, "FWP_E_NO_TXN_IN_PROGRESS"),
        (win::FWP_E_TXN_IN_PROGRESS.0 as u32, "FWP_E_TXN_IN_PROGRESS"),
        (win::FWP_E_TXN_ABORTED.0 as u32, "FWP_E_TXN_ABORTED"),
        (win::FWP_E_SESSION_ABORTED.0 as u32, "FWP_E_SESSION_ABORTED"),
        (win::FWP_E_INCOMPATIBLE_TXN.0 as u32, "FWP_E_INCOMPATIBLE_TXN"),
        (win::FWP_E_TIMEOUT.0 as u32, "FWP_E_TIMEOUT"),
        (win::FWP_E_NET_EVENTS_DISABLED.0 as u32, "FWP_E_NET_EVENTS_DISABLED"),
        (win::FWP_E_LIFETIME_MISMATCH.0 as u32, "FWP_E_LIFETIME_MISMATCH"),
        (win::FWP_E_INVALID_WEIGHT.0 as u32, "FWP_E_INVALID_WEIGHT"),
        (win::FWP_E_INVALID_PARAMETER.0 as u32, "FWP_E_INVALID_PARAMETER"),
    ];
    NAMES.iter().find(|(c, _)| *c == code).map(|(_, name)| *name)
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WfpError::Api { call, code } => match code_name(*code) {
                Some(name) => write!(f, "{call} failed: {name} (0x{code:08X})"),
                None => write!(f, "{call} failed with code 0x{code:08X}"),
            },
            WfpError::AccessDenied { call } => {
                write!(f, "{call} was denied: an elevated administrator token is required")
            }
            WfpError::EngineUnavailable { code } => match code_name(*code) {
                Some(name) => write!(f, "the filtering engine could not be opened: {name} (0x{code:08X})"),
                None => write!(f, "the filtering engine could not be opened: code 0x{code:08X}"),
            },
            WfpError::TransactionInProgress => f.write_str("a transaction is already open on this engine session"),
            WfpError::NotPrepared { call } => {
                write!(f, "{call} failed: the RADAR-13 provider or sublayer does not exist in the engine")
            }
            WfpError::OwnedByAnotherSession { call } => {
                write!(f, "{call} failed: the object belongs to another engine session")
            }
            WfpError::FilterNotFound { id } => write!(f, "filter {id} does not exist"),
            WfpError::ForeignFilter { id } => {
                write!(f, "filter {id} does not belong to this RADAR-13 object set and will not be touched")
            }
            WfpError::LabAppRefused { path } => {
                write!(f, "the lab object set only restricts executables under a `target` directory: {path}")
            }
            WfpError::NotPersistent { mode } => {
                write!(f, "the {mode} object set is not persistent; its objects end with their session")
            }
            WfpError::NetEventsDisabled => f.write_str("the filtering engine does not collect net events"),
            WfpError::ImageNotFound { path } => write!(f, "executable not found: {path}"),
            WfpError::InvalidPath { reason } => write!(f, "path refused: {reason:?}"),
            WfpError::InvalidName { reason } => write!(f, "display name refused: {reason:?}"),
            WfpError::InvalidSid { reason } => write!(f, "user SID refused: {reason:?}"),
            WfpError::TooManyFilters { limit } => write!(f, "more than {limit} own filters exist; listing refused"),
            WfpError::TooManyApps { limit } => {
                write!(f, "more than {limit} block targets (application and scope) named; nothing was changed")
            }
            WfpError::MalformedReply { call } => write!(f, "{call} returned data that violates the WFP contract"),
            WfpError::OptionNotApplied { option, expected, found } => {
                write!(f, "{option} was written as 0x{expected:08X} but reads back as 0x{found:08X}")
            }
            WfpError::OptionUnconfirmed { option, before, written, read_back } => write!(
                f,
                "{option} was written as 0x{written:08X} (was 0x{before:08X}) but could not be read back: {read_back}"
            ),
        }
    }
}

impl std::error::Error for WfpError {}

/// Turns the return value of a WFP call into a `Result`, giving the common
/// conditions their dedicated variants.
pub(crate) fn check(call: &'static str, result: u32) -> Result<(), WfpError> {
    match result {
        code::SUCCESS => Ok(()),
        code::ACCESS_DENIED => Err(WfpError::AccessDenied { call }),
        code::TXN_IN_PROGRESS => Err(WfpError::TransactionInProgress),
        code::WRONG_SESSION => Err(WfpError::OwnedByAnotherSession { call }),
        code::NET_EVENTS_DISABLED => Err(WfpError::NetEventsDisabled),
        other => Err(WfpError::Api { call, code: other }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_maps_success_and_dedicated_codes() {
        assert_eq!(check("X", 0), Ok(()));
        assert_eq!(check("X", 5), Err(WfpError::AccessDenied { call: "X" }));
        assert_eq!(check("X", 0x8032_000E), Err(WfpError::TransactionInProgress));
        assert_eq!(check("X", 0x8032_0013), Err(WfpError::NetEventsDisabled));
        assert_eq!(check("X", 0x8032_000C), Err(WfpError::OwnedByAnotherSession { call: "X" }));
        assert_eq!(check("X", 0x8032_0009), Err(WfpError::Api { call: "X", code: 0x8032_0009 }));
        assert_eq!(check("X", u32::MAX), Err(WfpError::Api { call: "X", code: u32::MAX }));
    }

    #[test]
    fn code_constants_have_the_documented_values() {
        assert_eq!(code::ALREADY_EXISTS, 0x8032_0009);
        assert_eq!(code::FILTER_NOT_FOUND, 0x8032_0003);
        assert_eq!(code::PROVIDER_NOT_FOUND, 0x8032_0005);
        assert_eq!(code::SUBLAYER_NOT_FOUND, 0x8032_0007);
        assert_eq!(code::TXN_IN_PROGRESS, 0x8032_000E);
        assert_eq!(code::WRONG_SESSION, 0x8032_000C);
        assert_eq!(code::NET_EVENTS_DISABLED, 0x8032_0013);
        assert_eq!(code::DYNAMIC_SESSION_IN_PROGRESS, 0x8032_000B);
        assert_eq!(code::IN_USE, 0x8032_000A);
        assert_eq!(code_name(code::IN_USE), Some("FWP_E_IN_USE"));
        assert_eq!(code_name(code::DYNAMIC_SESSION_IN_PROGRESS), Some("FWP_E_DYNAMIC_SESSION_IN_PROGRESS"));
        assert_eq!(code::INVALID_PARAMETER, 87);
        assert_eq!(code::FILE_NOT_FOUND, 2);
        assert_eq!(code::PATH_NOT_FOUND, 3);
    }

    #[test]
    fn names_known_codes_and_only_those() {
        assert_eq!(code_name(0x8032_0009), Some("FWP_E_ALREADY_EXISTS"));
        assert_eq!(code_name(5), Some("ERROR_ACCESS_DENIED"));
        assert_eq!(code_name(0x8032_000C), Some("FWP_E_WRONG_SESSION"));
        assert_eq!(code_name(0), None);
        assert_eq!(code_name(0xDEAD_BEEF), None);
    }

    #[test]
    fn display_mentions_call_and_code() {
        let known = WfpError::Api { call: "FwpmFilterAdd0", code: 0x8032_0009 }.to_string();
        assert_eq!(known, "FwpmFilterAdd0 failed: FWP_E_ALREADY_EXISTS (0x80320009)");
        let unknown = WfpError::Api { call: "FwpmFilterAdd0", code: 0x1234 }.to_string();
        assert_eq!(unknown, "FwpmFilterAdd0 failed with code 0x00001234");
        assert!(WfpError::ForeignFilter { id: 77 }.to_string().contains("77"));
        assert_eq!(WfpError::InvalidSid { reason: SidProblem::TooLong }.to_string(), "user SID refused: TooLong");
        assert!(WfpError::ImageNotFound { path: r"C:\x.exe".into() }.to_string().contains(r"C:\x.exe"));
        // Every variant renders without panicking and is non-empty.
        for e in [
            WfpError::AccessDenied { call: "A" },
            WfpError::TransactionInProgress,
            WfpError::NotPrepared { call: "A" },
            WfpError::OwnedByAnotherSession { call: "A" },
            WfpError::FilterNotFound { id: 1 },
            WfpError::NetEventsDisabled,
            WfpError::InvalidPath { reason: PathProblem::NotAbsolute },
            WfpError::InvalidName { reason: NameProblem::TooLong },
            WfpError::InvalidSid { reason: SidProblem::Syntax },
            WfpError::TooManyFilters { limit: 3 },
            WfpError::TooManyApps { limit: 3 },
            WfpError::MalformedReply { call: "A" },
            WfpError::OptionNotApplied { option: "O", expected: 1, found: 2 },
        ] {
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(
            WfpError::NotPersistent { mode: crate::WfpMode::Dev }.to_string(),
            "the dev object set is not persistent; its objects end with their session"
        );
        assert!(WfpError::LabAppRefused { path: r"\device\x\y.exe".into() }.to_string().ends_with(r"\device\x\y.exe"));
        assert_eq!(
            WfpError::OptionNotApplied { option: "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS", expected: 0x20, found: 0 }
                .to_string(),
            "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS was written as 0x00000020 but reads back as 0x00000000"
        );
        assert_eq!(
            WfpError::OptionUnconfirmed {
                option: "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS",
                before: 0,
                written: 0x20,
                read_back: Box::new(WfpError::EngineUnavailable { code: 1753 }),
            }
            .to_string(),
            "FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS was written as 0x00000020 (was 0x00000000) but could not be \
             read back: the filtering engine could not be opened: EPT_S_NOT_REGISTERED (0x000006D9)"
        );
        assert_eq!(
            WfpError::EngineUnavailable { code: 1753 }.to_string(),
            "the filtering engine could not be opened: EPT_S_NOT_REGISTERED (0x000006D9)"
        );
        assert_eq!(
            WfpError::EngineUnavailable { code: 0x1234 }.to_string(),
            "the filtering engine could not be opened: code 0x00001234"
        );
    }

    #[test]
    fn code_accessor() {
        assert_eq!(WfpError::Api { call: "A", code: 9 }.code(), Some(9));
        assert_eq!(WfpError::AccessDenied { call: "A" }.code(), Some(5));
        assert_eq!(WfpError::NetEventsDisabled.code(), Some(0x8032_0013));
        assert_eq!(WfpError::TransactionInProgress.code(), Some(0x8032_000E));
        assert_eq!(WfpError::FilterNotFound { id: 1 }.code(), Some(0x8032_0003));
        assert_eq!(WfpError::OwnedByAnotherSession { call: "A" }.code(), Some(0x8032_000C));
        assert_eq!(WfpError::ForeignFilter { id: 1 }.code(), None);
        assert_eq!(WfpError::EngineUnavailable { code: 1753 }.code(), Some(1753));
        assert_eq!(WfpError::TooManyApps { limit: 1 }.code(), None);
        let unconfirmed = |read_back| WfpError::OptionUnconfirmed { option: "O", before: 0, written: 0x20, read_back };
        assert_eq!(unconfirmed(Box::new(WfpError::EngineUnavailable { code: 1753 })).code(), Some(1753));
        assert_eq!(unconfirmed(Box::new(WfpError::MalformedReply { call: "A" })).code(), None);
    }

    #[test]
    fn reason_codes_come_from_the_model_vocabulary() {
        let cases = [
            (WfpError::AccessDenied { call: "FwpmFilterAdd0" }, reason::WFP_ACCESS_DENIED),
            (WfpError::EngineUnavailable { code: 1753 }, reason::WFP_ENGINE_UNAVAILABLE),
            (WfpError::EngineUnavailable { code: 0xDEAD_BEEF }, reason::WFP_ENGINE_UNAVAILABLE),
            (WfpError::Api { call: "FwpmFilterAdd0", code: 1722 }, reason::WFP_ENGINE_UNAVAILABLE),
            (WfpError::Api { call: "FwpmFilterAdd0", code: 1726 }, reason::WFP_ENGINE_UNAVAILABLE),
            (WfpError::Api { call: "FwpmFilterAdd0", code: 1753 }, reason::WFP_ENGINE_UNAVAILABLE),
            (
                WfpError::Api { call: "FwpmTransactionCommit0", code: code::SESSION_ABORTED },
                reason::WFP_ENGINE_UNAVAILABLE,
            ),
            (WfpError::NetEventsDisabled, reason::WFP_NET_EVENTS_DISABLED),
            (WfpError::OwnedByAnotherSession { call: "FwpmFilterAdd0" }, reason::WFP_OWNED_BY_ANOTHER_SESSION),
            (WfpError::Api { call: "FwpmFilterAdd0", code: 0x8032_0009 }, reason::WFP_OS_ERROR),
            (WfpError::MalformedReply { call: "FwpmFilterEnum0" }, reason::WFP_OS_ERROR),
            (WfpError::TooManyFilters { limit: 1 }, reason::WFP_OS_ERROR),
            (WfpError::TransactionInProgress, reason::WFP_OS_ERROR),
            (WfpError::OptionNotApplied { option: "O", expected: 0x20, found: 0 }, reason::WFP_OS_ERROR),
            (
                WfpError::OptionUnconfirmed {
                    option: "O",
                    before: 0,
                    written: 0x20,
                    read_back: Box::new(WfpError::AccessDenied { call: "FwpmEngineGetOption0" }),
                },
                reason::WFP_ACCESS_DENIED,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.reason(), expected, "{error:?}");
            assert!(reason::ALL.contains(&error.reason()), "{error:?} maps outside the vocabulary");
        }
        // The same mapping reached from raw return codes.
        assert_eq!(check("X", 5).unwrap_err().reason(), reason::WFP_ACCESS_DENIED);
        assert_eq!(check("X", 0x8032_0013).unwrap_err().reason(), reason::WFP_NET_EVENTS_DISABLED);
        assert_eq!(check("X", 0x8032_000C).unwrap_err().reason(), reason::WFP_OWNED_BY_ANOTHER_SESSION);
        assert_eq!(check("X", 1722).unwrap_err().reason(), reason::WFP_ENGINE_UNAVAILABLE);
        assert_eq!(check("X", 0x8032_0002).unwrap_err().reason(), reason::WFP_OS_ERROR);
    }

    #[test]
    fn engine_gone_codes_are_the_documented_four() {
        assert_eq!(code::SESSION_ABORTED, 0x8032_0010);
        for gone in [1722, 1726, 1753, code::SESSION_ABORTED] {
            assert!(code::engine_gone(gone), "{gone}");
        }
        for other in [0, 5, 87, code::WRONG_SESSION, code::TXN_IN_PROGRESS, code::NET_EVENTS_DISABLED, u32::MAX] {
            assert!(!code::engine_gone(other), "{other}");
        }
    }

    #[test]
    fn usage_errors_are_told_apart_from_engine_failures() {
        for usage in [
            WfpError::InvalidPath { reason: PathProblem::Empty },
            WfpError::InvalidName { reason: NameProblem::Empty },
            WfpError::InvalidSid { reason: SidProblem::Revision },
            WfpError::ImageNotFound { path: r"C:\x.exe".into() },
            WfpError::FilterNotFound { id: 1 },
            WfpError::ForeignFilter { id: 1 },
            WfpError::TooManyApps { limit: 1 },
            WfpError::TransactionInProgress,
            WfpError::NotPrepared { call: "A" },
            WfpError::LabAppRefused { path: r"\device\x\y.exe".into() },
            WfpError::NotPersistent { mode: crate::WfpMode::Dev },
        ] {
            assert!(usage.is_usage_error(), "{usage:?}");
            assert_eq!(usage.reason(), reason::WFP_OS_ERROR, "{usage:?}");
        }
        for engine in [
            WfpError::Api { call: "A", code: 1 },
            WfpError::AccessDenied { call: "A" },
            WfpError::EngineUnavailable { code: 1753 },
            WfpError::OwnedByAnotherSession { call: "A" },
            WfpError::NetEventsDisabled,
            WfpError::TooManyFilters { limit: 1 },
            WfpError::MalformedReply { call: "A" },
            WfpError::OptionNotApplied { option: "O", expected: 0x20, found: 0 },
            WfpError::OptionUnconfirmed {
                option: "O",
                before: 0,
                written: 0x20,
                read_back: Box::new(WfpError::InvalidName { reason: NameProblem::Empty }),
            },
        ] {
            assert!(!engine.is_usage_error(), "{engine:?}");
        }
    }

    #[test]
    fn is_a_std_error() {
        fn takes_error(_: &dyn std::error::Error) {}
        takes_error(&WfpError::NetEventsDisabled);
    }
}
