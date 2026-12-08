//! Machine-readable export of every closed vocabulary of the model.
//!
//! The UI localises words it receives from the service (reason codes, enum
//! values) and the documentation explains them. Both keep dictionaries of
//! their own; [`vocabulary`] is what those dictionaries are checked against,
//! so a word added or renamed here shows up as a failing check there instead
//! of as an untranslated word on the screen.
//!
//! # The JSON file
//!
//! The example `dump_vocabulary` writes [`vocabulary`] as pretty-printed
//! JSON with a trailing line feed to `lab/results/catalog/vocabulary.json`:
//!
//! ```text
//! ./tools/dev/cargo.cmd run -p r13-model --example dump_vocabulary
//! ```
//!
//! The file is kept in the repository for the front-end tests and the
//! documentation. A unit test of this module fails when the file differs
//! from what the example writes (line ends `CRLF` and `LF` are treated as
//! equal), so the file cannot silently fall behind the code.
//!
//! # Structure (version 2)
//!
//! One JSON object; every member except `version` is an array of strings,
//! each exactly as serde writes the value on the wire and in the journal:
//!
//! | member | source | order |
//! |---|---|---|
//! | `version` | [`VOCABULARY_VERSION`] | |
//! | `reason_codes` | [`crate::reason::ALL`] | as listed there |
//! | `link_freshness` | [`crate::LinkFreshness::ALL`] | documentation order |
//! | `ipc_error_codes` | [`crate::IpcErrorCode::ALL`] | declaration order |
//! | `verdict_reasons` | [`crate::VerdictReason::ALL`] | declaration order |
//! | `prompt_closed_reasons` | [`crate::PromptClosedReason::ALL`] | declaration order |
//! | `prompt_timings` | [`crate::PromptTiming::ALL`] | declaration order |
//! | `source_ids` | [`crate::SourceId::ALL`] | declaration order |
//! | `source_states` | [`crate::SourceState::ALL`] | declaration order |
//! | `capabilities` | [`crate::Capability::ALL`] | declaration order |
//! | `enforcements` | [`crate::Enforcement::ALL`] | weakest first |
//! | `clipboard_write_classes` | [`crate::ClipboardWriteClass::ALL`] | declaration order |
//! | `session_states` | [`crate::SessionState::ALL`] | declaration order |
//! | `net_scopes` | [`crate::NetScope::ALL`] | declaration order |
//!
//! [`VOCABULARY_VERSION`] changes when a member is added, renamed or
//! removed; a new word in a list is not a new version. History: 1 = model
//! v3; 2 = model v4 added the member `net_scopes` (and the words
//! `wfp_inbound` and `wfp.scan_events_off` in existing lists).
//!
//! # What the file does NOT say
//!
//! It lists words, not their meaning: the meaning of each word is the
//! rustdoc of its constant or variant. The order of a list is not a
//! precedence (for verdict reasons see [`crate::VerdictReason`]). Words a
//! peer composes at run time around a code (the suffixes described in
//! [`crate::reason`]) are not listed.

use serde::Serialize;

use crate::{
    Capability, ClipboardWriteClass, Enforcement, IpcErrorCode, LinkFreshness, NetScope, PromptClosedReason,
    PromptTiming, SessionState, SourceId, SourceState, VerdictReason, reason,
};

/// Version of the [`Vocabulary`] structure. Bumped when a member is added,
/// renamed or removed; adding a word does not change it.
pub const VOCABULARY_VERSION: u32 = 2;

/// Path of the exported file relative to the repository root.
pub const VOCABULARY_FILE: &str = "lab/results/catalog/vocabulary.json";

/// Every closed vocabulary of the model. See the [module documentation](self).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Vocabulary {
    /// [`VOCABULARY_VERSION`].
    pub version: u32,
    /// [`reason::ALL`].
    pub reason_codes: Vec<&'static str>,
    pub link_freshness: Vec<LinkFreshness>,
    pub ipc_error_codes: Vec<IpcErrorCode>,
    pub verdict_reasons: Vec<VerdictReason>,
    pub prompt_closed_reasons: Vec<PromptClosedReason>,
    pub prompt_timings: Vec<PromptTiming>,
    pub source_ids: Vec<SourceId>,
    pub source_states: Vec<SourceState>,
    pub capabilities: Vec<Capability>,
    pub enforcements: Vec<Enforcement>,
    pub clipboard_write_classes: Vec<ClipboardWriteClass>,
    pub session_states: Vec<SessionState>,
    /// [`NetScope::ALL`] (since version 2).
    pub net_scopes: Vec<NetScope>,
}

/// The vocabulary of this build. Deterministic: two calls give equal values.
pub fn vocabulary() -> Vocabulary {
    Vocabulary {
        version: VOCABULARY_VERSION,
        reason_codes: reason::ALL.to_vec(),
        link_freshness: LinkFreshness::ALL.to_vec(),
        ipc_error_codes: IpcErrorCode::ALL.to_vec(),
        verdict_reasons: VerdictReason::ALL.to_vec(),
        prompt_closed_reasons: PromptClosedReason::ALL.to_vec(),
        prompt_timings: PromptTiming::ALL.to_vec(),
        source_ids: SourceId::ALL.to_vec(),
        source_states: SourceState::ALL.to_vec(),
        capabilities: Capability::ALL.to_vec(),
        enforcements: Enforcement::ALL.to_vec(),
        clipboard_write_classes: ClipboardWriteClass::ALL.to_vec(),
        session_states: SessionState::ALL.to_vec(),
        net_scopes: NetScope::ALL.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The file the example writes, relative to this crate.
    const JSON_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lab/results/catalog/vocabulary.json");

    /// Every value of `T` must be listed: the exhaustive matches below fail
    /// to compile when a variant is added, and the count catches a variant
    /// listed twice or left out of `ALL`.
    fn assert_complete<T: Serialize>(name: &str, values: &[T], declared: usize) {
        let words: BTreeSet<String> = values.iter().map(|v| serde_json::to_string(v).unwrap()).collect();
        assert_eq!(words.len(), values.len(), "{name}: a word is listed twice");
        assert_eq!(values.len(), declared, "{name}: ALL does not list every variant");
    }

    #[test]
    fn every_list_is_complete_and_unique() {
        let v = vocabulary();
        // Exhaustive matches: each arm count is the number of variants.
        let count_enforcement = |e: Enforcement| match e {
            Enforcement::None
            | Enforcement::Observe
            | Enforcement::Warn
            | Enforcement::RestrictAfter
            | Enforcement::PreventBefore => 5,
        };
        let count_state = |s: SourceState| match s {
            SourceState::Working
            | SourceState::Partial
            | SourceState::Stale
            | SourceState::Unavailable
            | SourceState::IntegrityUnverified => 5,
        };
        let count_class = |c: ClipboardWriteClass| match c {
            ClipboardWriteClass::Write
            | ClipboardWriteClass::Render
            | ClipboardWriteClass::SynthesizedByRead
            | ClipboardWriteClass::SuspectedRewrite
            | ClipboardWriteClass::Denied => 5,
        };
        let count_session = |s: SessionState| match s {
            SessionState::Active
            | SessionState::Connected
            | SessionState::Disconnected
            | SessionState::Listening
            | SessionState::Idle
            | SessionState::Other
            | SessionState::Ended => 7,
        };
        let count_timing = |t: PromptTiming| match t {
            PromptTiming::Before | PromptTiming::After | PromptTiming::Suspicion | PromptTiming::ProtectionProblem => 4,
        };
        let count_closed = |r: PromptClosedReason| match r {
            PromptClosedReason::Answered
            | PromptClosedReason::Expired
            | PromptClosedReason::Withdrawn
            | PromptClosedReason::Evicted
            | PromptClosedReason::Rejected => 5,
        };
        let count_source = |s: SourceId| match s {
            SourceId::Win32kClipboard
            | SourceId::Win32kKeyboard
            | SourceId::KernelProcess
            | SourceId::Wts
            | SourceId::Wfp
            | SourceId::WfpInbound
            | SourceId::Journal
            | SourceId::OsProtection
            | SourceId::Persistence
            | SourceId::WindowsSecurity
            | SourceId::SystemMonitor
            | SourceId::ProcessAccess
            | SourceId::FileActivity
            | SourceId::ProcessExecution => 14,
        };
        let count_scope = |s: NetScope| match s {
            NetScope::Lan | NetScope::Internet => 2,
        };
        let count_capability = |c: Capability| match c {
            Capability::Net
            | Capability::ClipRead
            | Capability::ClipWrite
            | Capability::Screen
            | Capability::KbdHook
            | Capability::KbdPoll
            | Capability::KbdRaw
            | Capability::Remote
            | Capability::Camera
            | Capability::Microphone
            | Capability::Autorun => 11,
        };
        assert_complete("enforcements", &v.enforcements, count_enforcement(Enforcement::Warn));
        assert_complete("source_states", &v.source_states, count_state(SourceState::Working));
        assert_complete("clipboard_write_classes", &v.clipboard_write_classes, count_class(ClipboardWriteClass::Write));
        assert_complete("session_states", &v.session_states, count_session(SessionState::Ended));
        assert_complete("prompt_timings", &v.prompt_timings, count_timing(PromptTiming::After));
        assert_complete("prompt_closed_reasons", &v.prompt_closed_reasons, count_closed(PromptClosedReason::Expired));
        assert_complete("source_ids", &v.source_ids, count_source(SourceId::Wts));
        assert_complete("net_scopes", &v.net_scopes, count_scope(NetScope::Lan));
        assert_complete("capabilities", &v.capabilities, count_capability(Capability::Net));
        // These three have exhaustive matches in their own modules' tests.
        assert_complete("ipc_error_codes", &v.ipc_error_codes, 16);
        assert_complete("verdict_reasons", &v.verdict_reasons, 7);
        assert_complete("link_freshness", &v.link_freshness, 6);
        assert_complete("reason_codes", &v.reason_codes, reason::ALL.len());

        for (i, state) in v.source_states.iter().enumerate() {
            assert_eq!(*state as usize, i, "declaration order");
        }
        for (i, class) in v.clipboard_write_classes.iter().enumerate() {
            assert_eq!(*class as usize, i, "declaration order");
        }
        for (i, code) in v.ipc_error_codes.iter().enumerate() {
            assert_eq!(*code as usize, i, "declaration order");
        }
        for (i, reason) in v.verdict_reasons.iter().enumerate() {
            assert_eq!(*reason as usize, i, "declaration order");
        }
        for (i, scope) in v.net_scopes.iter().enumerate() {
            assert_eq!(*scope as usize, i, "declaration order");
        }
        for (i, source) in v.source_ids.iter().enumerate() {
            assert_eq!(source.index(), i, "declaration order");
        }
        assert!(v.enforcements.windows(2).all(|w| w[0] < w[1]), "weakest first");
        assert_eq!(vocabulary(), v, "deterministic");
    }

    #[test]
    fn the_json_shape_is_stable() {
        let json = serde_json::to_value(vocabulary()).unwrap();
        let object = json.as_object().unwrap();
        let members: Vec<&str> = object.keys().map(String::as_str).collect();
        assert_eq!(members.len(), 14);
        assert_eq!(json["version"], 2);
        assert_eq!(json["reason_codes"][0], "ok");
        assert_eq!(json["link_freshness"][1], "no_heartbeat");
        assert_eq!(json["ipc_error_codes"][1], "invalid_request");
        assert_eq!(json["verdict_reasons"][4], "signer_unknown");
        assert_eq!(json["prompt_closed_reasons"][0], "answered");
        assert_eq!(json["prompt_timings"][3], "protection_problem");
        assert_eq!(json["source_ids"][0], "win32k_clipboard");
        assert_eq!(json["source_ids"][5], "wfp_inbound");
        assert_eq!(json["net_scopes"][0], "lan");
        assert_eq!(json["net_scopes"][1], "internet");
        assert!(json["reason_codes"].as_array().unwrap().iter().any(|code| code == "wfp.scan_events_off"));
        assert_eq!(json["source_states"][4], "integrity_unverified");
        assert_eq!(json["capabilities"][1], "clip.read");
        assert_eq!(json["enforcements"][3], "restrict_after");
        assert_eq!(json["clipboard_write_classes"][3], "suspected_rewrite");
        assert_eq!(json["session_states"][6], "ended");
        // Every member but `version` is a list of strings.
        for (name, value) in object {
            if name != "version" {
                let list = value.as_array().unwrap();
                assert!(!list.is_empty() && list.iter().all(|w| w.as_str().is_some_and(|s| !s.is_empty())), "{name}");
            }
        }
        assert!(JSON_FILE.ends_with(VOCABULARY_FILE));
    }

    /// The file in `lab/results/catalog` is exactly what the example writes.
    #[test]
    fn the_json_file_in_the_repository_is_current() {
        let expected = format!("{}\n", serde_json::to_string_pretty(&vocabulary()).unwrap());
        let stored = std::fs::read_to_string(JSON_FILE).unwrap_or_default().replace("\r\n", "\n");
        assert!(
            stored == expected,
            "{JSON_FILE} is missing or out of date; regenerate it with \
             `./tools/dev/cargo.cmd run -p r13-model --example dump_vocabulary`"
        );
    }
}
