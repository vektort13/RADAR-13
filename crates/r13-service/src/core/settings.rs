//! The one system-wide setting RADAR-13 may change: bit `0x20`
//! (`FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP`, [`PORT_SCAN_BIT`]) of the
//! filtering engine's net-event keywords (`FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`).
//! It is changed only on the explicit request `radar13-service ctl
//! scan-events status|enable|disable` of an elevated administrator, sent
//! over the developer control pipe. Why the bit matters and what it costs
//! the whole computer is in `r13_wfp::options`.
//!
//! # One request, three steps
//!
//! The core decides and journals; the runtime touches Windows and the file
//! that keeps the original value (`<data-dir>\system-settings.json`).
//!
//! 1. `Input::ScanEvents { request }`: the control pipe received the
//!    request; `request.actor` comes from the client's token, never from the
//!    message. The core asks for the facts: `Effect::ReadSetting`.
//! 2. `Input::SettingRead { request, facts }`: the runtime read the keywords
//!    (one read through a dynamic engine session) and the saved original.
//!    The core records the keywords (step 4 of *Conclusion*) and plans
//!    ([`plan`]): either the answer is known (status, "already on", "already
//!    off", a refusal) and goes back at once with `Effect::ReplyControl`, or
//!    the runtime must carry out a [`SettingPlan`]: `Effect::ApplySetting`.
//! 3. `Input::SettingApplied { .., applied }`: the runtime carried out the
//!    plan's steps in order (save the original, write the bit, delete the
//!    saved file), stopping at the first that failed. The core concludes
//!    ([`conclude`]), journals the change, updates the health of
//!    `wfp_inbound` and answers with `Effect::ReplyControl`.
//!
//! The runtime carries out steps 2 and 3 on the coordinator thread and puts
//! their answers before every input of the channel, so one request runs to
//! its reply before the next control request is read: two requests never
//! interleave, and the facts a plan is made from are at most milliseconds
//! old. Between the steps the core keeps only what *Who set the bit* and
//! *An unconfirmed write* below describe (each input carries the request and
//! the facts), so an answer that never comes leaves nothing behind; the
//! control connection times out on its own.
//!
//! # Who set the bit ([`BitProvenance`])
//!
//! The saved file is a file of the data directory: whoever can write that
//! directory can plant it, rewrite it or delete it. So `disable` does not
//! rely on the file alone; it also needs the core's own account of who set
//! the bit, [`BitProvenance`]:
//!
//! 1. At start every journal record is replayed oldest first; each
//!    `SystemSettingChanged` record of `wfp.net_event_keywords` sets the
//!    provenance to `SetByRadar13` when it set the bit (`before` without
//!    `0x20`, `after` with it) and to `Unknown` otherwise (it cleared the
//!    bit, or its values do not parse). A replay that stops early (the
//!    journal could not be read to its end) leaves `Unknown`: a later record
//!    may have cleared the bit.
//! 2. While running, every change this service makes does the same, also
//!    when the journal refuses its record.
//! 3. Every keyword value the core learns (the sensor's check every 10 s, a
//!    control request, a read-back, or a value the engine accepted without
//!    a read-back, *An unconfirmed write*) with the bit **clear** sets
//!    `Unknown`: the bit RADAR-13 set is gone, so a bit seen later was set
//!    by someone else.
//!
//! # Decision table ([`plan`])
//!
//! The first row that applies decides. "Bit" is bit `0x20` of the keywords
//! as read in step 2; "original" is the value in the saved file.
//!
//! | action | facts | plan | answer |
//! |---|---|---|---|
//! | any | keywords unreadable | none | `read_failed` with the WFP reason code |
//! | `status` | – | none | `status` (an unreadable saved file is reported in the reply) |
//! | `enable`, `disable` | saved file unreadable or invalid, or an original **with** the bit (RADAR-13 saves the original only while the bit is clear, so it did not write that file) | none | `saved_unreadable`: the file is never overwritten or deleted by the service then |
//! | `enable` | bit set | none | `already_on`: nothing written, nothing journaled, the saved file untouched (absent or not) |
//! | `enable` | bit clear, no saved file | save the keywords as the original, then set the bit | `enabled` |
//! | `enable` | bit clear, saved file present | set the bit; the saved original is kept, never overwritten | `enabled` |
//! | `disable` | no saved file, bit set | none | `no_saved_original`: RADAR-13 did not set the bit, so it does not clear it |
//! | `disable` | no saved file, bit clear | none | `already_off` |
//! | `disable` | bit clear, saved file present | delete the saved file | `already_off`: someone else cleared the bit; nothing written, nothing journaled |
//! | `disable` | bit set, saved file present, provenance `Unknown` | none | `not_set_by_radar13`: nothing in the journal or in this run shows that the bit standing now was set by RADAR-13 |
//! | `disable` | bit set, saved file present, provenance `SetByRadar13` | clear the bit, then delete the saved file | `disabled` |
//!
//! Setting or clearing changes bit `0x20` only (`r13_wfp::port_scan_keywords`):
//! every other bit is written back as it is found at the moment of the
//! write. Disabling clears the bit; it does not restore the other bits of
//! the saved original.
//!
//! # Conclusion ([`conclude`])
//!
//! 1. The first step that failed decides the error: `save_failed` (nothing
//!    was written to the engine); `write_failed` with the WFP reason code
//!    (nothing was written); `read_back_mismatch` with the value written and
//!    the value found (the engine holds another value than written: nothing
//!    is journaled because the core cannot tell who changed what; the value
//!    found is reported and becomes the known value); `read_back_failed`
//!    with the reason code of the failed read (the engine **accepted** the
//!    write but nobody could read it back: see *An unconfirmed write*);
//!    `remove_failed` (after a journaled change; the saved file stays, and a
//!    later `disable` finds the bit clear and deletes it; or the file this
//!    request saved could not be deleted again, see the runtime's
//!    `ApplySetting` step 2).
//! 2. A write whose value read back differs from the value before is
//!    journaled as `SystemSettingChanged { setting: "wfp.net_event_keywords",
//!    before, after, by }` with the values as `0x` and eight hex digits and
//!    `by` the control client's actor. A record that the journal refuses is
//!    answered with `not_journaled` (the change stands). A write that changed
//!    nothing (the bit already had the requested state at the moment of the
//!    write) writes no record and answers `already_on` or `already_off`.
//! 3. The saved original reported is the file as it is after the request:
//!    written by it, deleted by it (also when the request's own save was
//!    undone), or as read in step 2.
//! 4. The newest keyword value the core knows (read in step 2, read back, or
//!    found by a mismatch; none after an unconfirmed write) sets or clears
//!    the partial flag `wfp.scan_events_off` of the source `wfp_inbound`
//!    (see the [`super::inbound`] module) and updates the provenance.
//!
//! # An unconfirmed write
//!
//! `read_back_failed` means the engine accepted the new value and the read
//! that should confirm it failed (`r13_wfp::WfpError::OptionUnconfirmed`).
//! The record of a change states the value *read back*, so none is written
//! yet. The core keeps the change as pending (before, value written, actor;
//! one at a time, a newer one replaces it). The next keyword value it learns
//! decides: equal to the value written, the change is journaled then (with
//! that value as `after`) and counts for the provenance; any other value
//! drops the pending change without a record. A restart drops it too: then
//! the change has no record, and a later `disable` answers
//! `not_set_by_radar13`. The value written counts for the provenance at once
//! when it has the bit clear (an accepted `disable` ended RADAR-13's claim
//! whether or not anyone reads it back); a written value with the bit set
//! counts only once confirmed.
//!
//! # What this does NOT give
//!
//! * No lock: the engine has none for options. Another administrator can
//!   change the value between the read and the write (milliseconds); the
//!   read-back detects a change made after the write only.
//! * The saved original is a file of the data directory, protected like the
//!   rest of it (the developer data directory lies in the user's profile).
//!   Whoever can write that directory can delete the file (then `disable`
//!   answers `no_saved_original`: the bit stays on, never off by mistake) or
//!   rewrite it (an original with the bit, or any invalid content, makes
//!   `enable` and `disable` refuse; another value without the bit changes
//!   nothing, because only bit `0x20` is ever written). The file is read and
//!   written without following links (runtime `system_settings`).
//! * The provenance sees the keywords every 10 s and while the service
//!   runs. If someone else clears the bit and sets it again between two
//!   checks, or while the service is not running, the core still believes
//!   RADAR-13 set it, and `disable` clears that other party's bit. If the
//!   journal record of RADAR-13's change was pruned, or the journal refused
//!   it in an earlier run, `disable` answers `not_set_by_radar13` and the bit
//!   stays on (an administrator can clear it with other tools).
//! * The service never changes the setting by itself: not at start, not at
//!   stop, not when it finds the bit changed. A change by someone else is
//!   reported (state of `wfp_inbound`, the runtime's standard output), never
//!   corrected.

use r13_model::{
    Actor, JournalRecord, RecordBody, SETTING_WFP_NET_EVENT_KEYWORDS, SourceHealth, SourceId, Timestamp, reason,
};
use serde::{Deserialize, Serialize};

use super::Core;
use super::io::Effect;

/// `FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP`: the only bit RADAR-13 may
/// change.
pub const PORT_SCAN_BIT: u32 = r13_wfp::PORT_SCANNING_DROP_KEYWORD;

/// `0x` followed by exactly eight hex digits (either case): the text form
/// `r13_model::setting_value_hex` writes. `None` for anything else.
pub fn parse_setting_value(text: &str) -> Option<u32> {
    let digits = text.strip_prefix("0x")?;
    if digits.len() != 8 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

/// What `ctl scan-events` asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanEventsAction {
    /// Report the keywords, the saved original and the state of `wfp_inbound`.
    Status,
    /// Set the bit (saving the original value first).
    Enable,
    /// Clear the bit, if RADAR-13 set it.
    Disable,
}

/// Identifier the runtime gives one control request. Never reused while the
/// service runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ControlId(pub u64);

/// One control request, carried through the three steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingRequest {
    /// The request, for the reply.
    pub control: ControlId,
    /// Who asked: from the control client's token.
    pub actor: Actor,
    /// What was asked.
    pub action: ScanEventsAction,
}

/// What the runtime read in step 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingFacts {
    /// The engine's net-event keywords, or the WFP reason code of the failed read.
    pub keywords: Result<u32, String>,
    /// The saved original: `Ok(None)` when there is no saved file,
    /// `Err(detail)` when the file is unreadable or invalid.
    pub saved_original: Result<Option<u32>, String>,
}

/// What the runtime must do, in this order; it stops at the first step that fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingPlan {
    /// Save this value as the original, unless a saved file exists (it is
    /// never overwritten).
    pub save_original: Option<u32>,
    /// Set (`true`) or clear bit `0x20`, keeping every other bit.
    pub set_port_scan_bit: Option<bool>,
    /// Delete the saved file (a missing file counts as deleted).
    pub remove_saved: bool,
}

/// How the save step went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    /// The file was created with the value.
    Written,
    /// A saved file already existed and was kept as it is.
    KeptExisting,
    /// The file could not be written.
    Failed {
        /// Diagnostic text (no path).
        detail: String,
    },
}

/// How the write step went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The keywords before and as read back after (equal when nothing had to
    /// be written).
    Done {
        /// Before the write.
        before: u32,
        /// Read back after the write.
        after: u32,
    },
    /// The write failed and wrote nothing; WFP reason code.
    Failed {
        /// Reason code.
        code: String,
    },
    /// The value read back is not the value written.
    Mismatch {
        /// Written.
        expected: u32,
        /// Read back.
        found: u32,
    },
    /// The engine accepted the write, but reading the value back failed.
    Unconfirmed {
        /// Before the write.
        before: u32,
        /// The value written.
        written: u32,
        /// WFP reason code of the failed read.
        code: String,
    },
}

/// What the runtime did with a [`SettingPlan`]: one entry per step it ran.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingApplied {
    /// The save step, when it ran.
    pub saved: Option<SaveOutcome>,
    /// The write step, when it ran.
    pub write: Option<WriteOutcome>,
    /// The file the save step created was deleted again because the write
    /// changed nothing (`Err(detail)` when that failed); `None` when it was
    /// not deleted.
    pub unsaved: Option<Result<(), String>>,
    /// The deletion step, when it ran: `Err(detail)` when it failed.
    pub removed: Option<Result<(), String>>,
}

/// A successful answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanEventsOutcome {
    /// `status` was asked.
    Status,
    /// The bit was already set; nothing changed.
    AlreadyOn,
    /// The bit was set by this request.
    Enabled,
    /// The bit was already clear; nothing was written.
    AlreadyOff,
    /// The bit was cleared by this request.
    Disabled,
}

/// Why a request did not succeed. [`SettingError::code`] is the reason
/// code of the reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingError {
    /// The keywords could not be read.
    ReadFailed {
        /// WFP reason code.
        code: String,
    },
    /// The saved file is unreadable or invalid.
    SavedUnreadable {
        /// Diagnostic text.
        detail: String,
    },
    /// `disable` without a saved original while the bit is set.
    NoSavedOriginal,
    /// `disable` while the bit is set, but nothing shows that RADAR-13 set
    /// the bit standing now ([`BitProvenance::Unknown`]).
    NotSetByRadar13,
    /// The original could not be saved; nothing was written to the engine.
    SaveFailed {
        /// Diagnostic text.
        detail: String,
    },
    /// The engine write failed; nothing was written.
    WriteFailed {
        /// WFP reason code.
        code: String,
    },
    /// The value read back is not the value written.
    ReadBackMismatch {
        /// Written.
        expected: u32,
        /// Read back.
        found: u32,
    },
    /// The engine accepted the write but the value could not be read back
    /// (module documentation, *An unconfirmed write*).
    ReadBackFailed {
        /// The value written.
        written: u32,
        /// WFP reason code of the failed read.
        code: String,
    },
    /// The setting was changed but the saved file could not be deleted, or
    /// the file this request saved could not be deleted again.
    RemoveFailed {
        /// Diagnostic text.
        detail: String,
    },
    /// The setting was changed but the journal refused its record.
    NotJournaled,
}

impl SettingError {
    /// The reason code of the reply.
    pub fn code(&self) -> &'static str {
        match self {
            SettingError::ReadFailed { .. } => "read_failed",
            SettingError::SavedUnreadable { .. } => "saved_unreadable",
            SettingError::NoSavedOriginal => "no_saved_original",
            SettingError::NotSetByRadar13 => "not_set_by_radar13",
            SettingError::SaveFailed { .. } => "save_failed",
            SettingError::WriteFailed { .. } => "write_failed",
            SettingError::ReadBackMismatch { .. } => "read_back_mismatch",
            SettingError::ReadBackFailed { .. } => "read_back_failed",
            SettingError::RemoveFailed { .. } => "remove_failed",
            SettingError::NotJournaled => "not_journaled",
        }
    }
}

/// Whether bit `0x20` as it stands now was set by RADAR-13, as far as the
/// core knows (module documentation, *Who set the bit*).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BitProvenance {
    /// No change of RADAR-13 that set the bit is known to stand.
    #[default]
    Unknown,
    /// The newest change of the setting RADAR-13 knows of set the bit, and no
    /// keyword value seen since had it clear.
    SetByRadar13,
}

impl BitProvenance {
    /// A change of the setting from `before` to `after` made by RADAR-13.
    pub fn on_change(&mut self, before: u32, after: u32) {
        *self = if before & PORT_SCAN_BIT == 0 && after & PORT_SCAN_BIT != 0 {
            BitProvenance::SetByRadar13
        } else {
            BitProvenance::Unknown
        };
    }

    /// One journal record, replayed or appended: only
    /// `SystemSettingChanged` of `wfp.net_event_keywords` counts.
    pub fn on_record(&mut self, record: &JournalRecord) {
        if let RecordBody::SystemSettingChanged { setting, before, after, .. } = &record.body
            && setting == SETTING_WFP_NET_EVENT_KEYWORDS
        {
            match (parse_setting_value(before), parse_setting_value(after)) {
                (Some(before), Some(after)) => self.on_change(before, after),
                _ => *self = BitProvenance::Unknown,
            }
        }
    }

    /// A keyword value read now: a clear bit ends RADAR-13's claim.
    pub fn on_keywords(&mut self, keywords: u32) {
        if keywords & PORT_SCAN_BIT == 0 {
            *self = BitProvenance::Unknown;
        }
    }
}

/// A write the engine accepted but nobody could read back (module
/// documentation, *An unconfirmed write*).
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingChange {
    before: u32,
    written: u32,
    by: Actor,
}

/// What the core keeps about the setting between requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SettingState {
    provenance: BitProvenance,
    pending: Option<PendingChange>,
}

impl SettingState {
    /// The state after a start, with the provenance the replay found.
    pub fn new(provenance: BitProvenance) -> Self {
        Self { provenance, pending: None }
    }
}

/// What [`plan`] decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Planned {
    /// The answer is known; nothing is carried out.
    Answer(Result<ScanEventsOutcome, SettingError>),
    /// The runtime must carry out the plan.
    Apply(SettingPlan),
}

/// The decision table of the [module documentation](self). Pure.
pub fn plan(action: ScanEventsAction, facts: &SettingFacts, provenance: BitProvenance) -> Planned {
    let keywords = match &facts.keywords {
        Ok(keywords) => *keywords,
        Err(code) => return Planned::Answer(Err(SettingError::ReadFailed { code: code.clone() })),
    };
    if action == ScanEventsAction::Status {
        return Planned::Answer(Ok(ScanEventsOutcome::Status));
    }
    let saved = match &facts.saved_original {
        Ok(Some(original)) if original & PORT_SCAN_BIT != 0 => {
            let detail = "the original has bit 0x20 set; RADAR-13 never saves such a value".to_string();
            return Planned::Answer(Err(SettingError::SavedUnreadable { detail }));
        }
        Ok(saved) => *saved,
        Err(detail) => return Planned::Answer(Err(SettingError::SavedUnreadable { detail: detail.clone() })),
    };
    let bit = keywords & PORT_SCAN_BIT != 0;
    match (action, saved) {
        (ScanEventsAction::Enable, _) if bit => Planned::Answer(Ok(ScanEventsOutcome::AlreadyOn)),
        (ScanEventsAction::Enable, saved) => Planned::Apply(SettingPlan {
            save_original: saved.is_none().then_some(keywords),
            set_port_scan_bit: Some(true),
            remove_saved: false,
        }),
        (ScanEventsAction::Disable, None) if bit => Planned::Answer(Err(SettingError::NoSavedOriginal)),
        (ScanEventsAction::Disable, None) => Planned::Answer(Ok(ScanEventsOutcome::AlreadyOff)),
        (ScanEventsAction::Disable, Some(_)) if !bit => {
            Planned::Apply(SettingPlan { save_original: None, set_port_scan_bit: None, remove_saved: true })
        }
        (ScanEventsAction::Disable, Some(_)) if provenance != BitProvenance::SetByRadar13 => {
            Planned::Answer(Err(SettingError::NotSetByRadar13))
        }
        (ScanEventsAction::Disable, Some(_)) => {
            Planned::Apply(SettingPlan { save_original: None, set_port_scan_bit: Some(false), remove_saved: true })
        }
        (ScanEventsAction::Status, _) => Planned::Answer(Ok(ScanEventsOutcome::Status)),
    }
}

/// What [`conclude`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Concluded {
    /// The answer.
    pub result: Result<ScanEventsOutcome, SettingError>,
    /// `(before, after)` when the value changed and must be journaled.
    pub change: Option<(u32, u32)>,
    /// `(before, written)` of a write that was accepted but not read back.
    pub unconfirmed: Option<(u32, u32)>,
    /// The newest keyword value known.
    pub keywords: Option<u32>,
    /// The saved original after the request (`None`: no saved file, or unknown).
    pub saved_original: Option<u32>,
}

/// Steps 1 to 3 of *Conclusion* in the [module documentation](self), without
/// the journal. Pure.
pub fn conclude(
    action: ScanEventsAction,
    facts: &SettingFacts,
    plan: &SettingPlan,
    applied: &SettingApplied,
) -> Concluded {
    let mut keywords = facts.keywords.as_ref().ok().copied();
    let mut saved_original = facts.saved_original.as_ref().ok().copied().flatten();
    let mut change = None;
    let mut unconfirmed = None;
    let mut failure = None;
    if let Some(saved) = &applied.saved {
        match saved {
            SaveOutcome::Written => saved_original = plan.save_original.or(saved_original),
            SaveOutcome::KeptExisting => {}
            SaveOutcome::Failed { detail } => failure = Some(SettingError::SaveFailed { detail: detail.clone() }),
        }
    }
    let mut changed = false;
    if failure.is_none()
        && let Some(write) = &applied.write
    {
        match write {
            WriteOutcome::Done { before, after } => {
                keywords = Some(*after);
                if before != after {
                    change = Some((*before, *after));
                    changed = true;
                }
            }
            WriteOutcome::Failed { code } => failure = Some(SettingError::WriteFailed { code: code.clone() }),
            WriteOutcome::Mismatch { expected, found } => {
                keywords = Some(*found);
                failure = Some(SettingError::ReadBackMismatch { expected: *expected, found: *found });
            }
            WriteOutcome::Unconfirmed { before, written, code } => {
                keywords = None;
                unconfirmed = Some((*before, *written));
                failure = Some(SettingError::ReadBackFailed { written: *written, code: code.clone() });
            }
        }
    }
    match &applied.unsaved {
        Some(Ok(())) => saved_original = None,
        Some(Err(detail)) if failure.is_none() => failure = Some(SettingError::RemoveFailed { detail: detail.clone() }),
        Some(Err(_)) | None => {}
    }
    if failure.is_none()
        && let Some(removed) = &applied.removed
    {
        match removed {
            Ok(()) => saved_original = None,
            Err(detail) => failure = Some(SettingError::RemoveFailed { detail: detail.clone() }),
        }
    }
    let result = match failure {
        Some(error) => Err(error),
        None => Ok(match action {
            ScanEventsAction::Status => ScanEventsOutcome::Status,
            ScanEventsAction::Enable if changed => ScanEventsOutcome::Enabled,
            ScanEventsAction::Enable => ScanEventsOutcome::AlreadyOn,
            ScanEventsAction::Disable if changed => ScanEventsOutcome::Disabled,
            ScanEventsAction::Disable => ScanEventsOutcome::AlreadyOff,
        }),
    };
    Concluded { result, change, unconfirmed, keywords, saved_original }
}

/// The answer to one control request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanEventsReply {
    /// What was asked.
    pub action: ScanEventsAction,
    /// The outcome.
    pub result: Result<ScanEventsOutcome, SettingError>,
    /// The newest keyword value known (`None` when it could not be read).
    pub keywords: Option<u32>,
    /// The saved original after the request; `None` when there is no saved
    /// file or it is unreadable (then `saved_problem` says why).
    pub saved_original: Option<u32>,
    /// Why the saved file could not be used, when it could not.
    pub saved_problem: Option<String>,
    /// `(before, after)` of a change made by this request.
    pub change: Option<(u32, u32)>,
    /// Sequence number of the `SystemSettingChanged` record of that change.
    pub journal_seq: Option<u64>,
    /// Health of `wfp_inbound` after the request.
    pub wfp_inbound: Option<SourceHealth>,
}

impl Core {
    /// Step 1.
    pub(super) fn on_scan_events(&mut self, request: SettingRequest, fx: &mut Vec<Effect>) {
        fx.push(Effect::ReadSetting { request });
    }

    /// Step 2.
    pub(super) fn on_setting_read(
        &mut self,
        request: SettingRequest,
        facts: SettingFacts,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        if let Ok(keywords) = facts.keywords {
            self.note_keywords(keywords, now, fx);
        }
        match plan(request.action, &facts, self.setting.provenance) {
            Planned::Answer(result) => {
                let reply = ScanEventsReply {
                    action: request.action,
                    result,
                    keywords: facts.keywords.as_ref().ok().copied(),
                    saved_original: facts.saved_original.as_ref().ok().copied().flatten(),
                    saved_problem: facts.saved_original.as_ref().err().cloned(),
                    change: None,
                    journal_seq: None,
                    wfp_inbound: self.wfp_inbound_health(now),
                };
                fx.push(Effect::ReplyControl { control: request.control, reply: Box::new(reply) });
            }
            Planned::Apply(plan) => fx.push(Effect::ApplySetting { request, facts, plan }),
        }
    }

    /// Step 3.
    pub(super) fn on_setting_applied(
        &mut self,
        request: SettingRequest,
        facts: &SettingFacts,
        plan: &SettingPlan,
        applied: &SettingApplied,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let mut concluded = conclude(request.action, facts, plan, applied);
        let mut journal_seq = None;
        if let Some((before, after)) = concluded.change {
            journal_seq = self.record_setting_change(before, after, &request.actor, now, fx);
            if journal_seq.is_none() && concluded.result.is_ok() {
                concluded.result = Err(SettingError::NotJournaled);
            }
        }
        if let Some(keywords) = concluded.keywords {
            self.note_keywords(keywords, now, fx);
        }
        if let Some((before, written)) = concluded.unconfirmed {
            // The engine accepted `written`: a clear bit there ends the claim
            // at once, confirmed or not.
            self.setting.provenance.on_keywords(written);
            self.setting.pending = Some(PendingChange { before, written, by: request.actor.clone() });
        }
        let reply = ScanEventsReply {
            action: request.action,
            result: concluded.result,
            keywords: concluded.keywords,
            saved_original: concluded.saved_original,
            saved_problem: facts.saved_original.as_ref().err().cloned(),
            change: concluded.change,
            journal_seq,
            wfp_inbound: self.wfp_inbound_health(now),
        };
        fx.push(Effect::ReplyControl { control: request.control, reply: Box::new(reply) });
    }

    /// Journals one change of the setting made by RADAR-13 and updates the
    /// provenance (also when the journal refuses the record). Returns the
    /// record's sequence number.
    fn record_setting_change(
        &mut self,
        before: u32,
        after: u32,
        by: &Actor,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) -> Option<u64> {
        self.setting.provenance.on_change(before, after);
        let body = RecordBody::SystemSettingChanged {
            setting: SETTING_WFP_NET_EVENT_KEYWORDS.to_string(),
            before: r13_model::setting_value_hex(before),
            after: r13_model::setting_value_hex(after),
            by: by.clone(),
        };
        self.journal(body, now, fx).map(|(record, _)| record.seq)
    }

    /// Records the newest keyword value: it settles a pending unconfirmed
    /// write, updates the provenance, and sets or clears the partial flag
    /// `wfp.scan_events_off` of `wfp_inbound` (step 4 of *Conclusion*; also
    /// called for every keyword check of the filtering-platform sensor).
    pub(super) fn note_keywords(&mut self, keywords: u32, now: Timestamp, fx: &mut Vec<Effect>) {
        self.inbound.keywords = Some(keywords);
        if let Some(pending) = self.setting.pending.take()
            && keywords == pending.written
        {
            let _ = self.record_setting_change(pending.before, keywords, &pending.by, now, fx);
        }
        self.setting.provenance.on_keywords(keywords);
        let off = keywords & PORT_SCAN_BIT == 0;
        if let Ok(events) = self.monitor.set_partial_flag(SourceId::WfpInbound, reason::WFP_SCAN_EVENTS_OFF, off, now) {
            self.apply_health(events, now, fx);
        }
    }

    /// Whether the core believes RADAR-13 set the bit standing now.
    pub fn bit_provenance(&self) -> BitProvenance {
        self.setting.provenance
    }

    fn wfp_inbound_health(&self, now: Timestamp) -> Option<SourceHealth> {
        self.monitor.snapshot(now).into_iter().find(|health| health.source == SourceId::WfpInbound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER_BITS: u32 = 0x0000_0003;
    const OURS: BitProvenance = BitProvenance::SetByRadar13;
    const UNKNOWN: BitProvenance = BitProvenance::Unknown;

    fn facts(keywords: u32, saved: Option<u32>) -> SettingFacts {
        SettingFacts { keywords: Ok(keywords), saved_original: Ok(saved) }
    }

    fn apply(plan: &Planned) -> SettingPlan {
        match plan {
            Planned::Apply(plan) => *plan,
            Planned::Answer(answer) => panic!("expected a plan, got {answer:?}"),
        }
    }

    #[test]
    fn the_bit_is_the_sdk_constant() {
        assert_eq!(PORT_SCAN_BIT, 0x20);
    }

    #[test]
    fn setting_values_are_exactly_eight_hex_digits() {
        assert_eq!(parse_setting_value("0x00000020"), Some(0x20));
        assert_eq!(parse_setting_value(&r13_model::setting_value_hex(u32::MAX)), Some(u32::MAX));
        for bad in ["0x20", "00000020", "0x000000200", "0x0000002g", "0X00000020", "", "0x+0000020"] {
            assert_eq!(parse_setting_value(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn unreadable_keywords_answer_every_action_with_read_failed() {
        let facts = SettingFacts { keywords: Err("wfp.access_denied".into()), saved_original: Ok(None) };
        for action in [ScanEventsAction::Status, ScanEventsAction::Enable, ScanEventsAction::Disable] {
            assert_eq!(
                plan(action, &facts, OURS),
                Planned::Answer(Err(SettingError::ReadFailed { code: "wfp.access_denied".into() }))
            );
        }
    }

    #[test]
    fn status_changes_nothing_even_with_an_unreadable_saved_file() {
        let facts = SettingFacts { keywords: Ok(0), saved_original: Err("not json".into()) };
        assert_eq!(plan(ScanEventsAction::Status, &facts, UNKNOWN), Planned::Answer(Ok(ScanEventsOutcome::Status)));
    }

    #[test]
    fn an_unreadable_saved_file_refuses_enable_and_disable() {
        let facts = SettingFacts { keywords: Ok(0), saved_original: Err("not json".into()) };
        for action in [ScanEventsAction::Enable, ScanEventsAction::Disable] {
            assert!(matches!(plan(action, &facts, OURS), Planned::Answer(Err(SettingError::SavedUnreadable { .. }))));
        }
    }

    #[test]
    fn an_original_with_the_bit_is_not_radar13s_and_refuses_enable_and_disable() {
        for keywords in [0, PORT_SCAN_BIT] {
            for action in [ScanEventsAction::Enable, ScanEventsAction::Disable] {
                let planned = plan(action, &facts(keywords, Some(PORT_SCAN_BIT | OTHER_BITS)), OURS);
                assert!(
                    matches!(planned, Planned::Answer(Err(SettingError::SavedUnreadable { .. }))),
                    "{action:?} {keywords:#x}: {planned:?}"
                );
            }
        }
    }

    #[test]
    fn enable_when_already_on_changes_nothing_with_or_without_a_saved_file() {
        for saved in [None, Some(0)] {
            assert_eq!(
                plan(ScanEventsAction::Enable, &facts(PORT_SCAN_BIT | OTHER_BITS, saved), UNKNOWN),
                Planned::Answer(Ok(ScanEventsOutcome::AlreadyOn))
            );
        }
    }

    #[test]
    fn enable_saves_the_original_once_then_sets_the_bit() {
        let first = apply(&plan(ScanEventsAction::Enable, &facts(OTHER_BITS, None), UNKNOWN));
        assert_eq!(
            first,
            SettingPlan { save_original: Some(OTHER_BITS), set_port_scan_bit: Some(true), remove_saved: false },
            "the original keeps the other bits"
        );
        let again = apply(&plan(ScanEventsAction::Enable, &facts(OTHER_BITS, Some(0)), UNKNOWN));
        assert_eq!(again.save_original, None, "an existing saved original is never overwritten");
        assert_eq!(again.set_port_scan_bit, Some(true));
    }

    #[test]
    fn disable_without_a_saved_original_refuses_to_clear() {
        assert_eq!(
            plan(ScanEventsAction::Disable, &facts(PORT_SCAN_BIT, None), OURS),
            Planned::Answer(Err(SettingError::NoSavedOriginal))
        );
        assert_eq!(
            plan(ScanEventsAction::Disable, &facts(OTHER_BITS, None), OURS),
            Planned::Answer(Ok(ScanEventsOutcome::AlreadyOff))
        );
    }

    #[test]
    fn disable_clears_only_a_bit_radar13_set() {
        let clear = apply(&plan(ScanEventsAction::Disable, &facts(PORT_SCAN_BIT | OTHER_BITS, Some(OTHER_BITS)), OURS));
        assert_eq!(clear, SettingPlan { save_original: None, set_port_scan_bit: Some(false), remove_saved: true });
        // A saved file alone is not enough: it may have been planted.
        assert_eq!(
            plan(ScanEventsAction::Disable, &facts(PORT_SCAN_BIT | OTHER_BITS, Some(OTHER_BITS)), UNKNOWN),
            Planned::Answer(Err(SettingError::NotSetByRadar13))
        );
    }

    #[test]
    fn the_provenance_follows_changes_records_and_reads() {
        let mut provenance = BitProvenance::default();
        assert_eq!(provenance, UNKNOWN);
        provenance.on_change(OTHER_BITS, OTHER_BITS | PORT_SCAN_BIT);
        assert_eq!(provenance, OURS);
        provenance.on_keywords(PORT_SCAN_BIT);
        assert_eq!(provenance, OURS, "a set bit keeps the claim");
        provenance.on_keywords(OTHER_BITS);
        assert_eq!(provenance, UNKNOWN, "a clear bit ends it for good");
        provenance.on_keywords(PORT_SCAN_BIT);
        assert_eq!(provenance, UNKNOWN, "a bit set later was set by someone else");
        provenance.on_change(0, PORT_SCAN_BIT);
        provenance.on_change(PORT_SCAN_BIT, 0);
        assert_eq!(provenance, UNKNOWN, "a clear by RADAR-13");

        let record = |setting: &str, before: &str, after: &str| JournalRecord {
            schema: r13_model::JOURNAL_SCHEMA,
            seq: 1,
            boot: r13_model::BootId("b".into()),
            generation: 1,
            at: Timestamp::new(0, 0),
            prev: r13_model::GENESIS_HASH.into(),
            hash: r13_model::GENESIS_HASH.into(),
            policy_version: 0,
            body: RecordBody::SystemSettingChanged {
                setting: setting.into(),
                before: before.into(),
                after: after.into(),
                by: Actor { sid: "S-1-5-18".into(), session: 0, elevated: true },
            },
        };
        let mut provenance = BitProvenance::default();
        provenance.on_record(&record(SETTING_WFP_NET_EVENT_KEYWORDS, "0x00000003", "0x00000023"));
        assert_eq!(provenance, OURS);
        provenance.on_record(&record("another.setting", "0x00000023", "0x00000003"));
        assert_eq!(provenance, OURS, "another setting does not count");
        provenance.on_record(&record(SETTING_WFP_NET_EVENT_KEYWORDS, "0x00000023", "garbage"));
        assert_eq!(provenance, UNKNOWN, "a value that does not parse proves nothing");
    }

    #[test]
    fn disable_after_someone_else_cleared_the_bit_only_forgets_the_original() {
        let planned = apply(&plan(ScanEventsAction::Disable, &facts(OTHER_BITS, Some(0)), UNKNOWN));
        assert_eq!(planned, SettingPlan { save_original: None, set_port_scan_bit: None, remove_saved: true });
        let applied = SettingApplied { removed: Some(Ok(())), ..SettingApplied::default() };
        let concluded = conclude(ScanEventsAction::Disable, &facts(OTHER_BITS, Some(0)), &planned, &applied);
        assert_eq!(concluded.result, Ok(ScanEventsOutcome::AlreadyOff));
        assert_eq!(concluded.change, None, "nothing written, nothing journaled");
        assert_eq!(concluded.saved_original, None);
    }

    #[test]
    fn a_successful_enable_is_a_change_with_the_other_bits_kept() {
        let facts = facts(OTHER_BITS, None);
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let applied = SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Done { before: OTHER_BITS, after: OTHER_BITS | PORT_SCAN_BIT }),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &applied);
        assert_eq!(concluded.result, Ok(ScanEventsOutcome::Enabled));
        assert_eq!(concluded.change, Some((OTHER_BITS, OTHER_BITS | PORT_SCAN_BIT)));
        assert_eq!(concluded.keywords, Some(OTHER_BITS | PORT_SCAN_BIT));
        assert_eq!(concluded.saved_original, Some(OTHER_BITS));
    }

    #[test]
    fn a_successful_disable_is_a_change_and_forgets_the_original() {
        let facts = facts(PORT_SCAN_BIT, Some(0));
        let planned = apply(&plan(ScanEventsAction::Disable, &facts, OURS));
        let applied = SettingApplied {
            write: Some(WriteOutcome::Done { before: PORT_SCAN_BIT, after: 0 }),
            removed: Some(Ok(())),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Disable, &facts, &planned, &applied);
        assert_eq!(concluded.result, Ok(ScanEventsOutcome::Disabled));
        assert_eq!(concluded.change, Some((PORT_SCAN_BIT, 0)));
        assert_eq!(concluded.saved_original, None);
    }

    #[test]
    fn a_read_back_mismatch_is_reported_with_the_value_found_and_not_journaled() {
        let facts = facts(0, None);
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let applied = SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Mismatch { expected: PORT_SCAN_BIT, found: 0x02 }),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &applied);
        assert_eq!(concluded.result, Err(SettingError::ReadBackMismatch { expected: PORT_SCAN_BIT, found: 0x02 }));
        assert_eq!(concluded.change, None);
        assert_eq!(concluded.keywords, Some(0x02), "the value found becomes the known value");
        assert_eq!(concluded.saved_original, Some(0), "the saved original stays");
    }

    #[test]
    fn an_unconfirmed_write_is_neither_a_failure_to_write_nor_a_change_yet() {
        let facts = facts(OTHER_BITS, None);
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let applied = SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Unconfirmed {
                before: OTHER_BITS,
                written: OTHER_BITS | PORT_SCAN_BIT,
                code: "wfp.engine_unavailable".into(),
            }),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &applied);
        assert_eq!(
            concluded.result,
            Err(SettingError::ReadBackFailed {
                written: OTHER_BITS | PORT_SCAN_BIT,
                code: "wfp.engine_unavailable".into()
            })
        );
        assert_eq!(concluded.result.as_ref().map_err(SettingError::code), Err("read_back_failed"));
        assert_eq!(concluded.change, None, "no record states a value nobody read back");
        assert_eq!(concluded.unconfirmed, Some((OTHER_BITS, OTHER_BITS | PORT_SCAN_BIT)));
        assert_eq!(concluded.keywords, None, "the value now in force is unknown");
        assert_eq!(concluded.saved_original, Some(OTHER_BITS), "the saved original stays");
    }

    #[test]
    fn a_save_undone_after_a_write_that_changed_nothing_is_reported_as_gone() {
        let facts = facts(0, None);
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let raced = SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Done { before: PORT_SCAN_BIT, after: PORT_SCAN_BIT }),
            unsaved: Some(Ok(())),
            removed: None,
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &raced);
        assert_eq!(
            (concluded.result, concluded.change, concluded.saved_original),
            (Ok(ScanEventsOutcome::AlreadyOn), None, None)
        );
        let stuck = SettingApplied { unsaved: Some(Err("in use".into())), ..raced };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &stuck);
        assert_eq!(concluded.result.map_err(|e| e.code()), Err("remove_failed"));
        assert_eq!(concluded.saved_original, Some(0), "the file stays and is reported");
    }

    #[test]
    fn failed_steps_are_typed_and_stop_the_rest() {
        let facts = facts(0, None);
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let save_failed = SettingApplied {
            saved: Some(SaveOutcome::Failed { detail: "disk full".into() }),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &save_failed);
        assert_eq!(concluded.result.map_err(|e| e.code()), Err("save_failed"));
        assert_eq!(concluded.change, None);

        let write_failed = SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Failed { code: "wfp.access_denied".into() }),
            unsaved: Some(Ok(())),
            removed: None,
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &write_failed);
        assert_eq!(concluded.result, Err(SettingError::WriteFailed { code: "wfp.access_denied".into() }));
        assert_eq!(concluded.keywords, Some(0));
        assert_eq!(concluded.saved_original, None, "the save of this request was undone");

        let facts = SettingFacts { keywords: Ok(PORT_SCAN_BIT), saved_original: Ok(Some(0)) };
        let planned = apply(&plan(ScanEventsAction::Disable, &facts, OURS));
        let remove_failed = SettingApplied {
            write: Some(WriteOutcome::Done { before: PORT_SCAN_BIT, after: 0 }),
            removed: Some(Err("in use".into())),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Disable, &facts, &planned, &remove_failed);
        assert_eq!(concluded.result.as_ref().map_err(SettingError::code), Err("remove_failed"));
        assert_eq!(concluded.change, Some((PORT_SCAN_BIT, 0)), "the change happened and is journaled");
        assert_eq!(concluded.saved_original, Some(0), "the saved file stays");
    }

    #[test]
    fn a_write_that_found_the_bit_already_set_is_not_a_change() {
        let facts = facts(0, Some(0));
        let planned = apply(&plan(ScanEventsAction::Enable, &facts, UNKNOWN));
        let applied = SettingApplied {
            write: Some(WriteOutcome::Done { before: PORT_SCAN_BIT, after: PORT_SCAN_BIT }),
            ..SettingApplied::default()
        };
        let concluded = conclude(ScanEventsAction::Enable, &facts, &planned, &applied);
        assert_eq!(concluded.result, Ok(ScanEventsOutcome::AlreadyOn));
        assert_eq!(concluded.change, None);
    }

    #[test]
    fn error_codes_are_distinct() {
        let errors = [
            SettingError::ReadFailed { code: String::new() },
            SettingError::SavedUnreadable { detail: String::new() },
            SettingError::NoSavedOriginal,
            SettingError::NotSetByRadar13,
            SettingError::SaveFailed { detail: String::new() },
            SettingError::WriteFailed { code: String::new() },
            SettingError::ReadBackMismatch { expected: 0, found: 0 },
            SettingError::ReadBackFailed { written: 0, code: String::new() },
            SettingError::RemoveFailed { detail: String::new() },
            SettingError::NotJournaled,
        ];
        let codes: std::collections::BTreeSet<&str> = errors.iter().map(SettingError::code).collect();
        assert_eq!(codes.len(), errors.len());
    }
}
