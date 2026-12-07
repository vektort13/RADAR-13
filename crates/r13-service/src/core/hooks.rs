//! Repeated hooks that cannot see keystrokes: one record for the first call,
//! one summary for its repeats.
//!
//! A user-interface automation client (a screen reader, a magnifier, a
//! test tool; `UIAutomationCore.dll` does it for each of them) installs a
//! `WH_CALLWNDPROC` or `WH_CALLWNDPROCRET` hook into every thread of every
//! window it watches, and does it again whenever it looks at the window
//! again: hundreds of calls a minute. They are recorded — a hook is a hook —
//! but none of these calls sees keystrokes, so the model gives them no
//! capability ([`r13_model::hook::call_sees_keystrokes`]): risk level
//! `info`, never a prompt. A record for each call would still bury every
//! other record of the history, so the repeats are folded.
//!
//! # What is folded
//!
//! A `WindowsHook` observation is *foldable* when the call cannot see
//! keystrokes and its subject is an exact process instance. Its key is
//! ([`HookKey`]) the instance, the hook type, the module lower-cased and the
//! result: the summary repeats the module and result of its first call, so
//! only calls that share them are counted together.
//!
//! Never folded: every call that can see keystrokes (`WH_KEYBOARD`,
//! `WH_KEYBOARD_LL`, `WH_GETMESSAGE`, `WH_JOURNALRECORD`, and `WH_CBT`,
//! `WH_MSGFILTER`, `WH_SYSMSGFILTER`, `WH_DEBUG` from a module outside
//! Windows; each call is a record of its own and may be asked about), and a
//! hook whose process is known by its PID only (a weak key names no
//! instance to group by; such calls are budgeted by the flood limiter,
//! `super::flood`, rule 2).
//!
//! # The life of a group
//!
//! The groups are a [`RepeatFolder`] (`r13_analytics::repeats`: a call
//! joins its group within 10 minutes of the group's latest call and 60
//! minutes of its first; at most [`MAX_REPEAT_GROUPS`] groups).
//!
//! 1. A foldable observation that joins the open group of its key is counted
//!    and not journaled ([`super::Core::commit`], first step). It does not
//!    reach the dossier, the activity index or the incident grouper; the
//!    summary does, once.
//! 2. One that does not is journaled as usual and, once the journal stored
//!    it, opens the group of its key as its *lead*.
//! 3. A group closes when no call can join it any more (checked at every
//!    tick, after the housekeeping of the tick), when a call of its key
//!    comes too late to join it, when it is evicted at the cap, and when the
//!    service stops. A group with at least one counted call is then
//!    journaled as one summary: a `WindowsHook` with the lead's fields and
//!    `repeats` = { `calls`, `first_utc_ms`, `last_utc_ms` }, at the time of
//!    its latest call, with the lead's application, session and risk, and no
//!    verdict. The dossier takes it in like any stored record
//!    (`DossierBook::apply_record`), as a replay of the journal does.
//! 4. At shutdown every group is closed first, and folding stops
//!    ([`HookGroups::stop`]): an observation the shutdown still releases (one
//!    that waited for its identity) is journaled on its own.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | open groups | [`MAX_REPEAT_GROUPS`] = 1 024 | the group with the oldest latest call is summarised at once |
//!
//! # What this does not do
//!
//! * The open groups live in memory. A service that ends without its
//!   shutdown (a crash, a killed process) loses the counts of its open
//!   groups; their leads are in the journal.
//! * The count is of the calls the sensor reported: a call it lost is not in
//!   it.
//! * Folding is no flood limit for a hook whose process is not known
//!   exactly: such calls are journaled one by one, within the budget of the
//!   flood limiter (`super::flood`, rule 2).

use r13_analytics::repeats::{Closed, RepeatFolder};
use r13_model::{AppIdentity, Observation, ObservationKind, ProcessKey, RiskSummary, Timestamp, hook};

pub use r13_analytics::repeats::MAX_REPEAT_GROUPS;

/// What makes two hook calls "the same call" (module documentation).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HookKey {
    /// The calling instance (exact).
    pub process: ProcessKey,
    /// The raw hook type.
    pub hook_type: i32,
    /// The module, lower-cased.
    pub module: Option<String>,
    /// The call returned a hook handle.
    pub succeeded: bool,
}

/// What the summary of a group is written from: the lead's observation and
/// what was journaled with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookLead {
    /// The lead's observation.
    pub observation: Observation,
    /// The application journaled with the lead.
    pub app: Option<AppIdentity>,
    /// The session journaled with the lead.
    pub session: Option<u32>,
    /// The risk journaled with the lead.
    pub risk: Option<RiskSummary>,
}

/// A group to summarise.
pub type ClosedGroup = Closed<HookKey, HookLead>;

/// The key of a foldable observation, `None` for any other (module
/// documentation, *What is folded*).
pub fn fold_key(kind: &ObservationKind) -> Option<HookKey> {
    match kind {
        ObservationKind::WindowsHook { process, hook_type, module, succeeded, repeats: None }
            if process.is_exact() && !hook::call_sees_keystrokes(*hook_type, module.as_deref()) =>
        {
            Some(HookKey {
                process: *process,
                hook_type: *hook_type,
                module: module.as_deref().map(str::to_lowercase),
                succeeded: *succeeded,
            })
        }
        _ => None,
    }
}

/// The summary observation of a closed group: the lead's observation at the
/// time of the latest repeat, with `repeats` set.
pub fn summary(closed: &ClosedGroup) -> Observation {
    let mut observation = closed.lead.observation.clone();
    observation.at = closed.last_repeat;
    if let ObservationKind::WindowsHook { repeats, .. } = &mut observation.kind {
        *repeats = Some(r13_model::HookRepeats {
            calls: closed.repeats,
            first_utc_ms: closed.first_repeat_utc_ms,
            last_utc_ms: closed.last_repeat.utc_ms,
        });
    }
    observation
}

/// The open groups, and whether folding has stopped (module documentation).
#[derive(Clone, Debug, Default)]
pub struct HookGroups {
    folder: RepeatFolder<HookKey, HookLead>,
    stopped: bool,
}

impl HookGroups {
    /// Step 1: counts a call of `key` at `at` into its open group and
    /// returns `true` when it joins it. A group the call comes too late for
    /// is closed into `closed`. Always `false` once folding has stopped.
    pub fn fold(&mut self, key: &HookKey, at: Timestamp, closed: &mut Vec<ClosedGroup>) -> bool {
        !self.stopped && self.folder.fold(key, at, closed)
    }

    /// Step 2: opens the group of a lead the journal stored. Nothing once
    /// folding has stopped.
    pub fn open(&mut self, key: HookKey, lead: HookLead, closed: &mut Vec<ClosedGroup>) {
        if !self.stopped {
            let at_utc_ms = lead.observation.at.utc_ms;
            self.folder.open(key, at_utc_ms, lead, closed);
        }
    }

    /// Step 3: the groups no call at or after `now_utc_ms` can join.
    pub fn close_due(&mut self, now_utc_ms: i64) -> Vec<ClosedGroup> {
        let mut closed = Vec::new();
        self.folder.close_due(now_utc_ms, &mut closed);
        closed
    }

    /// Step 4: closes every group and stops folding.
    pub fn stop(&mut self) -> Vec<ClosedGroup> {
        self.stopped = true;
        let mut closed = Vec::new();
        self.folder.drain(&mut closed);
        closed
    }

    /// Open groups.
    pub fn len(&self) -> usize {
        self.folder.len()
    }

    /// Groups summarised early at [`MAX_REPEAT_GROUPS`].
    pub fn evicted(&self) -> u64 {
        self.folder.evicted()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{Evidence, SourceId};

    const T: i64 = 1_796_515_200_000;

    fn hook_call(process: ProcessKey, hook_type: i32, module: Option<&str>, at_ms: i64) -> Observation {
        Observation {
            at: Timestamp::new(T + at_ms, 1),
            source: SourceId::Win32kKeyboard,
            evidence: Evidence::Observed,
            kind: ObservationKind::WindowsHook {
                process,
                hook_type,
                module: module.map(str::to_string),
                succeeded: true,
                repeats: None,
            },
        }
    }

    fn lead(observation: Observation) -> HookLead {
        HookLead { observation, app: None, session: Some(1), risk: None }
    }

    #[test]
    fn only_exact_hooks_that_cannot_see_keystrokes_are_foldable() {
        let exact = ProcessKey::new(40, 7);
        for hook_type in [hook::WH_KEYBOARD, hook::WH_KEYBOARD_LL, hook::WH_GETMESSAGE, hook::WH_JOURNALRECORD] {
            assert_eq!(fold_key(&hook_call(exact, hook_type, None, 0).kind), None, "{hook_type}");
        }
        for hook_type in [4, 5, 7, 10, 12, 14, -1] {
            assert!(fold_key(&hook_call(exact, hook_type, None, 0).kind).is_some(), "{hook_type}");
        }
        // A message-filtering type from a module outside Windows sees key
        // messages: never folded. From a module of Windows it is folded.
        let temp = Some(r"C:\Users\u\AppData\Local\Temp\k.dll");
        let msctf = Some(r"C:\Windows\System32\msctf.dll");
        for hook_type in [hook::WH_CBT, hook::WH_MSGFILTER, hook::WH_SYSMSGFILTER, hook::WH_DEBUG] {
            assert_eq!(fold_key(&hook_call(exact, hook_type, temp, 0).kind), None, "{hook_type}");
            assert!(fold_key(&hook_call(exact, hook_type, msctf, 0).kind).is_some(), "{hook_type}");
        }
        assert_eq!(fold_key(&hook_call(ProcessKey::weak(40), 4, None, 0).kind), None, "a weak key");
        // A summary is never folded again.
        let mut summary_kind = hook_call(exact, 4, None, 0).kind;
        if let ObservationKind::WindowsHook { repeats, .. } = &mut summary_kind {
            *repeats = Some(r13_model::HookRepeats { calls: 1, first_utc_ms: T, last_utc_ms: T });
        }
        assert_eq!(fold_key(&summary_kind), None);
    }

    #[test]
    fn the_key_ignores_the_case_of_the_module_and_separates_results() {
        let exact = ProcessKey::new(40, 7);
        let a = fold_key(&hook_call(exact, 4, Some(r"C:\Windows\System32\UIAutomationCore.dll"), 0).kind);
        let b = fold_key(&hook_call(exact, 4, Some(r"c:\windows\system32\uiautomationcore.dll"), 0).kind);
        assert_eq!(a, b);
        let mut failed = hook_call(exact, 4, Some("x.dll"), 0).kind;
        if let ObservationKind::WindowsHook { succeeded, .. } = &mut failed {
            *succeeded = false;
        }
        assert_ne!(fold_key(&failed), fold_key(&hook_call(exact, 4, Some("x.dll"), 0).kind));
    }

    #[test]
    fn a_group_is_summarised_with_the_lead_fields_and_the_repeats() {
        let exact = ProcessKey::new(40, 7);
        let first = hook_call(exact, 4, Some("uiautomationcore.dll"), 0);
        let key = fold_key(&first.kind).expect("foldable");
        let mut groups = HookGroups::default();
        let mut closed = Vec::new();
        assert!(!groups.fold(&key, first.at, &mut closed), "no group yet: a lead");
        groups.open(key.clone(), lead(first.clone()), &mut closed);
        for n in 1..=286 {
            assert!(groups.fold(&key, hook_call(exact, 4, None, n * 200).at, &mut closed));
        }
        assert!(closed.is_empty());
        assert!(groups.close_due(T + 286 * 200).is_empty(), "not due yet");
        let due = groups.close_due(T + 286 * 200 + 600_001);
        assert_eq!(due.len(), 1);
        let written = summary(&due[0]);
        assert_eq!(written.at.utc_ms, T + 286 * 200);
        assert_eq!(written.source, first.source);
        match written.kind {
            ObservationKind::WindowsHook { process, hook_type, module, succeeded, repeats } => {
                assert_eq!(
                    (process, hook_type, module.as_deref(), succeeded),
                    (exact, 4, Some("uiautomationcore.dll"), true)
                );
                assert_eq!(
                    repeats,
                    Some(r13_model::HookRepeats { calls: 286, first_utc_ms: T + 200, last_utc_ms: T + 286 * 200 })
                );
            }
            other => panic!("not a hook: {other:?}"),
        }
        assert_eq!(groups.len(), 0);
    }

    #[test]
    fn stopping_summarises_every_group_and_ends_folding() {
        let exact = ProcessKey::new(40, 7);
        let first = hook_call(exact, 12, None, 0);
        let key = fold_key(&first.kind).expect("foldable");
        let mut groups = HookGroups::default();
        let mut closed = Vec::new();
        groups.open(key.clone(), lead(first), &mut closed);
        assert!(groups.fold(&key, hook_call(exact, 12, None, 5).at, &mut closed));
        let other = fold_key(&hook_call(ProcessKey::new(41, 7), 12, None, 0).kind).expect("foldable");
        groups.open(other, lead(hook_call(ProcessKey::new(41, 7), 12, None, 0)), &mut closed);
        let drained = groups.stop();
        assert_eq!(drained.len(), 1, "a group without repeats ends silently");
        assert_eq!(drained[0].repeats, 1);
        assert!(!groups.fold(&key, hook_call(exact, 12, None, 6).at, &mut closed), "folding stopped");
        groups.open(key, lead(hook_call(exact, 12, None, 6)), &mut closed);
        assert_eq!(groups.len(), 0, "no group opens after the stop");
    }
}
