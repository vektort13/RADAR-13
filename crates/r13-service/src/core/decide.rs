//! Prompts and decisions: when a prompt is issued, what it offers, how an
//! answer becomes a rule, how a rule is revoked, and what the network block
//! list is.
//!
//! # When a prompt is issued
//!
//! Only for a journaled observation whose program the runtime resolved (a
//! path-only fallback identity never gets a prompt: a rule on it would not
//! match the resolved program), when the incident grouper says `ShowNew`.
//! The grouper is asked only after the record was stored, so a record the
//! journal refused leaves no incident behind. The cases:
//!
//! * **Before** — a `NetworkAttempt` with `blocked` and without
//!   `existing_connection`, while `net` is `PreventBefore`, for a program
//!   whose content hash is known. The subject is pinned to that hash.
//! * **Suspicion** — a capability use of an exact process scored
//!   `suspicious`, when no rule decided it.
//! * **After** — a clipboard read or a keyboard capability use of an exact
//!   process when no rule decided it and the mode default is `Ask`. A plain
//!   clipboard write (every copy is one) is asked about only when it is
//!   suspicious.
//!
//! An observation without a capability is never asked about. The model gives
//! none to a raw-input registration that does not make the caller receive
//! keyboard input (a gamepad, a joystick, a mouse, the removal of a
//! registration) and to a hook of a type that cannot see keystrokes (a
//! `WH_CALLWNDPROC` of a user-interface automation client, for example):
//! they learn nothing typed. Their records are journaled with risk level
//! `info`.
//!
//! # Prompts that are not asked
//!
//! A prompt the cases above would issue is withheld, and the record's
//! verdict says why in `not_asked` (the `observe` module, *Prompts that are
//! not asked*):
//!
//! * `prompt.own_component` — the program is a component of RADAR-13 itself:
//!   its resolved image path is one of [`own_component_images`] of the
//!   running service (compared without case, after a `\\?\` prefix). Never
//!   by name: a program of the same name elsewhere is asked about.
//! * `prompt.own_data` — a clipboard read of data the reading process
//!   itself owns (exact caller, owner = caller).
//! * `prompt.attribution_inexact` — the process table found the subject of
//!   an event that named it by PID only, and the process sensor cannot prove
//!   that no other instance had the PID.
//!
//! The record is journaled as it would be with the prompt. The canaries of
//! the self-tests are never journaled at all.
//!
//! No `ProtectionProblem` prompt is issued: a failing sensor has nothing to
//! decide. It is reported by the heartbeat, a `SourceStateChanged` record and
//! the coverage of the activity chart.
//!
//! No prompt is issued for a `PortScan` or an `InboundSummary` either. A
//! prompt asks about a program (its subject is an application identity), and
//! these records have none: they are about packets other machines sent. Nor
//! is there an action the product could honour: the packets were already
//! dropped by Windows' own filters, and blocking a remote address is not a
//! capability of this build (the filtering platform here blocks programs of
//! this computer). Offering "block this address" would promise what cannot
//! be done. The notification of a `lan` scan is the pushed `Event` record
//! itself, with risk level `suspicious` (`net.scan_lan`), after the fact; an
//! `internet` scan (`info`) and a summary (`info`) are history only.
//!
//! # What a prompt offers (only what the build can do)
//!
//! After and Suspicion ([`after_offers`]), subject = the program path:
//!
//! 1. allow this action for this program until reboot;
//! 2. allow it always — in strict mode the policy refuses this for a program
//!    in a user-writable location (`PolicyRefused`), and the answer says so;
//!    the prompt stays open for another choice;
//! 3. restrict this program's network (`net` deny, always) — only while `net`
//!    is `PreventBefore` or `RestrictAfter`, and not when a rule already
//!    restricts it. Nothing is offered that claims to undo or forbid the
//!    clipboard read or keystroke access that already happened.
//!
//! Before ([`before_offers`]), subject = the program path pinned to its hash:
//! keep the block (deny, always); allow for 10 minutes
//! ([`TEMPORARY_ALLOW_MS`]); allow until reboot; allow always.
//!
//! # What a prompt withholds ([`withheld_offers`])
//!
//! A choice the timing normally offers but the product cannot honour now is
//! not silently dropped: it is listed in `Prompt.withheld` with a reason
//! code, and the UI shows it disabled with that reason. A `Decide` naming it
//! is refused with `NotOffered` (it is not among the offers).
//!
//! * After and Suspicion: "restrict this program's network" (`net` deny) is
//!   withheld while `net` is below `RestrictAfter`, unless a rule already
//!   restricts the program (then nothing is missing: the restriction is in
//!   force). The reason is the filtering platform's own reason code when the
//!   platform is the cause (it is not `working` or `partial`; for example
//!   `wfp.engine_unavailable`, or `not_subscribed` when it was never
//!   started) and that code is one of `r13_model::reason::ALL`; otherwise
//!   `offer.not_enforceable`.
//! * Before: nothing is ever withheld. A Before prompt exists only while
//!   `net` is `PreventBefore` (the platform blocked the connection), and
//!   then every one of its four choices can be honoured.
//! * The strict-mode refusal of "allow always" for a program in a
//!   user-writable location is not a withheld choice: it is a policy
//!   decision made when the answer arrives (`PolicyRefused`), not something
//!   the product cannot do.
//!
//! The restriction is a path rule because the filtering platform blocks by
//! path; the exceptions in a Before prompt are pinned to the content seen, so
//! they are more specific than the restriction and win while they last, and
//! when they end the restriction applies again.
//!
//! Prompts live [`PROMPT_TTL_MS`] = 120 s. Unanswered: `Ask` (After,
//! Suspicion) or `Deny` (Before: the block stays).
//!
//! Each client is sent the prompt with `scope` set to the scope its answer
//! would get: `machine` for an elevated administrator, `user` for every
//! other client (`r13_policy::scope_for`). A prompt shown to two clients may
//! therefore say two different things, each true for its reader.
//!
//! # The digest
//!
//! A candidate the incident grouper places in the digest (`Digest`) is not
//! shown; the core remembers the incident with the visibility scope of the
//! record that put it there, and forgets it when a later candidate of the
//! same incident is shown (`ShowNew`, `UpdateExisting`). `Status.digest_pending`
//! is the number of remembered incidents a client may see whose latest
//! occurrence lies within [`DIGEST_PENDING_WINDOW_MS`]. The memory holds at
//! most as many incidents as the grouper ([`MAX_INCIDENTS`]): when it holds
//! more, the incidents the grouper evicted or has shown since are dropped.
//!
//! # Decide
//!
//! 1. The client must be allowed to send commands (`Unauthorized`), and the
//!    nonce, if it names an open prompt, must name one the client may see
//!    (`Unauthorized`; the prompt is not touched).
//! 2. A client that is not elevated may not answer a prompt about a process
//!    of another account (`ElevationRequired`; the prompt stays open): its
//!    rule would be of the user scope, limited to its own account, and would
//!    not reach the process the prompt is about. A prompt whose process
//!    account is unknown (a Before prompt is about the program, not a
//!    process) may be answered by every client that sees it.
//! 3. The prompt book validates the answer; inside its gate the actor is
//!    authorized (`ElevationRequired`) and the store's dry run is made
//!    (`PolicyRefused`, `StoreFull`, `ElevationRequired` for a rule of the
//!    user scope that a machine rule in force would always overrule, ...). A
//!    refusal in the gate keeps the prompt open and the nonce unused.
//! 4. The rule is added, of the actor's scope; 5. each policy change is
//!    journaled; 6. the policy is persisted; 7. the block list is
//!    recomputed; 8. the client gets its `DecisionResult` with the rule's
//!    scope; 9. every other client that was shown the prompt gets
//!    `PromptClosed { answered }`. Open prompts that a rule now decides are
//!    withdrawn.
//!
//! # Revoke
//!
//! Command allowed (`Unauthorized`); `policy_version` current
//! (`StalePolicy`); rule exists (`UnknownReference`); authorized
//! (`ElevationRequired`); a client that is not elevated may remove only the
//! rules of the user scope its own account created
//! (`r13_policy::may_revoke_without_elevation`, else `ElevationRequired`);
//! then journal, persist, block list, reply: `DecisionResult` with `rule` =
//! the revoked id and `scope` = its scope on success, both `None` with the
//! error otherwise.
//!
//! # The block list
//!
//! Each application with a `net` deny rule in force is evaluated with the
//! identity the dossier last saw (or a path-only identity) at
//! `PreventBefore`:
//!
//! 1. for a process of an unknown account, so only the machine rules take
//!    part. When a machine deny rule is in force and the verdict is `Deny`,
//!    and either a machine rule decided it (a machine rule decides for every
//!    account) or every account with `net` rules of its own for the
//!    application is denied as well, the application is blocked for every
//!    user. When a machine rule decided anything else, nothing is blocked.
//! 2. Otherwise, for each account with `net` rules of its own for the
//!    application: when a deny rule of that account or of the machine is in
//!    force and the account's verdict is `Deny`, the application is blocked
//!    for that account only.
//!
//! A deny rule of one account therefore never blocks another account. The
//! list is sent with `SetNetworkBlocked` whenever it changes, and at start.
//!
//! # Pinned exceptions
//!
//! An allow exception pinned to a content hash (the "allow" choices of a
//! Before prompt) stops applying when the program's file changes, and the
//! deny rule under it applies again. Files are hashed when a process starts,
//! never in between. So when a process of a program starts (or is first
//! seen), its record is stored and an allow exception of the program's
//! network that reaches the process's account is pinned, the block list is
//! recomputed at once with the identity just seen. When that changed whether
//! the account's processes of the program are blocked, a `NetBlockChanged`
//! record is journaled: `blocked`, the exception, and why (`content_changed`
//! or `content_unknown` when it no longer applies, `rule` when it applies
//! again). A file replaced while none of its processes starts is noticed at
//! the next start. The filtering platform blocks by path, so the new state
//! holds for the new connections of every process started from that path for
//! the account, the ones already running included.
//!
//! A start whose record the flood limiter drops (the `flood` module) is
//! checked all the same when its image may be the file of a pinned
//! exception: the image as the process sensor reports it (a device path)
//! ends with the exception's path without its drive. The dropped start is
//! kept in the process table's entry of the instance (one per entry, so
//! never more than the table holds, [`super::MAX_PROCESSES`]) and its
//! identity is asked for at once. When the answer shows content the dossier
//! does not know for the program, the start is journaled after all (outside
//! the flood limit, once per change of content), which checks the exception
//! as above; otherwise the block list already holds for that content and
//! nothing is journaled.
//!
//! What a recheck does NOT prove:
//! * Between the start and the recheck the new content runs with the old
//!   state: the process sensor's delivery, the wait for the identity (up to
//!   [`super::IDENTITY_WAIT_MS`]) and the hashing of the file.
//! * The hash is the identity pipeline's: its cache answers the content it
//!   hashed before for a file of the same path, size and last write time
//!   (the `runtime::identity` module, *Identity cache*). Whoever may replace
//!   the file may also set its write time back, and a pinned program may load
//!   new code without changing its own file at all. A pinned exception binds
//!   the file the user allowed; it does not prove what the process runs.

use std::collections::{BTreeMap, BTreeSet};

use r13_analytics::grouping::{Candidate, MAX_INCIDENTS, Placement, Presentation};
use r13_model::{
    Actor, AppIdentity, AppKey, BootId, Capability, CapabilityStatus, Decision, DecisionCommand, Enforcement, IpcError,
    IpcErrorCode, JournalRecord, Mode, Observation, ObservationKind, Offer, PathClass, PolicyChange, ProcessKey,
    Prompt, PromptClosedReason, PromptTiming, RecordBody, RiskLevel, RiskSummary, Rule, RuleId, RuleScope,
    ServerMessage, SourceHealth, SourceId, SubjectMatch, Term, Timestamp, Verdict, VerdictReason, WithheldOffer,
    reason,
};
use r13_policy::{
    IssueRequest, PromptEnd, added_rule_id, authorize, may_revoke_without_elevation, reaches, scope_for, term_has_ended,
};

use super::caps::delivering;
use super::history::{Scope, Viewer};
use super::io::{ClientId, Effect, IdentityQuery, NetBlock, Resolution};
use super::observe::Known;
use super::{Core, OpenPrompt, enforcement_of, ipc_error, send};

/// Life of a prompt.
pub const PROMPT_TTL_MS: u64 = 120_000;
/// Length of the "allow for 10 minutes" exception of a Before prompt.
pub const TEMPORARY_ALLOW_MS: i64 = 600_000;

/// Incidents in the digest whose latest occurrence is at most this old are
/// counted in `Status.digest_pending`: 24 hours, the range of the activity
/// chart. A choice, not a measurement.
pub const DIGEST_PENDING_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

/// A prompt the core decided to issue, before it has a record number.
#[derive(Clone, Debug)]
pub(super) struct PromptPlan {
    timing: PromptTiming,
    capability: Capability,
    app: AppIdentity,
    /// The account the subject process runs as, when known.
    user: Option<String>,
    subject: SubjectMatch,
    risk: Option<RiskSummary>,
    offers: Vec<Offer>,
    withheld: Vec<WithheldOffer>,
    on_timeout: Decision,
    /// What the incident grouper is asked once the record is stored.
    candidate: Candidate,
}

/// The offers of an After or Suspicion prompt about `capability`.
pub fn after_offers(capability: Capability, net: Enforcement, already_restricted: bool, boot: &BootId) -> Vec<Offer> {
    let mut offers = vec![
        Offer { capability, decision: Decision::Allow, term: Term::UntilReboot { boot: boot.clone() } },
        Offer { capability, decision: Decision::Allow, term: Term::Forever },
    ];
    if net >= Enforcement::RestrictAfter && !already_restricted {
        offers.push(Offer { capability: Capability::Net, decision: Decision::Deny, term: Term::Forever });
    }
    offers
}

/// The choices an After or Suspicion prompt leaves out although its timing
/// normally offers them, each with its reason (module documentation, *What a
/// prompt withholds*). `net` is the enforcement of `net` in the capability
/// table, `already_restricted` whether a rule already restricts the
/// program's network, `wfp` the filtering platform's health (`None` when the
/// monitor does not list it, which counts as not delivering).
///
/// The result is empty exactly when [`after_offers`] with the same `net` and
/// `already_restricted` includes the network restriction, or a rule already
/// restricts the program.
pub fn withheld_offers(net: Enforcement, already_restricted: bool, wfp: Option<&SourceHealth>) -> Vec<WithheldOffer> {
    if already_restricted || net >= Enforcement::RestrictAfter {
        return Vec::new();
    }
    let platform_failed = wfp.is_none_or(|health| !delivering(health.state));
    let reason = match wfp {
        Some(health) if platform_failed && reason::ALL.contains(&health.reason.as_str()) => health.reason.clone(),
        _ => reason::OFFER_NOT_ENFORCEABLE.to_string(),
    };
    vec![WithheldOffer { capability: Capability::Net, decision: Decision::Deny, reason }]
}

/// The offers of a Before prompt about a blocked connection at `now_utc_ms`.
pub fn before_offers(now_utc_ms: i64, boot: &BootId) -> Vec<Offer> {
    vec![
        Offer { capability: Capability::Net, decision: Decision::Deny, term: Term::Forever },
        Offer {
            capability: Capability::Net,
            decision: Decision::Allow,
            term: Term::Until { utc_ms: now_utc_ms.saturating_add(TEMPORARY_ALLOW_MS) },
        },
        Offer {
            capability: Capability::Net,
            decision: Decision::Allow,
            term: Term::UntilReboot { boot: boot.clone() },
        },
        Offer { capability: Capability::Net, decision: Decision::Allow, term: Term::Forever },
    ]
}

/// Capabilities an After prompt may be about.
const fn asks_after(capability: Capability) -> bool {
    matches!(
        capability,
        Capability::ClipRead | Capability::ClipWrite | Capability::KbdHook | Capability::KbdPoll | Capability::KbdRaw
    )
}

/// File name of the window host, which is built into the same directory as
/// the service.
const WINDOW_HOST_FILE: &str = "radar13.exe";

/// The image paths of RADAR-13's own components for a service running from
/// `service_image` (module documentation, *Prompts that are not asked*): the
/// service image itself and the window host beside it, in the same
/// directory (the build directory of a developer build, the installation
/// directory of an installed one). Empty for an empty path.
pub fn own_component_images(service_image: &str) -> Vec<String> {
    if service_image.is_empty() {
        return Vec::new();
    }
    let mut images = vec![service_image.to_string()];
    if let Some(cut) = service_image.rfind(['\\', '/']) {
        let directory = service_image.get(..=cut).unwrap_or_default();
        images.push(format!("{directory}{WINDOW_HOST_FILE}"));
    }
    images
}

/// A path in the form it is compared in: without a `\\?\` prefix, with
/// backslashes, lower-cased.
fn comparable_path(path: &str) -> String {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    path.replace('/', "\\").to_lowercase()
}

/// Whether `path` is exactly one of the images in `own`.
pub(super) fn is_own_component(own: &[String], path: &str) -> bool {
    let wanted = comparable_path(path);
    !wanted.is_empty() && own.iter().any(|image| comparable_path(image) == wanted)
}

/// Whether the image `image` as the process sensor reports it (a device
/// path such as `\Device\HarddiskVolume3\Tools\a.exe`, or a drive path) may
/// be the file at the Win32 path `path`: the same path, or `path` without its
/// drive (`\Tools\a.exe`) ends `image`. A pre-filter only: the identity of
/// the process decides.
fn image_may_be_path(image: &str, path: &str) -> bool {
    let image = comparable_path(image);
    let path = comparable_path(path);
    if path.is_empty() {
        return false;
    }
    if image == path {
        return true;
    }
    let bytes = path.as_bytes();
    let tail = match bytes {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => path.get(2..).unwrap_or_default(),
        _ => return false,
    };
    tail.len() > 1 && image.ends_with(tail)
}

/// The account a rule is limited to, as a comparable value: `None` for a
/// rule of the machine scope, the creator's SID in upper case for a rule of
/// the user scope.
fn owner_of(rule: &Rule) -> Option<String> {
    (rule.scope == RuleScope::User).then(|| rule.created_by.sid.to_ascii_uppercase())
}

impl Core {
    /// Is a prompt meaningful for this observation, and with which offers
    /// and withheld choices? The incident grouper is asked later, in
    /// [`Core::issue_prompt`], once the record is stored.
    pub(super) fn plan_prompt(
        &self,
        obs: &Observation,
        known: &Known,
        verdict: Option<&Verdict>,
        risk: Option<&RiskSummary>,
        table: &[CapabilityStatus],
        now: Timestamp,
    ) -> Option<PromptPlan> {
        if !known.resolved {
            return None;
        }
        let app = known.app.as_ref()?;
        let verdict = verdict?;
        let capability = obs.kind.capability()?;
        let level = risk.map_or(RiskLevel::Info, |risk| risk.level);
        let net = enforcement_of(table, Capability::Net);
        let boot = &self.config.boot;
        let (timing, subject, offers, withheld, on_timeout) = match &obs.kind {
            ObservationKind::NetworkAttempt { blocked: true, existing_connection: false, .. } => {
                if net != Enforcement::PreventBefore {
                    return None;
                }
                let sha256 = app.sha256.clone()?;
                let subject = SubjectMatch::pinned(app.key.clone(), Some(sha256));
                (PromptTiming::Before, subject, before_offers(now.utc_ms, boot), Vec::new(), Decision::Deny)
            }
            ObservationKind::NetworkAttempt { .. } => return None,
            kind => {
                let process = kind.subject()?;
                let suspicious = level == RiskLevel::Suspicious;
                if !process.is_exact()
                    || !asks_after(capability)
                    || verdict.rule.is_some()
                    || !(verdict.decision == Decision::Ask || suspicious)
                    || (capability == Capability::ClipWrite && !suspicious)
                {
                    return None;
                }
                let restricted =
                    self.store.evaluate_for(app, known.user_sid.as_deref(), Capability::Net, now.utc_ms, boot, net);
                let already_restricted = restricted.rule.is_some() && restricted.decision == Decision::Deny;
                let timing = if suspicious { PromptTiming::Suspicion } else { PromptTiming::After };
                let subject = SubjectMatch::pinned(app.key.clone(), None);
                let health = self.monitor.snapshot(now);
                let wfp = health.iter().find(|source| source.source == SourceId::Wfp);
                let offers = after_offers(capability, net, already_restricted, boot);
                (timing, subject, offers, withheld_offers(net, already_restricted, wfp), Decision::Ask)
            }
        };
        let candidate = Candidate { app: app.key.clone(), capability, timing, level, at_utc_ms: obs.at.utc_ms };
        Some(PromptPlan {
            timing,
            capability,
            app: app.clone(),
            user: known.user_sid.clone(),
            subject,
            risk: risk.cloned(),
            offers,
            withheld,
            on_timeout,
            candidate,
        })
    }

    /// The last step of the life of an observation: the incident grouper
    /// decides whether the stored record opens a prompt; if so the prompt
    /// book issues it and it is shown to the clients that may see the record
    /// and may decide.
    pub(super) fn issue_prompt(
        &mut self,
        record: &JournalRecord,
        scope: Scope,
        plan: PromptPlan,
        table: &[CapabilityStatus],
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let presentation = Presentation { mode: self.store.mode(), quiet: false };
        let placement = self.grouper.offer(plan.candidate, presentation);
        self.note_digest(&placement, scope);
        if !placement.interrupts() {
            return;
        }
        let request = IssueRequest {
            seq: record.seq,
            nonce: self.nonce(),
            now_utc_ms: now.utc_ms,
            ttl_ms: PROMPT_TTL_MS,
            policy_version: self.store.version(),
            timing: plan.timing,
            capability: plan.capability,
            app: plan.app,
            subject: plan.subject,
            risk: plan.risk,
            offers: plan.offers,
            on_timeout: plan.on_timeout,
        };
        let prompt = match self.prompts.issue_withholding(request, plan.withheld, table) {
            Ok(prompt) => prompt,
            Err(_) => {
                self.stats.prompts_refused = self.stats.prompts_refused.saturating_add(1);
                return;
            }
        };
        self.stats.prompts_issued = self.stats.prompts_issued.saturating_add(1);
        let mut shown = BTreeSet::new();
        for (id, client) in self.clients.iter() {
            if client.receives_events() && scope.visible_to(client.viewer()) {
                let prompt = Prompt { scope: Some(scope_for(&client.actor)), ..prompt.clone() };
                send(fx, id, ServerMessage::Prompt { prompt });
                shown.insert(id);
            }
        }
        self.open_prompts.insert(prompt.seq, OpenPrompt { prompt, scope, shown, user: plan.user });
        // The book may have evicted its oldest prompt to make room.
        self.sweep_prompts(now, fx);
    }

    /// Keeps the digest's scopes in step with a placement (module
    /// documentation, *The digest*).
    fn note_digest(&mut self, placement: &Placement, scope: Scope) {
        let incident = placement.incident();
        match placement {
            Placement::Digest { .. } => {
                self.digest.insert(incident.id, scope);
            }
            Placement::ShowNew { .. } | Placement::UpdateExisting { .. } => {
                self.digest.remove(&incident.id);
            }
        }
        if self.digest.len() > MAX_INCIDENTS {
            let grouper = &self.grouper;
            self.digest.retain(|id, _| grouper.incident(*id).is_some_and(|incident| !incident.shown));
        }
    }

    /// The number of incidents in the digest a client of `viewer` may see
    /// whose latest occurrence lies within [`DIGEST_PENDING_WINDOW_MS`] of
    /// `now` (`Status.digest_pending`).
    pub(super) fn digest_pending(&self, viewer: Viewer, now: Timestamp) -> u32 {
        let since = now.utc_ms.saturating_sub(DIGEST_PENDING_WINDOW_MS);
        let count = self
            .digest
            .iter()
            .filter(|(id, scope)| {
                scope.visible_to(viewer)
                    && self
                        .grouper
                        .incident(**id)
                        .is_some_and(|incident| !incident.shown && incident.last_utc_ms >= since)
            })
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// Pushes `PromptClosed` for every prompt that ended unanswered.
    pub(super) fn sweep_prompts(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        for ended in self.prompts.sweep(now.utc_ms) {
            self.close_prompt(ended.seq, ended.cause.closed_reason(), None, fx);
        }
    }

    /// Removes an open prompt and tells the clients that were shown it,
    /// except `skip`.
    fn close_prompt(&mut self, seq: u64, reason: PromptClosedReason, skip: Option<ClientId>, fx: &mut Vec<Effect>) {
        let Some(open) = self.open_prompts.remove(&seq) else { return };
        for client in open.shown {
            if Some(client) != skip && self.clients.get(client).is_some() {
                send(fx, client, ServerMessage::PromptClosed { seq, reason });
            }
        }
    }

    /// Withdraws every open prompt (shutdown).
    pub(super) fn withdraw_all(&mut self, fx: &mut Vec<Effect>) {
        let seqs: Vec<u64> = self.open_prompts.keys().copied().collect();
        for seq in seqs {
            if self.prompts.withdraw(seq) {
                self.close_prompt(seq, PromptEnd::Withdrawn.closed_reason(), None, fx);
            } else {
                self.open_prompts.remove(&seq);
            }
        }
    }

    /// Withdraws open prompts that a rule now decides.
    fn withdraw_decided(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let table = self.capabilities(now);
        let decided: Vec<u64> = self
            .open_prompts
            .iter()
            .filter(|(_, open)| {
                let prompt = &open.prompt;
                let verdict = self.store.evaluate_for(
                    &prompt.app,
                    open.user.as_deref(),
                    prompt.capability,
                    now.utc_ms,
                    &self.config.boot,
                    enforcement_of(&table, prompt.capability),
                );
                verdict.rule.is_some() && (prompt.timing != PromptTiming::Before || verdict.decision == Decision::Allow)
            })
            .map(|(seq, _)| *seq)
            .collect();
        for seq in decided {
            if self.prompts.withdraw(seq) {
                self.close_prompt(seq, PromptEnd::Withdrawn.closed_reason(), None, fx);
            }
        }
    }

    /// Sends the open prompts a newly greeted client may see and decide.
    pub(super) fn show_open_prompts(&mut self, client: ClientId, fx: &mut Vec<Effect>) {
        let Some((viewer, scope)) =
            self.clients.get(client).filter(|c| c.receives_events()).map(|c| (c.viewer(), scope_for(&c.actor)))
        else {
            return;
        };
        for open in self.open_prompts.values_mut() {
            if open.scope.visible_to(viewer) {
                let prompt = Prompt { scope: Some(scope), ..open.prompt.clone() };
                send(fx, client, ServerMessage::Prompt { prompt });
                open.shown.insert(client);
            }
        }
    }

    pub(super) fn on_decide(
        &mut self,
        client: ClientId,
        request: u64,
        command: &DecisionCommand,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let Some(entry) = self.clients.get(client) else { return };
        let actor = entry.actor.clone();
        let viewer = entry.viewer();
        let scope = scope_for(&actor);
        let reply = |fx: &mut Vec<Effect>, version: u64, rule: Option<RuleId>, error: Option<IpcError>| {
            let scope = rule.is_some().then_some(scope);
            send(fx, client, ServerMessage::DecisionResult { request, policy_version: version, rule, error, scope });
        };
        if !entry.may_command() {
            let error = ipc_error(IpcErrorCode::Unauthorized, "this client may only read its status");
            reply(fx, self.store.version(), None, Some(error));
            return;
        }
        // The nonce of a prompt the client may not see is refused before the
        // prompt book is touched, so a refusal cannot close somebody else's prompt.
        let open = self.open_prompts.values().find(|open| open.prompt.nonce == command.nonce);
        if open.is_some_and(|open| !open.scope.visible_to(viewer)) {
            let error = ipc_error(IpcErrorCode::Unauthorized, "the prompt belongs to another session");
            reply(fx, self.store.version(), None, Some(error));
            return;
        }
        // A rule of the user scope would not reach a process of another
        // account: such an answer needs an administrator (module
        // documentation, *Decide*). The prompt stays open.
        if !actor.elevated
            && open.and_then(|open| open.user.as_deref()).is_some_and(|user| !user.eq_ignore_ascii_case(&actor.sid))
        {
            let error = ipc_error(IpcErrorCode::ElevationRequired, "the program runs as another account");
            reply(fx, self.store.version(), None, Some(error));
            return;
        }
        if self.journal_failing {
            let error =
                ipc_error(IpcErrorCode::Unavailable, "the policy journal is unavailable; no decision was applied");
            reply(fx, self.store.version(), None, Some(error));
            return;
        }

        let store = &self.store;
        let boot = &self.config.boot;
        let validated = self.prompts.validate_with(command, now.utc_ms, store.version(), |decision| {
            let action = store.action_for_add_by(
                &decision.subject,
                decision.capability,
                decision.decision,
                &actor,
                now.utc_ms,
                boot,
            );
            authorize(store.mode(), &actor, &action)
                .map_err(|code| ipc_error(code, "this decision weakens the policy in strict mode"))?;
            store
                .check_add_rule(&decision.new_rule(None), &actor, now.utc_ms, boot, decision.app_path_class)
                .map_err(|error| ipc_error(error.ipc_code(), &error.to_string()))
        });
        let decision = match validated {
            Ok(decision) => decision,
            Err(error) => {
                reply(fx, self.store.version(), None, Some(error));
                // Endings caused by the refusal (expired, rejected) go out now.
                self.sweep_prompts(now, fx);
                return;
            }
        };
        let changes = match self.store.add_rule(
            decision.new_rule(None),
            &actor,
            now.utc_ms,
            &self.config.boot,
            decision.app_path_class,
        ) {
            Ok(changes) => changes,
            Err(error) => {
                reply(fx, self.store.version(), None, Some(ipc_error(error.ipc_code(), &error.to_string())));
                self.close_prompt(decision.seq, PromptClosedReason::Rejected, None, fx);
                return;
            }
        };
        let rule = added_rule_id(&changes);
        self.policy_changed(changes, now, fx);
        reply(fx, self.store.version(), rule, None);
        self.close_prompt(decision.seq, PromptEnd::Answered.closed_reason(), Some(client), fx);
        self.withdraw_decided(now, fx);
    }

    pub(super) fn on_revoke(
        &mut self,
        client: ClientId,
        request: u64,
        rule: RuleId,
        policy_version: u64,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        // On success `rule` is the revoked id and `scope` its scope; a
        // refusal names neither.
        let scope = self.store.rule(rule).map(|stored| stored.scope);
        let reply = |fx: &mut Vec<Effect>, version: u64, error: Option<IpcError>| {
            let (rule, scope) = if error.is_none() { (Some(rule), scope) } else { (None, None) };
            send(fx, client, ServerMessage::DecisionResult { request, policy_version: version, rule, error, scope });
        };
        let Some(entry) = self.clients.get(client) else { return };
        let actor: Actor = entry.actor.clone();
        let refuse = |code: IpcErrorCode, message: &str| Some(ipc_error(code, message));
        let version = self.store.version();
        if !entry.may_command() {
            return reply(fx, version, refuse(IpcErrorCode::Unauthorized, "this client may only read its status"));
        }
        if policy_version != version {
            return reply(fx, version, refuse(IpcErrorCode::StalePolicy, "the policy changed"));
        }
        let Some(action) = self.store.action_for_revoke(rule) else {
            return reply(fx, version, refuse(IpcErrorCode::UnknownReference, "no such rule"));
        };
        if let Err(code) = authorize(self.store.mode(), &actor, &action) {
            return reply(fx, version, refuse(code, "removing this rule weakens the policy in strict mode"));
        }
        if self.store.rule(rule).is_some_and(|stored| !may_revoke_without_elevation(stored, &actor)) {
            let why = "the rule applies to every user or was created by another user";
            return reply(fx, version, refuse(IpcErrorCode::ElevationRequired, why));
        }
        if self.journal_failing {
            return reply(
                fx,
                version,
                refuse(IpcErrorCode::Unavailable, "the policy journal is unavailable; no rule was revoked"),
            );
        }
        match self.store.revoke(rule, &actor) {
            Ok(changes) => {
                self.policy_changed(changes, now, fx);
                reply(fx, self.store.version(), None);
                self.withdraw_decided(now, fx);
            }
            Err(error) => reply(fx, version, Some(ipc_error(error.ipc_code(), &error.to_string()))),
        }
    }

    /// Steps after a change of the policy store: journal each change,
    /// persist the policy, recompute the block list.
    pub(super) fn policy_changed(&mut self, changes: Vec<PolicyChange>, now: Timestamp, fx: &mut Vec<Effect>) {
        if changes.is_empty() {
            return;
        }
        let mut journaled = true;
        for change in changes {
            journaled &= self.journal(RecordBody::Policy { change }, now, fx).is_some();
        }
        fx.push(Effect::PersistPolicy { snapshot: Box::new(self.store.snapshot()), journaled });
        self.update_blocked(now, fx);
    }

    pub(super) fn persist_policy(&mut self, fx: &mut Vec<Effect>) {
        fx.push(Effect::PersistPolicy { snapshot: Box::new(self.store.snapshot()), journaled: !self.journal_failing });
    }

    /// Recomputes the block list and sends it when it changed.
    pub(super) fn update_blocked(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let targets = self.blocked_targets(now);
        if self.blocked.as_ref() != Some(&targets) {
            self.blocked = Some(targets.clone());
            fx.push(Effect::SetNetworkBlocked { targets });
        }
    }

    /// The block list (module documentation, *The block list*): sorted,
    /// without duplicates.
    fn blocked_targets(&self, now: Timestamp) -> Vec<NetBlock> {
        let boot = &self.config.boot;
        // Per application with a `net` deny rule in force: the owners of its
        // deny rules and the accounts with `net` rules of their own.
        let mut owners: BTreeMap<&AppKey, (BTreeSet<Option<String>>, BTreeSet<String>)> = BTreeMap::new();
        let in_force =
            |rule: &&Rule| rule.capability == Capability::Net && !term_has_ended(&rule.term, now.utc_ms, boot);
        for rule in self.store.rules().iter().filter(in_force) {
            if rule.decision == Decision::Deny {
                owners.entry(&rule.subject.app).or_default().0.insert(owner_of(rule));
            }
        }
        for rule in self.store.rules().iter().filter(in_force) {
            if let (Some(entry), Some(owner)) = (owners.get_mut(&rule.subject.app), owner_of(rule)) {
                entry.1.insert(owner);
            }
        }
        let mut targets = Vec::new();
        for (key, (deny_owners, accounts)) in owners {
            let identity = self
                .dossier
                .get(key)
                .map(|dossier| dossier.identity().clone())
                .unwrap_or_else(|| AppIdentity::from_path_only(key.as_str(), PathClass::Unknown));
            let denied = |user: Option<&str>| {
                let verdict = self.store.evaluate_for(
                    &identity,
                    user,
                    Capability::Net,
                    now.utc_ms,
                    boot,
                    Enforcement::PreventBefore,
                );
                (verdict.decision == Decision::Deny, verdict.rule.is_some())
            };
            let path = key.as_str().to_string();
            let (machine_denied, by_machine_rule) = denied(None);
            if deny_owners.contains(&None)
                && machine_denied
                && (by_machine_rule || accounts.iter().all(|sid| denied(Some(sid)).0))
            {
                targets.push(NetBlock { path, user_sid: None });
                continue;
            }
            if by_machine_rule {
                // A machine rule decides for every account, and it does not deny.
                continue;
            }
            for sid in accounts {
                let grounded = deny_owners.contains(&None) || deny_owners.contains(&Some(sid.clone()));
                if grounded && denied(Some(&sid)).0 {
                    targets.push(NetBlock { path: path.clone(), user_sid: Some(sid) });
                }
            }
        }
        targets.sort();
        targets.dedup();
        targets
    }

    /// Whether the block list in force blocks the network of `key` for a
    /// process of the account `user` (`None`: unknown, which only a block
    /// for every user reaches).
    fn blocked_for(&self, key: &AppKey, user: Option<&str>) -> bool {
        self.blocked.iter().flatten().any(|target| {
            target.path == key.as_str()
                && target.user_sid.as_deref().is_none_or(|sid| user.is_some_and(|user| sid.eq_ignore_ascii_case(user)))
        })
    }

    /// The flood limiter dropped `start`, the start (or first sighting) of
    /// a process from `image_lower` (module documentation, *Pinned
    /// exceptions*): when the image may be the file of a pinned exception,
    /// the start is kept in the process table and the identity is asked for
    /// once.
    pub(super) fn recheck_dropped_start(
        &mut self,
        start: &Observation,
        image_lower: &str,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let Some(process) = start.kind.subject().filter(ProcessKey::is_exact) else {
            return;
        };
        if self.pinned_exception_may_be(image_lower, now) && self.processes.want_recheck(process, start.clone()) {
            fx.push(Effect::ResolveIdentity { query: IdentityQuery::Process(process) });
        }
    }

    /// The answer to a question of [`Core::recheck_dropped_start`] arrived:
    /// when it shows content the dossier does not know for the program, the
    /// dropped start is journaled after all, which checks the exception like
    /// any stored start; otherwise the block list already holds for it.
    pub(super) fn recheck_answered(
        &mut self,
        process: &ProcessKey,
        resolution: Option<&Resolution>,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let Some(start) = self.processes.take_recheck(process) else {
            return;
        };
        let Some(found) = resolution else {
            return;
        };
        let known_content = self.dossier.get(&found.app.key).map(|dossier| dossier.identity().sha256.clone());
        if known_content.as_ref() == Some(&found.app.sha256) {
            return;
        }
        let (session, image) = self
            .processes
            .get(process)
            .map(|entry| (entry.session(), entry.image.clone()))
            .unwrap_or((found.session, None));
        self.commit(start, Known::from_resolution(found, session, image), now, fx);
    }

    /// Whether a live allow exception of some program's network is pinned to
    /// a content hash and its path, without the drive, ends `image_lower` (a
    /// device path as the process sensor reports it).
    fn pinned_exception_may_be(&self, image_lower: &str, now: Timestamp) -> bool {
        let boot = &self.config.boot;
        self.store.rules().iter().any(|rule| {
            rule.capability == Capability::Net
                && rule.decision == Decision::Allow
                && rule.subject.sha256.is_some()
                && !term_has_ended(&rule.term, now.utc_ms, boot)
                && image_may_be_path(image_lower, rule.subject.app.as_str())
        })
    }

    /// A process of `app` started (or was first seen) as the account `user`
    /// in `session`, and its record is stored, so the dossier knows the
    /// content it started from (module documentation, *Pinned exceptions*).
    /// When an allow exception of the program's network that reaches the
    /// account is pinned to a content hash, the block list is recomputed at
    /// once; when that changed whether the account's processes of the program
    /// are blocked, a `NetBlockChanged` record says so and why.
    pub(super) fn recheck_pinned_exception(
        &mut self,
        app: &AppIdentity,
        user: Option<&str>,
        session: Option<u32>,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        let boot = &self.config.boot;
        let pinned: Vec<&Rule> = self
            .store
            .rules()
            .iter()
            .filter(|rule| {
                rule.subject.app == app.key
                    && rule.capability == Capability::Net
                    && rule.decision == Decision::Allow
                    && rule.subject.sha256.is_some()
                    && reaches(rule, user)
                    && !term_has_ended(&rule.term, now.utc_ms, boot)
            })
            .collect();
        if pinned.is_empty() {
            return;
        }
        let verdict = self.store.evaluate_for(app, user, Capability::Net, now.utc_ms, boot, Enforcement::PreventBefore);
        let Some(exception) = pinned
            .iter()
            .find(|rule| Some(rule.id) == verdict.rule)
            .or_else(|| pinned.iter().max_by_key(|rule| rule.id))
            .map(|rule| (rule.id, rule.subject.sha256.clone()))
        else {
            return;
        };
        let before = self.blocked_for(&app.key, user);
        self.update_blocked(now, fx);
        let blocked = self.blocked_for(&app.key, user);
        if blocked == before {
            return;
        }
        let (rule, pin) = exception;
        let reason = match (&app.sha256, &pin) {
            _ if !blocked => VerdictReason::Rule,
            (None, _) => VerdictReason::ContentUnknown,
            (Some(actual), Some(wanted)) if actual.eq_ignore_ascii_case(wanted) => VerdictReason::Rule,
            (Some(_), _) => VerdictReason::ContentChanged,
        };
        let body = RecordBody::NetBlockChanged {
            app: app.key.clone(),
            sha256: app.sha256.clone(),
            blocked,
            reason,
            rule,
            session,
        };
        self.journal(body, now, fx);
    }

    /// The mode in force.
    pub(super) fn mode(&self) -> Mode {
        self.store.mode()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot() -> BootId {
        BootId("0000000000000001".to_string())
    }

    fn restricts(offers: &[Offer]) -> bool {
        offers.iter().any(|offer| {
            offer.capability == Capability::Net && offer.decision == Decision::Deny && offer.term == Term::Forever
        })
    }

    #[test]
    fn after_offers_restrict_the_network_only_when_the_build_can() {
        for net in [Enforcement::None, Enforcement::Observe, Enforcement::Warn] {
            let offers = after_offers(Capability::ClipRead, net, false, &boot());
            assert!(!restricts(&offers), "{net:?} cannot restrict");
            assert_eq!(offers.len(), 2);
        }
        for net in [Enforcement::RestrictAfter, Enforcement::PreventBefore] {
            let offers = after_offers(Capability::ClipRead, net, false, &boot());
            assert!(restricts(&offers), "{net:?} can restrict");
            assert_eq!(offers.len(), 3);
            assert!(!restricts(&after_offers(Capability::ClipRead, net, true, &boot())), "already restricted");
        }
        let offers = after_offers(Capability::KbdHook, Enforcement::None, false, &boot());
        assert_eq!(offers[0].term, Term::UntilReboot { boot: boot() });
        assert_eq!(offers[1].term, Term::Forever);
        assert!(
            offers.iter().all(|offer| offer.capability == Capability::KbdHook && offer.decision == Decision::Allow)
        );
    }

    fn wfp(state: r13_model::SourceState, why: &str) -> SourceHealth {
        SourceHealth {
            source: SourceId::Wfp,
            state,
            since_utc_ms: 0,
            last_event_utc_ms: None,
            last_selftest_utc_ms: None,
            lost_events: 0,
            reason: why.to_string(),
        }
    }

    #[test]
    fn a_failed_platform_withholds_the_restriction_with_its_own_reason() {
        use r13_model::SourceState::{Stale, Unavailable};
        for (state, why) in [(Unavailable, reason::WFP_ENGINE_UNAVAILABLE), (Unavailable, reason::NOT_SUBSCRIBED)] {
            let health = wfp(state, why);
            let withheld = withheld_offers(Enforcement::None, false, Some(&health));
            assert_eq!(
                withheld,
                vec![WithheldOffer { capability: Capability::Net, decision: Decision::Deny, reason: why.to_string() }]
            );
            // The withheld choice is exactly the one `after_offers` left out.
            let offers = after_offers(Capability::ClipRead, Enforcement::None, false, &boot());
            assert!(!restricts(&offers));
        }
        // A failed platform whose reason is not a known code: the generic one.
        let odd = wfp(Stale, "wfp.something_else");
        assert_eq!(withheld_offers(Enforcement::None, false, Some(&odd))[0].reason, reason::OFFER_NOT_ENFORCEABLE);
        assert_eq!(withheld_offers(Enforcement::None, false, None)[0].reason, reason::OFFER_NOT_ENFORCEABLE);
    }

    #[test]
    fn weak_enforcement_without_a_failed_platform_is_not_enforceable() {
        use r13_model::SourceState::{Partial, Working};
        for state in [Working, Partial] {
            let health = wfp(state, reason::OK);
            for net in [Enforcement::None, Enforcement::Observe, Enforcement::Warn] {
                let withheld = withheld_offers(net, false, Some(&health));
                assert_eq!(withheld.len(), 1);
                assert_eq!(withheld[0].reason, reason::OFFER_NOT_ENFORCEABLE, "{state:?} {net:?}");
            }
        }
    }

    #[test]
    fn nothing_is_withheld_when_the_restriction_is_offered_or_in_force() {
        let failed = wfp(r13_model::SourceState::Unavailable, reason::FAILED);
        for net in [Enforcement::RestrictAfter, Enforcement::PreventBefore] {
            assert!(withheld_offers(net, false, Some(&failed)).is_empty());
        }
        assert!(withheld_offers(Enforcement::None, true, Some(&failed)).is_empty(), "already restricted");
        for net in [Enforcement::None, Enforcement::Observe, Enforcement::Warn, Enforcement::RestrictAfter] {
            let offered = restricts(&after_offers(Capability::KbdHook, net, false, &boot()));
            assert_eq!(offered, withheld_offers(net, false, Some(&failed)).is_empty(), "{net:?}");
        }
    }

    #[test]
    fn only_a_keyboard_raw_input_registration_has_a_capability_to_ask_about() {
        use r13_model::raw_input::{RIDEV_INPUTSINK, RIDEV_PAGEONLY, RIDEV_REMOVE};
        let raw = |usage_page: u16, usage: u16, flags: u32| ObservationKind::RawInputRegistration {
            process: r13_model::ProcessKey::weak(4),
            usage_page,
            usage,
            flags,
            windows: 1,
            visible_windows: 1,
            succeeded: true,
        };
        // A joystick, a gamepad, a multi-axis controller, a mouse or a removal learns nothing typed.
        for kind in [
            raw(1, 4, RIDEV_INPUTSINK),
            raw(1, 5, RIDEV_INPUTSINK),
            raw(1, 8, RIDEV_INPUTSINK),
            raw(1, 2, RIDEV_INPUTSINK),
            raw(1, 6, RIDEV_REMOVE),
        ] {
            assert_eq!(kind.capability(), None, "{kind:?}");
        }
        for kind in [raw(1, 6, RIDEV_INPUTSINK), raw(1, 6, 0), raw(1, 7, 0), raw(1, 0, RIDEV_PAGEONLY)] {
            assert_eq!(kind.capability(), Some(Capability::KbdRaw), "{kind:?}");
            assert!(asks_after(Capability::KbdRaw));
        }
    }

    #[test]
    fn a_device_path_may_be_a_drive_path_with_the_same_tail() {
        let device = r"\Device\HarddiskVolume3\Tools\Sync.exe";
        assert!(image_may_be_path(device, r"C:\Tools\sync.exe"));
        assert!(image_may_be_path(device, r"\\?\D:\tools\SYNC.EXE"), "another drive: the identity decides");
        assert!(image_may_be_path(r"c:\tools\sync.exe", "C:/Tools/sync.exe"), "the same path");
        assert!(!image_may_be_path(r"\Device\HarddiskVolume3\Other\Tools\sync2.exe", r"C:\Tools\sync.exe"));
        assert!(!image_may_be_path(r"\Device\HarddiskVolume3\MyTools\sync.exe", r"C:\Tools\sync.exe"), "whole names");
        assert!(!image_may_be_path(device, r"C:\"), "no file");
        assert!(!image_may_be_path(device, ""));
        assert!(!image_may_be_path(device, "sync.exe"), "a bare name never matches a device path");
    }

    #[test]
    fn own_components_are_the_service_and_the_window_host_beside_it() {
        let installed = own_component_images(r"C:\Program Files\RADAR-13\radar13-service.exe");
        assert_eq!(
            installed,
            vec![
                r"C:\Program Files\RADAR-13\radar13-service.exe".to_string(),
                r"C:\Program Files\RADAR-13\radar13.exe".to_string()
            ]
        );
        assert!(is_own_component(&installed, r"c:\program files\radar-13\RADAR13.EXE"), "case");
        assert!(is_own_component(&installed, r"\\?\C:\Program Files\RADAR-13\radar13-service.exe"), "long path");
        assert!(is_own_component(&installed, "C:/Program Files/RADAR-13/radar13.exe"), "slashes");
        // The same name elsewhere is not one of them.
        assert!(!is_own_component(&installed, r"C:\Users\x\Downloads\radar13.exe"));
        assert!(!is_own_component(&installed, r"C:\Program Files\RADAR-13\radar13-setup.exe"));
        assert!(!is_own_component(&installed, ""));
        let dev = own_component_images(r"D:\src\RADAR-13\target\debug\radar13-service.exe");
        assert!(is_own_component(&dev, r"D:\src\RADAR-13\target\debug\radar13.exe"));
        assert!(!is_own_component(&dev, r"D:\src\RADAR-13\target\release\radar13.exe"), "another build");
        assert!(own_component_images("").is_empty());
        assert!(!is_own_component(&[], r"C:\Program Files\RADAR-13\radar13.exe"));
        assert_eq!(own_component_images("radar13-service.exe"), vec!["radar13-service.exe".to_string()]);
    }

    #[test]
    fn before_offers_keep_the_block_first_and_allow_ten_minutes() {
        let offers = before_offers(1_000, &boot());
        assert_eq!(offers.len(), 4);
        assert!(offers.iter().all(|offer| offer.capability == Capability::Net));
        assert_eq!((offers[0].decision, &offers[0].term), (Decision::Deny, &Term::Forever));
        assert_eq!(offers[1].term, Term::Until { utc_ms: 1_000 + TEMPORARY_ALLOW_MS });
        assert_eq!(offers[2].term, Term::UntilReboot { boot: boot() });
        assert_eq!(offers[3].term, Term::Forever);
        assert!(offers[1..].iter().all(|offer| offer.decision == Decision::Allow));
    }
}
