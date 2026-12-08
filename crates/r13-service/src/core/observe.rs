//! The life of one observation: sensor input, canaries, attribution,
//! identity, policy, dossier and risk, journal, push, grouping, prompt.
//! The numbered steps are in the crate documentation.
//!
//! # The session stored with a record
//!
//! Every observation record carries `session`, set when the record is
//! written ([`Core::record_session`]):
//!
//! | observation | `session` |
//! |---|---|
//! | `ProcessStarted`, `ProcessSeen` | the session in the observation |
//! | `SessionChanged`, `SourceStateChanged`, `CoverageGap`, `SelfTest`, `PortScan`, `InboundSummary` | `None`: not about a process |
//! | any other with an exact subject | the subject's session: from the identity resolution or the process table, else the session directory; `None` when none of them knows it |
//! | any other (weak key, network attempt without a process) | `None` |
//!
//! Visibility is decided from this field ([`super::History::scope_of`]), so
//! a replay of the journal gives every record the scope it had live.
//!
//! # Attribution
//!
//! Win32k names a hook (1002) by the PID of the caller, and a key-state
//! polling report (1003) on builds without `ProcessCreateTime` by its PID
//! too: a weak key. It is strengthened when the act happened, not when the
//! report arrived ([`activity_from`]): a hook at its own time; a polling
//! report, written at the next key event, over `[t - ms_since_last_key, t]`
//! however long that is (none: `[t, t]`; why the interval is not cut to the
//! table's retention is in the `procs` module, question 1).
//!
//! 1. **The process table** ([`super::procs::ProcessTable::instance_during`])
//!    names the single known instance whose life overlaps that interval and
//!    that already existed at its start, or that was created inside it while
//!    the table was complete and forgot nothing since the start (then no
//!    other instance had the PID in the interval). The record is attributed
//!    to it ([`Attribution::Table`]).
//! 2. Otherwise the observation waits for its identity with the weak key,
//!    and **the runtime's answer** strengthens it only when the instance the
//!    runtime found was created at or before the start of the interval.
//!    When the answer describes a live process (it has a user SID), that is
//!    [`Attribution::Direct`]: alive before the act and at the answer, it had
//!    the PID all along. An answer without a user SID may come from the
//!    runtime's book of exited instances, which knows what the process
//!    sensor reported and no more: it counts as [`Attribution::Table`].
//!    Otherwise the record keeps the weak key and gets no application.
//! 3. A table attribution is unique among the instances the table *knows*.
//!    A prompt about it is issued only when the process sensor proves that
//!    no other instance had the PID ([`Core::attribution_is_exact`]): the
//!    table names the same instance for the act when the record is written,
//!    the sensor is `working` now by its own state, and every look at that
//!    state found it `working` (no loss, no outage) from the later of the
//!    instance's creation and its first report until now
//!    ([`super::procs::ProcessTable::complete_since`]). Every start and exit
//!    with that PID since the instance was reported is then in the table, so
//!    no other instance had the PID during the act. An instance only a
//!    resolution named (never reported) is never proven. Otherwise the
//!    record is journaled with `not_asked` = `prompt.attribution_inexact`.
//!
//! "Its own state" is `HealthMonitor::sensor_state`: the losses and outages
//! of the sensor, not the process records the service's flood limiter
//! dropped (`super::flood`, rule 5). The table took those in before the
//! limiter was asked, so a storm of process starts leaves the journal
//! incomplete (a coverage gap, `partial`), not the table: it does not stop
//! the prompts about programs that were running before it.
//!
//! The first report rather than the creation starts the proof: an instance
//! that was running when the service started is reported by the start-up
//! snapshot, after the time in which the sensor was not yet subscribed; the
//! snapshot lists every live process, so nothing is missing from then on.
//!
//! # Prompts that are not asked
//!
//! When the prompt rules (the `decide` module) would issue a prompt, it is
//! withheld in these cases, checked in this order, and the record's verdict
//! names the first that applies in `not_asked` ([`Core::not_asked`]):
//!
//! | case | `not_asked` |
//! |---|---|
//! | the resolved image path is one of RADAR-13's own components (`StartConfig::own_images`: the service and the window host in the service's own directory; compared without case, never by file name alone), and the act is neither a use of a keyboard capability nor a clipboard read of data another process (or no window) owns | `prompt.own_component` |
//! | a clipboard read whose owner is the exact calling instance itself | `prompt.own_data` |
//! | a subject found by the process table that the process sensor cannot prove (*Attribution*) | `prompt.attribution_inexact` |
//!
//! The record is journaled exactly as it would have been with the prompt;
//! the incident grouper is not asked. The service's canaries are not
//! journaled at all (step 2 of the life of an observation).
//!
//! An own image is no proof of an own process: the window host may be
//! started by any program of the user, suspended, with code of that program
//! injected into it, and a developer build lies in a directory the user's
//! programs can write. So the exemption covers only acts the components
//! really do (their own clipboard data, hooks that cannot see keystrokes,
//! their process records); a keyboard capability or a read of another
//! program's clipboard data by an own image is asked about like any other.
//! The canaries are recognised by the instances the service created, not by
//! their image.
//!
//! # Sessions
//!
//! A WTS snapshot ([`Core::on_sessions`]) is compared with the previous one,
//! session by session:
//!
//! | case | record | evidence | flags |
//! |---|---|---|---|
//! | a session the previous snapshot did not list, in the first successful snapshot of the run | `SessionChanged` with its state | `observed` | `seen_at_start` |
//! | a session the previous snapshot did not list, later | `SessionChanged` with its state | `observed` | none |
//! | a listed session whose state, protocol, client address, user or client name changed | `SessionChanged` with its state | `observed` | `user_changed`, `client_name_changed` as they apply |
//! | a session the new snapshot no longer lists | `SessionChanged` with state `ended`, its last protocol and address | `derived` (from two snapshots) | none |
//!
//! User and client names are compared, never journaled.
//!
//! # Only stored records change memory
//!
//! The dossier, the activity index and the ring of recent records change
//! only with records the journal actually appended:
//!
//! 1. The activity index and the ring take a record in after the append
//!    ([`Core::after_append`]).
//! 2. The dossier must see an observation before the append, because the
//!    risk stored in the record depends on the dossier's history. If that
//!    append fails, the dossier is rebuilt from the journal at once
//!    ([`super::RecordSource::replay`] into a new book), so it again holds
//!    exactly the stored records; the failure is counted
//!    (`CoreStats::lost_records`, `CoreStats::dossier_rebuilds`) and the
//!    journal source reports it with the store's reason code.
//! 3. While the journal keeps failing the dossier is left alone: the risk of
//!    an observation is scored without the dossier's history (no counts, no
//!    patterns), and an observation whose record is stored after all is
//!    applied from that record (`DossierBook::apply_record`, exactly as a
//!    replay applies it). The first records after a recovery can therefore
//!    score lower than they would have.
//! 4. The incident grouper is asked only after the append, and so is the
//!    check of a pinned network exception at a process start (the `decide`
//!    module, *Pinned exceptions*).
//! 5. A caller that changed its own state for the observation learns from
//!    `Core::commit` whether the record was stored and undoes that change
//!    when it was not: the port-scan detector withdraws the alert and the
//!    rate cap gets its token back (`super::inbound`, step 2.6); a change of
//!    the system setting is still remembered as RADAR-13's
//!    (`super::settings`, *Who set the bit*), because the setting did change.
//!
//! What this does not cover: the policy store changes before its change is
//! journaled (a decision whose `RuleAdded` record fails is in force
//! although the journal does not show it; the snapshot still persists it).
//! If the journal can be neither written nor read, the rebuild fails and
//! the dossier keeps the observation whose record was lost
//! (`CoreStats::source_errors` counts it). A minute whose `InboundSummary`
//! record was refused still counts as summarised (`super::inbound`): its
//! counts are lost with the record, and later drops of that minute are late.

use r13_analytics::dossier::DossierBook;
use r13_analytics::risk::{HistoryView, ProcessContext, RiskInput, assess, assess_inbound};
use r13_etw::ClipboardCall;
use r13_journal::HealthEvent;
use r13_journal::reason;
use r13_model::{
    AppIdentity, Capability, Evidence, JournalRecord, Observation, ObservationKind, PathClass, ProcessKey, RecordBody,
    SessionInfo, SessionState, SourceId, SourceState, Timestamp, filetime_to_unix_ms,
};

use super::history::Scope;
use super::hooks::{self, ClosedGroup, HookLead};
use super::io::{Effect, IdentityQuery, Resolution, SensorSignal};
use super::pending::{Held, HoldOutcome};
use super::procs::{Attribution, ProcEntry};
use super::selftest::TestEvent;
use super::{Core, START_GAP_IGNORE_MS, send};

/// Most instances of one image considered when attributing a network event.
const IMAGE_CANDIDATES: usize = 2;

/// What is known about the program behind an observation when it is journaled.
#[derive(Clone, Debug, Default)]
pub(super) struct Known {
    /// The identity journaled with the record.
    pub app: Option<AppIdentity>,
    /// `app` came from a resolution by the runtime (not a path-only fallback).
    pub resolved: bool,
    /// Session of the subject process, when known.
    pub session: Option<u32>,
    /// The account (SID) the subject process runs as, when the runtime
    /// resolved it: the rules of the user scope of that account apply.
    pub user_sid: Option<String>,
    /// Image of the subject from the process sensor, when known.
    pub image: Option<String>,
    /// Facts for risk scoring.
    pub context: ProcessContext,
    /// How the exact subject was found (module documentation, *Attribution*).
    pub attribution: Attribution,
}

impl Known {
    pub(super) fn from_resolution(resolution: &Resolution, session: Option<u32>, image: Option<String>) -> Self {
        let mut app = resolution.app.clone();
        if app.service.is_none() {
            app.service.clone_from(&resolution.service);
        }
        let session = session.or(resolution.session);
        Self {
            app: Some(app),
            resolved: true,
            session,
            user_sid: resolution.user_sid.clone(),
            image,
            context: ProcessContext {
                has_visible_window: resolution.visible_window,
                file_age_days: resolution.file_age_days,
                session_zero: session == Some(0),
            },
            attribution: Attribution::Direct,
        }
    }

    fn fallback(image: Option<String>, session: Option<u32>) -> Self {
        Self {
            app: image.as_deref().map(|path| AppIdentity::from_path_only(path, PathClass::Unknown)),
            resolved: false,
            session,
            user_sid: None,
            image,
            context: ProcessContext { session_zero: session == Some(0), ..ProcessContext::default() },
            attribution: Attribution::Direct,
        }
    }
}

/// Whether an identity is available now or has to be asked for.
enum Need {
    Ready(Box<Known>),
    Query(IdentityQuery),
}

impl Need {
    fn ready(known: Known) -> Self {
        Need::Ready(Box::new(known))
    }
}

/// The flags of a `SessionChanged` (module documentation, *Sessions*).
#[derive(Clone, Copy, Debug, Default)]
struct SessionFlags {
    seen_at_start: bool,
    user_changed: bool,
    client_name_changed: bool,
}

/// Replaces the subject process of an observation.
fn with_subject(mut obs: Observation, key: ProcessKey) -> Observation {
    match &mut obs.kind {
        ObservationKind::ClipboardRead { caller: process, .. }
        | ObservationKind::ClipboardWrite { writer: process, .. }
        | ObservationKind::WindowsHook { process, .. }
        | ObservationKind::RawInputRegistration { process, .. }
        | ObservationKind::KeyStatePolling { process, .. }
        | ObservationKind::ProcessStarted { process, .. }
        | ObservationKind::ProcessSeen { process, .. }
        | ObservationKind::ProcessExited { process, .. } => *process = key,
        ObservationKind::NetworkAttempt { process, .. } => *process = Some(key),
        ObservationKind::Security { event } => event.process = Some(key),
        ObservationKind::SessionChanged { .. }
        | ObservationKind::SourceStateChanged { .. }
        | ObservationKind::CoverageGap { .. }
        | ObservationKind::SelfTest { .. }
        | ObservationKind::PortScan { .. }
        | ObservationKind::InboundSummary { .. } => {}
    }
    obs
}

/// The budget key of an observation for the flood limiter: its subject, or
/// for a network attempt that names no process a key derived from the image.
fn flood_key(kind: &ObservationKind) -> Option<ProcessKey> {
    match kind {
        ObservationKind::NetworkAttempt { process: None, image: Some(image), .. } => {
            // FNV-1a over the lower-cased image: one shared budget per program file.
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for byte in image.to_lowercase().bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            Some(ProcessKey::new(u32::MAX, hash | 1))
        }
        kind => kind.subject(),
    }
}

impl Core {
    pub(super) fn on_sensor(&mut self, source: SourceId, signal: SensorSignal, now: Timestamp, fx: &mut Vec<Effect>) {
        match signal {
            SensorSignal::Alive => {
                let mut events = self.monitor.on_event(source, now);
                events.extend(self.monitor.on_selftest(source, true, now));
                self.apply_health(events, now, fx);
            }
            SensorSignal::Partial { reason } => {
                let next = (!reason.is_empty()).then(|| {
                    let code = reason.split([' ', ':']).next().unwrap_or_default();
                    if r13_model::reason::ALL.contains(&code) { code } else { "security.partial" }.to_string()
                });
                if self.security_partial.get(&source) == next.as_ref() {
                    return;
                }
                if let Some(previous) = self.security_partial.remove(&source)
                    && let Ok(events) = self.monitor.set_partial_flag(source, &previous, false, now)
                {
                    self.apply_health(events, now, fx);
                }
                if let Some(code) = next
                    && let Ok(events) = self.monitor.set_partial_flag(source, &code, true, now)
                {
                    self.apply_health(events, now, fx);
                    self.security_partial.insert(source, code);
                }
            }
            SensorSignal::Subscribed => {
                let events = self.monitor.on_subscribed(source, now);
                self.apply_health(events, now, fx);
                if source == SourceId::Win32kClipboard {
                    self.restart_normalizer(now, fx);
                }
                let tests = self.selftests.subscribed(source, now.mono_ns);
                self.apply_tests(tests, now, fx);
            }
            SensorSignal::ClipboardCall(call) => self.on_clipboard_call(&call, now, fx),
            SensorSignal::Observation(mut observation) => {
                observation.source = source;
                self.on_observation(observation, true, now, fx);
            }
            SensorSignal::EventsLost { total } => {
                let events = self.monitor.on_lost_total(source, total, now);
                self.apply_health(events, now, fx);
            }
            SensorSignal::Integrity { ok, reason } => {
                let events = self.monitor.set_integrity(source, ok, &reason, now);
                self.apply_health(events, now, fx);
            }
            SensorSignal::Failed { reason } => {
                let events = self.monitor.on_error(source, &reason, now);
                self.selftests.unsubscribed(source);
                self.apply_health(events, now, fx);
            }
            SensorSignal::Stopped { reason } => {
                let events = self.monitor.on_stopped(source, &reason, now);
                self.selftests.unsubscribed(source);
                self.apply_health(events, now, fx);
            }
            SensorSignal::NotImplemented => {
                let events = self.monitor.set_not_implemented(source, now);
                self.selftests.unsubscribed(source);
                self.apply_health(events, now, fx);
            }
            SensorSignal::SelfTest { test, canaries, report } => {
                let tests = self.selftests.report(source, test, &canaries, &report, now.mono_ns);
                self.apply_tests(tests, now, fx);
                // Observations of these canaries that are waiting for an
                // identity are recognised now.
                let held = self.pending.take_where(|obs| obs.kind.subject().is_some_and(|k| canaries.contains(&k)));
                for entry in held {
                    self.on_canary(&entry.observation, now, fx);
                }
            }
            // Both belong to `wfp_inbound` whatever source the runtime named.
            SensorSignal::InboundDrops { drops } => self.on_inbound_drops(&drops, now, fx),
            SensorSignal::NetEventKeywords { keywords } => self.note_keywords(keywords, now, fx),
        }
    }

    /// A new observation period of the clipboard sensor: the old normaliser
    /// releases what it holds, the new one gets a clock anchored now.
    fn restart_normalizer(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let mut out = Vec::new();
        self.normalizer.flush(&mut out);
        self.normalizer = new_normalizer(now);
        for observation in out {
            self.on_observation(observation, false, now, fx);
        }
    }

    fn on_clipboard_call(&mut self, call: &ClipboardCall, now: Timestamp, fx: &mut Vec<Effect>) {
        let events = self.monitor.on_event(SourceId::Win32kClipboard, now);
        self.apply_health(events, now, fx);
        if self.is_canary(&call.process()) {
            self.stats.canary_observations = self.stats.canary_observations.saturating_add(1);
            let tests = self.selftests.canary_seen(SourceId::Win32kClipboard, None, now.mono_ns);
            self.apply_tests(tests, now, fx);
            return;
        }
        let mut out = Vec::new();
        {
            let table = &self.processes;
            let history = &self.history;
            let session_of =
                |key: ProcessKey| table.get(&key).and_then(ProcEntry::session).or_else(|| history.session_of(&key));
            self.normalizer.push(call, &session_of, &mut out);
        }
        for observation in out {
            self.on_observation(observation, false, now, fx);
        }
    }

    /// Whether a process instance is one of the service's canaries.
    fn is_canary(&self, process: &ProcessKey) -> bool {
        let service = self.selftests.service();
        let by_service = self.processes.get(process).is_some_and(|entry| entry.creator == Some(service));
        self.selftests.is_canary(process, by_service)
    }

    fn on_canary(&mut self, observation: &Observation, now: Timestamp, fx: &mut Vec<Effect>) {
        self.stats.canary_observations = self.stats.canary_observations.saturating_add(1);
        let tests = self.selftests.canary_seen(observation.source, Some(&observation.kind), now.mono_ns);
        self.apply_tests(tests, now, fx);
    }

    /// Steps 1–3 of the life of an observation, then hold or commit.
    pub(super) fn on_observation(&mut self, obs: Observation, count: bool, now: Timestamp, fx: &mut Vec<Effect>) {
        // 1. Health bookkeeping.
        if count {
            let events = self.monitor.on_event(obs.source, now);
            self.apply_health(events, now, fx);
        }
        // Process table.
        let mut started_image = None;
        match &obs.kind {
            ObservationKind::ProcessStarted { process, parent, creator, image, session } => {
                self.processes.started(*process, *parent, *creator, image, *session, now);
                started_image = Some(image.to_lowercase());
            }
            ObservationKind::ProcessSeen { process, parent, image, session } => {
                self.processes.started(*process, *parent, None, image, *session, now);
                started_image = Some(image.to_lowercase());
            }
            ObservationKind::ProcessExited { process, .. } => {
                self.processes.exited(*process, obs.at.utc_ms, now.mono_ns);
            }
            _ => {}
        }
        // 2. Canaries.
        if let Some(subject) = obs.kind.subject()
            && self.is_canary(&subject)
        {
            self.on_canary(&obs, now, fx);
            return;
        }
        // 3. Attribution of weak keys and of network events.
        let (obs, awaiting, attribution) = self.attribute(obs);
        if !self.flood_admit(&obs, flood_key(&obs.kind), now, fx) {
            // A dropped process start is in the process table all the same:
            // attempts waiting for that image may be its, and a pinned
            // network exception is checked (the `decide` module, *Pinned
            // exceptions*).
            if let Some(image) = started_image {
                self.recheck_dropped_start(&obs, &image, now, fx);
                self.reattribute(&image, now, fx);
            }
            return;
        }
        match (awaiting, self.need(&obs, now)) {
            (Some(image), need) => {
                // A network attempt with no instance of its image yet waits
                // for its process; its identity is asked for meanwhile unless
                // it is cached.
                let (query, request) = match need {
                    Need::Query(query) => (query, true),
                    Need::Ready(_) => (IdentityQuery::Image(image.clone()), false),
                };
                let outcome = self.pending.hold_awaiting(obs, image, query, request, now.mono_ns);
                self.after_hold(outcome, now, fx);
            }
            (None, Need::Ready(known)) => {
                self.commit(obs, Known { attribution, ..*known }, now, fx);
            }
            (None, Need::Query(query)) => {
                let outcome = self.pending.hold(obs, query, attribution, now.mono_ns);
                self.after_hold(outcome, now, fx);
            }
        }
        // A new instance may be the process of attempts waiting for it.
        if let Some(image) = started_image {
            self.reattribute(&image, now, fx);
        }
    }

    /// Sends the query a hold asked for and journals what it pushed out.
    fn after_hold(&mut self, outcome: HoldOutcome, now: Timestamp, fx: &mut Vec<Effect>) {
        if let Some(query) = outcome.request {
            fx.push(Effect::ResolveIdentity { query });
        }
        for held in outcome.released {
            self.release(held, None, now, fx);
        }
    }

    /// Strengthens a weak subject through the process table (module
    /// documentation, *Attribution*), and names the process of a network
    /// event when exactly one instance runs its image. The second value is
    /// the lower-cased image of a network attempt for which the table knows
    /// no instance at all: it waits for its process (see the `pending`
    /// module). Two or more instances never make it wait. The third says
    /// whether the table found the subject.
    fn attribute(&self, obs: Observation) -> (Observation, Option<String>, Attribution) {
        match &obs.kind {
            ObservationKind::NetworkAttempt { process: None, image: Some(image), .. } => {
                let found = self.processes.by_image(image, obs.at.utc_ms, IMAGE_CANDIDATES);
                match found.as_slice() {
                    [only] => {
                        let key = only.key;
                        (with_subject(obs, key), None, Attribution::Direct)
                    }
                    [] => {
                        let lower = image.to_lowercase();
                        (obs, Some(lower), Attribution::Direct)
                    }
                    _ => (obs, None, Attribution::Direct),
                }
            }
            kind => match kind.subject() {
                Some(subject) if !subject.is_exact() => {
                    let from = activity_from(&obs);
                    match self.processes.instance_during(subject.pid, from, obs.at.utc_ms) {
                        Some(exact) => (with_subject(obs, exact), None, Attribution::Table),
                        None => (obs, None, Attribution::Direct),
                    }
                }
                _ => (obs, None, Attribution::Direct),
            },
        }
    }

    /// Whether a prompt about `obs`, whose exact subject was found as
    /// `attribution` says, may be issued (module documentation,
    /// *Attribution*): always unless the table (or the runtime's book) found
    /// it; then only while the table still names it for the act, and the
    /// process sensor is `working` by its own state now and was so at every
    /// look from the later of the instance's creation and its first report
    /// until now.
    fn attribution_is_exact(
        &self,
        obs: &Observation,
        subject: ProcessKey,
        attribution: Attribution,
        now: Timestamp,
    ) -> bool {
        if attribution == Attribution::Direct {
            return true;
        }
        if self.processes.instance_during(subject.pid, activity_from(obs), obs.at.utc_ms) != Some(subject) {
            return false;
        }
        let Some(reported) = self.processes.get(&subject).and_then(|entry| entry.reported_utc_ms) else {
            return false;
        };
        let from = reported.max(filetime_to_unix_ms(subject.created));
        self.monitor.sensor_state(SourceId::KernelProcess, now) == SourceState::Working
            && self.processes.complete_since(from)
    }

    /// Looks at the process sensor's own state for the proof of a table
    /// attribution (module documentation, *Attribution*): after every change
    /// the health monitor reports, and at every tick.
    pub(super) fn note_process_sensor(&mut self, now: Timestamp) {
        let working = self.monitor.sensor_state(SourceId::KernelProcess, now) == SourceState::Working;
        self.processes.note_sensor(working, now.utc_ms);
    }

    /// A `ProcessStarted` or `ProcessSeen` of `image_lower` arrived: the
    /// attempts waiting for a process of that image for which the table now
    /// knows an instance are settled (attributed when it is exactly one).
    fn reattribute(&mut self, image_lower: &str, now: Timestamp, fx: &mut Vec<Effect>) {
        let processes = &self.processes;
        let taken = self
            .pending
            .take_awaiting(image_lower, |obs| !processes.by_image(image_lower, obs.at.utc_ms, 1).is_empty());
        for held in taken {
            self.settle_awaiting(held, false, now, fx);
        }
    }

    /// Settles a network attempt that waited for its process. Exactly one
    /// instance of its image that existed at the attempt's time attributes
    /// it; then, unless this is the `last_look` (deadline, cap, shutdown) and
    /// unless the instance's identity is already known, it waits for that
    /// identity until its original deadline. Otherwise it is journaled with
    /// `process: None` and the image's identity (cached) or a path-only one.
    fn settle_awaiting(&mut self, mut held: Held, last_look: bool, now: Timestamp, fx: &mut Vec<Effect>) {
        let Some(image) = held.awaiting.take() else {
            self.release(held, None, now, fx);
            return;
        };
        let at = held.observation.at.utc_ms;
        let found: Vec<ProcessKey> =
            self.processes.by_image(&image, at, IMAGE_CANDIDATES).iter().map(|entry| entry.key).collect();
        if let [key] = found.as_slice() {
            let key = *key;
            held.observation = with_subject(held.observation, key);
            self.stats.reattributed = self.stats.reattributed.saturating_add(1);
            if !last_look && let Need::Query(query) = self.need(&held.observation, now) {
                let outcome = self.pending.requeue(held, query, now.mono_ns);
                self.after_hold(outcome, now, fx);
                return;
            }
            let known = self.known_exact(&held.observation, key, None, now);
            self.commit(held.observation, known, now, fx);
            return;
        }
        let known = self.known_image(&image, None, now);
        self.commit(held.observation, known, now, fx);
    }

    /// Step 3: is the identity known, or must it be asked for?
    fn need(&self, obs: &Observation, now: Timestamp) -> Need {
        match obs.kind.subject() {
            Some(subject) if subject.is_exact() => match self.processes.get(&subject) {
                Some(entry) => match &entry.resolution {
                    Some(resolution) => {
                        Need::ready(Known::from_resolution(resolution, entry.session(), entry.image.clone()))
                    }
                    None if entry.unresolved_at_mono_ns.is_some_and(|failed| {
                        now.mono_ns.saturating_sub(failed) < super::IDENTITY_RETRY_MS * 1_000_000
                    }) =>
                    {
                        Need::ready(Known::fallback(entry.image.clone(), entry.session()))
                    }
                    None => Need::Query(IdentityQuery::Process(subject)),
                },
                None => Need::Query(IdentityQuery::Process(subject)),
            },
            Some(weak) => Need::Query(IdentityQuery::Process(weak)),
            None => match &obs.kind {
                ObservationKind::NetworkAttempt { image: Some(image), .. }
                | ObservationKind::Security { event: r13_model::SecurityEvent { related_image: Some(image), .. } } => {
                    let lower = image.to_lowercase();
                    match self.pending.image(&lower, now.mono_ns) {
                        Some(resolution) => Need::ready(Known {
                            user_sid: None,
                            ..Known::from_resolution(resolution, None, Some(image.clone()))
                        }),
                        None => Need::Query(IdentityQuery::Image(lower)),
                    }
                }
                _ => Need::ready(Known::default()),
            },
        }
    }

    pub(super) fn on_resolved(
        &mut self,
        query: IdentityQuery,
        resolution: Option<Resolution>,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        if let Some(found) = &resolution {
            match &query {
                IdentityQuery::Process(key) if key.is_exact() => {
                    self.processes.set_resolution(*key, found.clone());
                }
                IdentityQuery::Process(weak) => {
                    if let Some(exact) = found.process.filter(|k| k.is_exact() && k.pid == weak.pid) {
                        self.processes.set_resolution(exact, found.clone());
                    }
                }
                IdentityQuery::Image(image) => self.pending.remember_image(image.clone(), found.clone(), now.mono_ns),
            }
        } else if let IdentityQuery::Process(key) = &query {
            self.processes.mark_unresolvable(*key, now.mono_ns);
        }
        if let IdentityQuery::Process(key) = &query
            && key.is_exact()
        {
            self.recheck_answered(key, resolution.as_ref(), now, fx);
        }
        for held in self.pending.answered(&query) {
            self.release(held, resolution.as_ref(), now, fx);
        }
    }

    /// A held observation is journaled: with the answer to its query when
    /// there is one, otherwise with what is known now. A network attempt
    /// that waited for its process gets its last look first.
    pub(super) fn release(&mut self, held: Held, answer: Option<&Resolution>, now: Timestamp, fx: &mut Vec<Effect>) {
        if held.awaiting.is_some() {
            self.settle_awaiting(held, true, now, fx);
            return;
        }
        let mut obs = held.observation;
        // A weak key is strengthened only by an instance created before the
        // act: before the event, or for a key-state polling report before
        // the interval it covers (module documentation, *Attribution*).
        let from = activity_from(&obs);
        let mut attribution = held.attribution;
        if let IdentityQuery::Process(weak) = &held.query
            && !weak.is_exact()
            && let Some(resolution) = answer
            && let Some(exact) = resolution
                .process
                .filter(|k| k.is_exact() && k.pid == weak.pid && filetime_to_unix_ms(k.created) <= from)
        {
            obs = with_subject(obs, exact);
            // Only a live process has a user SID. An answer without one may
            // come from the runtime's book of exited instances, which knows
            // what the process sensor reported and no more: as good as the
            // table (module documentation, *Attribution*).
            if resolution.user_sid.is_none() {
                attribution = Attribution::Table;
            }
        }
        let known = match obs.kind.subject() {
            Some(subject) if subject.is_exact() => {
                Known { attribution, ..self.known_exact(&obs, subject, answer, now) }
            }
            // A weak key is never attributed.
            Some(_) => Known::default(),
            None => match &held.query {
                IdentityQuery::Image(image) => self.known_image(image, answer, now),
                IdentityQuery::Process(_) => Known::default(),
            },
        };
        self.commit(obs, known, now, fx);
    }

    /// What is known about the exact subject of `obs` when it is journaled
    /// after a wait. A network attempt attributed while it waited, whose
    /// process was not resolved in time, takes the identity resolved for its
    /// image (same file) with the process's session.
    fn known_exact(
        &self,
        obs: &Observation,
        subject: ProcessKey,
        answer: Option<&Resolution>,
        now: Timestamp,
    ) -> Known {
        match self.processes.get(&subject) {
            Some(entry) => match &entry.resolution {
                Some(resolution) => Known::from_resolution(resolution, entry.session(), entry.image.clone()),
                // The image's identity says nothing about the account of
                // this process: the account stays unknown.
                None => match self.network_image_identity(&obs.kind, now) {
                    Some(resolution) => Known {
                        user_sid: None,
                        ..Known::from_resolution(resolution, entry.session(), entry.image.clone())
                    },
                    None => Known::fallback(entry.image.clone(), entry.session()),
                },
            },
            None => match answer.filter(|r| r.process.is_none_or(|k| k == subject)) {
                Some(resolution) => Known::from_resolution(resolution, None, None),
                None => Known::default(),
            },
        }
    }

    /// What is known about a program named by its image only: the answer, the
    /// cached identity of the image, or a path-only identity. No process,
    /// so no account: only the rules of the machine scope apply to it.
    fn known_image(&self, image_lower: &str, answer: Option<&Resolution>, now: Timestamp) -> Known {
        match answer.or_else(|| self.pending.image(image_lower, now.mono_ns)) {
            Some(resolution) => {
                Known { user_sid: None, ..Known::from_resolution(resolution, None, Some(image_lower.to_string())) }
            }
            None => Known::fallback(Some(image_lower.to_string()), None),
        }
    }

    /// The cached identity of the image of a network attempt.
    fn network_image_identity(&self, kind: &ObservationKind, now: Timestamp) -> Option<&Resolution> {
        match kind {
            ObservationKind::NetworkAttempt { image: Some(image), .. } => {
                self.pending.image(&image.to_lowercase(), now.mono_ns)
            }
            _ => None,
        }
    }

    /// The `session` stored with the record of `kind` (module documentation).
    pub(super) fn record_session(&self, kind: &ObservationKind, known: &Known) -> Option<u32> {
        match kind {
            ObservationKind::ProcessStarted { session, .. } | ObservationKind::ProcessSeen { session, .. } => {
                Some(*session)
            }
            ObservationKind::SessionChanged { .. }
            | ObservationKind::SourceStateChanged { .. }
            | ObservationKind::CoverageGap { .. }
            | ObservationKind::SelfTest { .. }
            | ObservationKind::PortScan { .. }
            | ObservationKind::InboundSummary { .. } => None,
            kind => {
                let subject = kind.subject().filter(ProcessKey::is_exact)?;
                known
                    .session
                    .or_else(|| self.processes.get(&subject).and_then(ProcEntry::session))
                    .or_else(|| self.history.session_of(&subject))
            }
        }
    }

    /// Rebuilds the dossier from the stored records after a failed append
    /// (module documentation, *Only stored records change memory*). A replay
    /// that fails keeps the current book.
    fn rebuild_dossier(&mut self) {
        let mut book = DossierBook::new();
        let replayed = self.source.replay(&mut |record| {
            book.apply_record(record);
        });
        match replayed {
            Ok(()) => {
                self.dossier = book;
                self.stats.dossier_rebuilds = self.stats.dossier_rebuilds.saturating_add(1);
            }
            Err(_) => self.stats.source_errors = self.stats.source_errors.saturating_add(1),
        }
    }

    /// Steps 7–12: policy, dossier and risk, journal, push, grouping, prompt;
    /// after a stored process start, the check of a pinned network exception
    /// (the `decide` module, *Pinned exceptions*).
    /// Returns whether the journal stored the observation's record; a caller
    /// that changed its own state for the observation undoes that when it was
    /// not stored (module documentation, *Only stored records change memory*).
    /// A repeated hook that is counted into its group instead (the `hooks`
    /// module), and an act without a capability that the flood limiter
    /// drops here (the `flood` module, rule 2), return `true`: nothing is to
    /// be undone for them.
    pub(super) fn commit(&mut self, mut obs: Observation, known: Known, now: Timestamp, fx: &mut Vec<Effect>) -> bool {
        // A repeat of a hook that cannot see keystrokes is counted, not journaled.
        let fold_key = hooks::fold_key(&obs.kind);
        if let Some(key) = &fold_key {
            let mut closed = Vec::new();
            let folded = self.processes.hooks_mut().fold(key, obs.at, &mut closed);
            self.journal_hook_summaries(closed, now, fx);
            if folded {
                return true;
            }
        }
        // Any other act without a capability takes a token of its subject's
        // other lane now, after folding.
        if !self.flood_admit_other(&obs, now, fx) {
            return true;
        }
        // A process the journal has not placed in a session yet gets a
        // derived `ProcessSeen`, so its records are visible in that session.
        if let Some(subject) = obs.kind.subject().filter(ProcessKey::is_exact)
            && !matches!(obs.kind, ObservationKind::ProcessStarted { .. } | ObservationKind::ProcessSeen { .. })
            && self.history.session_of(&subject).is_none()
            && let Some(session) = known.session
            && let Some(image) = known.image.clone().or_else(|| known.app.as_ref().map(|app| app.path.clone()))
        {
            let parent = self.processes.get(&subject).and_then(|entry| entry.parent);
            let seen = Observation {
                at: obs.at,
                source: obs.source,
                evidence: Evidence::Derived,
                kind: ObservationKind::ProcessSeen { process: subject, parent, image, session },
            };
            self.commit(seen, Known { session: None, ..known.clone() }, now, fx);
        }

        let capability = obs.kind.capability();
        let table = self.capabilities(now);
        let verdict = match (&known.app, capability) {
            (Some(app), Some(capability)) => Some(self.store.evaluate_for(
                app,
                known.user_sid.as_deref(),
                capability,
                now.utc_ms,
                &self.config.boot,
                super::enforcement_of(&table, capability),
            )),
            _ => None,
        };
        // The dossier sees the observation before the append (the risk needs
        // its history), except while the journal is failing.
        let applied = if self.journal_failing {
            None
        } else {
            let delta = self.dossier.apply(&obs, known.app.as_ref());
            if delta.skipped.is_some_and(|reason| reason != r13_analytics::dossier::SkipReason::NoSubject) {
                self.stats.dossier_skipped = self.stats.dossier_skipped.saturating_add(1);
            }
            Some(delta)
        };
        let security_before = matches!(obs.kind, ObservationKind::Security { .. }).then(|| self.security.clone());
        let risk = if let ObservationKind::Security { event } = &mut obs.kind {
            let assessment = self.security.observe(event, known.app.as_ref(), obs.at.utc_ms);
            event.notify = assessment.notify && (0..=120_000).contains(&now.utc_ms.saturating_sub(obs.at.utc_ms));
            Some(assessment.risk)
        } else {
            match (&known.app, &applied) {
                (Some(app), Some(delta)) => delta.app.as_ref().and_then(|_| {
                    assess(&RiskInput { app, kind: &obs.kind, context: known.context, history: delta.history() })
                }),
                (Some(app), None) => assess(&RiskInput {
                    app,
                    kind: &obs.kind,
                    context: known.context,
                    history: HistoryView { same_capability_last_hour: 0, patterns: &[] },
                }),
                // Without an application only inbound findings are scored, by
                // their kind alone: a `lan` scan `suspicious`, an `internet` scan
                // and a minute summary `info`; every other kind gets no summary.
                (None, _) => assess_inbound(&obs.kind),
            }
        };
        let mut verdict = verdict;
        let mut plan = self.plan_prompt(&obs, &known, verdict.as_ref(), risk.as_ref(), &table, now);
        if plan.is_some()
            && let Some(why) = self.not_asked(&obs, &known, now)
        {
            plan = None;
            if let Some(verdict) = verdict.as_mut() {
                verdict.not_asked = Some(why.to_string());
            }
        }
        let at_utc_ms = obs.at.utc_ms;
        let session = self.record_session(&obs.kind, &known);
        // A process start with a resolved identity is when a pinned
        // exception is checked again (the `decide` module, *Pinned
        // exceptions*).
        let started = known
            .app
            .clone()
            .filter(|_| {
                known.resolved
                    && matches!(obs.kind, ObservationKind::ProcessStarted { .. } | ObservationKind::ProcessSeen { .. })
            })
            .map(|app| (app, known.user_sid.clone()));
        let lead = fold_key.map(|key| {
            (key, HookLead { observation: obs.clone(), app: known.app.clone(), session, risk: risk.clone() })
        });
        let body = RecordBody::Observation { observation: obs, app: known.app, session, verdict, risk: risk.clone() };
        let Some((record, scope)) = self.journal(body, now, fx) else {
            if let Some(previous) = security_before {
                self.security = previous;
            }
            if applied.is_some() {
                self.rebuild_dossier();
            }
            return false;
        };
        match &applied {
            Some(delta) => {
                if let (Some(key), Some(risk)) = (&delta.app, &risk) {
                    self.dossier.record_risk(key, risk, at_utc_ms);
                }
            }
            None => {
                self.dossier.apply_record(&record);
            }
        }
        // A stored hook that cannot see keystrokes leads the group of its repeats.
        if let Some((key, lead)) = lead {
            let mut closed = Vec::new();
            self.processes.hooks_mut().open(key, lead, &mut closed);
            self.journal_hook_summaries(closed, now, fx);
        }
        if let Some((app, user)) = started {
            self.recheck_pinned_exception(&app, user.as_deref(), session, now, fx);
        }
        if let Some(plan) = plan {
            self.issue_prompt(&record, scope, plan, &table, now, fx);
        }
        true
    }

    /// Why no prompt is issued about an observation that would get one, or
    /// `None` (module documentation, *Prompts that are not asked*). In this
    /// order: the program is a component of RADAR-13 itself
    /// (`prompt.own_component`); the read is of the reader's own clipboard
    /// data (`prompt.own_data`); the process table found the subject and the
    /// process sensor cannot prove it (`prompt.attribution_inexact`).
    fn not_asked(&self, obs: &Observation, known: &Known, now: Timestamp) -> Option<&'static str> {
        if !never_exempt(&obs.kind)
            && known.app.as_ref().is_some_and(|app| super::decide::is_own_component(&self.config.own_images, &app.path))
        {
            return Some(reason::PROMPT_OWN_COMPONENT);
        }
        if let ObservationKind::ClipboardRead { caller, owner, .. } = &obs.kind
            && caller.is_exact()
            && *owner == Some(*caller)
        {
            return Some(reason::PROMPT_OWN_DATA);
        }
        if let Some(subject) = obs.kind.subject().filter(ProcessKey::is_exact)
            && !self.attribution_is_exact(obs, subject, known.attribution, now)
        {
            return Some(reason::PROMPT_ATTRIBUTION_INEXACT);
        }
        None
    }

    /// Journals the summary of each closed group of repeated hooks (the
    /// `hooks` module, step 3); the dossier takes in each stored summary.
    pub(super) fn journal_hook_summaries(&mut self, closed: Vec<ClosedGroup>, now: Timestamp, fx: &mut Vec<Effect>) {
        for group in closed {
            let observation = hooks::summary(&group);
            let HookLead { app, session, risk, .. } = group.lead;
            let body = RecordBody::Observation { observation, app, session, verdict: None, risk };
            if let Some((record, _)) = self.journal(body, now, fx) {
                self.dossier.apply_record(&record);
            }
        }
    }

    /// Summarises the groups of repeated hooks that no call can join any
    /// more (the `hooks` module, step 3). Run at every tick.
    pub(super) fn close_hook_groups(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let closed = self.processes.hooks_mut().close_due(now.utc_ms);
        self.journal_hook_summaries(closed, now, fx);
    }

    /// Summarises every group of repeated hooks and stops folding (the
    /// `hooks` module, step 4). Run when the service stops, before anything
    /// else of the shutdown.
    pub(super) fn stop_hook_groups(&mut self, now: Timestamp, fx: &mut Vec<Effect>) {
        let closed = self.processes.hooks_mut().stop();
        self.journal_hook_summaries(closed, now, fx);
    }

    /// Appends a record; on success the history takes it in and it is pushed
    /// to every client that may see it, followed by an automatic checkpoint.
    ///
    /// Every stored record is a proof of life of the journal source
    /// (`HealthMonitor::on_event`), so an outage of the journal starts at the
    /// last record stored before it. The first record stored after a run of
    /// failures ends the outage: the journal source is subscribed again, and
    /// its transition and outage gap are journaled after that record like
    /// every other source's (`apply_health`), so a replay of the journal
    /// after a restart rebuilds the outage (rule G of `r13_journal::coverage`).
    pub(super) fn journal(
        &mut self,
        body: RecordBody,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) -> Option<(JournalRecord, Scope)> {
        match self.sink.append(body, now, self.store.version()) {
            Ok(appended) => {
                let recovered = std::mem::take(&mut self.journal_failing);
                let scope = self.after_append(&appended.record, fx);
                if let Some(checkpoint) = &appended.checkpoint {
                    self.after_append(checkpoint, fx);
                }
                let mut events =
                    if recovered { self.monitor.on_subscribed(SourceId::Journal, now) } else { Vec::new() };
                events.extend(self.monitor.on_event(SourceId::Journal, now));
                self.apply_health(events, now, fx);
                Some((appended.record, scope))
            }
            Err(error) => {
                self.journal_error(&error, now);
                None
            }
        }
    }

    /// A record could not be stored: it is counted, and the first failure
    /// of a run of failures marks the journal source failed. That change is
    /// not journaled (the journal is what failed); coverage and heartbeat
    /// show it, and the outage gap journaled after the recovery (`journal`)
    /// keeps it.
    pub(super) fn journal_error(&mut self, error: &super::StoreError, now: Timestamp) {
        self.stats.lost_records = self.stats.lost_records.saturating_add(1);
        if !self.journal_failing {
            self.journal_failing = true;
            let events = self.monitor.on_error(SourceId::Journal, &error.code, now);
            self.coverage.on_events(&events, now.utc_ms);
        }
    }

    /// A record is stored: head, history, push.
    pub(super) fn after_append(&mut self, record: &JournalRecord, fx: &mut Vec<Effect>) -> Scope {
        self.head = r13_journal::ChainPoint::of(record);
        self.appended_since_prune = self.appended_since_prune.saturating_add(1);
        let scope = self.history.on_record(record);
        for (id, client) in self.clients.iter() {
            if client.receives_events()
                && scope.visible_to(client.viewer())
                && super::record_visible_to(record, client.viewer(), &client.actor.sid)
            {
                let record = super::record_as_seen_by(record, &client.actor.sid).unwrap_or_else(|| record.clone());
                send(fx, id, r13_model::ServerMessage::Event { record });
            }
        }
        scope
    }

    /// Journals what the health monitor reported, and feeds the coverage log.
    pub(super) fn apply_health(&mut self, events: Vec<HealthEvent>, now: Timestamp, fx: &mut Vec<Effect>) {
        if events.is_empty() {
            return;
        }
        self.note_process_sensor(now);
        self.coverage.on_events(&events, now.utc_ms);
        for event in events {
            let kind = match &event {
                HealthEvent::Transition(change) => change.to_observation_kind(),
                HealthEvent::GapClosed(gap) => {
                    let length = gap.to_utc_ms.saturating_sub(gap.from_utc_ms);
                    if gap.since_start && length < START_GAP_IGNORE_MS {
                        continue;
                    }
                    gap.to_observation_kind()
                }
            };
            let source = match &event {
                HealthEvent::Transition(change) => change.source,
                HealthEvent::GapClosed(gap) => gap.source,
            };
            let obs = Observation { at: now, source, evidence: Evidence::Derived, kind };
            self.commit(obs, Known::default(), now, fx);
        }
    }

    /// Carries out what the self-test scheduler decided.
    pub(super) fn apply_tests(&mut self, events: Vec<TestEvent>, now: Timestamp, fx: &mut Vec<Effect>) {
        for event in events {
            match event {
                TestEvent::Run { source, test } => fx.push(Effect::RunSelfTest { source, test }),
                TestEvent::Result { source, passed } => {
                    let obs = Observation {
                        at: now,
                        source,
                        evidence: Evidence::Observed,
                        kind: ObservationKind::SelfTest { source, passed },
                    };
                    self.commit(obs, Known::default(), now, fx);
                    let events = self.monitor.on_selftest(source, passed, now);
                    self.apply_health(events, now, fx);
                }
            }
        }
    }

    /// A WTS snapshot (module documentation, *Sessions*): every new or
    /// changed session becomes a `SessionChanged`, then every session of the
    /// previous snapshot that is missing from this one becomes a
    /// `SessionChanged` with state `Ended` (its last known `remote` and
    /// client address, evidence `derived`).
    pub(super) fn on_sessions(&mut self, sessions: Vec<SessionInfo>, now: Timestamp, fx: &mut Vec<Effect>) {
        let events = self.monitor.on_event(SourceId::Wts, now);
        self.apply_health(events, now, fx);
        let mut next = std::collections::BTreeMap::new();
        for info in sessions {
            next.insert(info.session, info);
        }
        while next.len() > super::MAX_SESSIONS {
            next.pop_last();
        }
        // The first snapshot of this run: every session in it already existed.
        let at_start = !self.sessions_seen;
        self.sessions_seen = true;
        let mut changed: Vec<(SessionInfo, Evidence, SessionFlags)> = Vec::new();
        for info in next.values() {
            let flags = match self.sessions.get(&info.session) {
                None => SessionFlags { seen_at_start: at_start, ..SessionFlags::default() },
                Some(old) => {
                    let flags = SessionFlags {
                        seen_at_start: false,
                        user_changed: old.user != info.user,
                        client_name_changed: old.client_name != info.client_name,
                    };
                    let same = old.state == info.state
                        && old.remote == info.remote
                        && old.client_address == info.client_address
                        && !flags.user_changed
                        && !flags.client_name_changed;
                    if same {
                        continue;
                    }
                    flags
                }
            };
            changed.push((info.clone(), Evidence::Observed, flags));
        }
        changed.extend(self.sessions.values().filter(|old| !next.contains_key(&old.session)).map(|old| {
            (SessionInfo { state: SessionState::Ended, ..old.clone() }, Evidence::Derived, SessionFlags::default())
        }));
        self.sessions = next;
        for (info, evidence, flags) in changed {
            let obs = Observation {
                at: now,
                source: SourceId::Wts,
                evidence,
                kind: ObservationKind::SessionChanged {
                    session: info.session,
                    state: info.state,
                    remote: info.remote,
                    client_address: info.client_address,
                    seen_at_start: flags.seen_at_start,
                    user_changed: flags.user_changed,
                    client_name_changed: flags.client_name_changed,
                },
            };
            self.commit(obs, Known::default(), now, fx);
        }
    }

    /// Journals dropped observations as a coverage gap of their sensor.
    pub(super) fn journal_flood(&mut self, report: super::flood::FloodReport, now: Timestamp, fx: &mut Vec<Effect>) {
        let kind = ObservationKind::CoverageGap {
            source: report.source,
            from_utc_ms: report.from_utc_ms,
            to_utc_ms: report.to_utc_ms,
            lost_events: Some(report.dropped),
            reason: reason::EVENTS_LOST.to_string(),
        };
        self.coverage.on_observation(&kind, now.utc_ms);
        let obs = Observation { at: now, source: report.source, evidence: Evidence::Derived, kind };
        self.commit(obs, Known::default(), now, fx);
    }
}

/// Whether an act is asked about even when RADAR-13's own image did it
/// (module documentation, *Prompts that are not asked*): a use of a
/// keyboard capability, and a clipboard read of data another process owns.
/// No component of RADAR-13 does either, and an own image is no proof of an
/// own process: any program may start the window host and run code in it.
fn never_exempt(kind: &ObservationKind) -> bool {
    let keyboard = matches!(kind.capability(), Some(Capability::KbdHook | Capability::KbdPoll | Capability::KbdRaw));
    let foreign_read = matches!(kind, ObservationKind::ClipboardRead { caller, owner, .. } if *owner != Some(*caller));
    keyboard || foreign_read
}

/// The start of the interval in which the act an observation reports
/// happened (module documentation, *Attribution*). A key-state polling
/// report covers the whole time since the previous key event, not cut to
/// the process table's retention (the `procs` module, question 1, says why
/// that is sound and a cut is not); every other observation, and a report
/// without that time, is a point: its own time.
pub(super) fn activity_from(obs: &Observation) -> i64 {
    match &obs.kind {
        ObservationKind::KeyStatePolling { ms_since_last_key: Some(ms), .. } => {
            obs.at.utc_ms.saturating_sub(i64::from(*ms))
        }
        _ => obs.at.utc_ms,
    }
}

/// A clipboard normaliser whose clock is anchored at `now`.
pub(super) fn new_normalizer(now: Timestamp) -> r13_etw::ClipboardNormalizer {
    let anchor = r13_model::unix_ms_to_filetime(now.utc_ms);
    r13_etw::ClipboardNormalizer::new(r13_etw::EventClock::new(anchor, now.mono_ns))
}
