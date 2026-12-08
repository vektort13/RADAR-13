//! The core of the service: a deterministic, single-threaded state machine.
//!
//! [`Core::handle`] takes one [`Input`] and the time, and returns the
//! [`Effect`]s the runtime must carry out. The core calls no Windows API,
//! starts no thread, reads no clock and draws no randomness of its own: the
//! journal, the stored history and randomness come through the traits
//! [`RecordSink`], [`RecordSource`] and [`RandomSource`], given at start.
//!
//! The specification of what the core does — inputs, effects, the life of
//! one observation, visibility, the capability table, limits — is the
//! [crate documentation](crate). Each submodule documents its own algorithm
//! and bounds.

mod caps;
mod clients;
mod decide;
mod flood;
mod history;
mod hooks;
mod housekeeping;
pub mod inbound;
mod io;
mod observe;
mod pending;
mod procs;
mod requests;
mod selftest;
pub mod settings;
mod startup;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use r13_analytics::dossier::DossierBook;
use r13_analytics::grouping::IncidentGrouper;
use r13_etw::ClipboardNormalizer;
use r13_journal::{ChainPoint, CoverageLog, HealthMonitor};
use r13_model::{
    CapabilityStatus, Heartbeat, IpcError, IpcErrorCode, JournalRecord, PolicyChange, Prompt, RecordBody, Rule,
    RuleScope, ServerMessage, ServiceCounters, SessionInfo, Timestamp, wire::MAX_SAFE_JSON_INT,
};
use r13_policy::{PolicyStore, PromptBook};

pub use caps::{capability_table, delivering, enforcement_of};
pub use clients::{
    CLIENT_BURST, CLIENT_REFILL_PER_SEC, HELLO_TIMEOUT_MS, MAX_BACKLOG_BYTES, MAX_BACKLOG_FRAMES, MAX_CHALLENGE_BYTES,
    MAX_CLIENTS, backlog_too_long,
};
pub use decide::own_component_images;
pub use decide::withheld_offers;
pub use decide::{DIGEST_PENDING_WINDOW_MS, PROMPT_TTL_MS, TEMPORARY_ALLOW_MS, after_offers, before_offers};
pub use flood::{
    FLOOD_BURST, FLOOD_QUIET_MS, FLOOD_REFILL_PER_SEC, FLOOD_REPORT_MS, MAX_FLOOD_SUBJECTS, PROCESS_RECORD_BURST,
    PROCESS_RECORD_REFILL_PER_SEC,
};
pub use history::{
    EVENT_RING_BYTES, EVENT_RING_RECORDS, History, MAX_APPS_PER_SESSION, MAX_DIRECTORY, MAX_SESSION_SCOPES, RingEntry,
    Scope, SessionHistory, Viewer, encoded_len,
};
pub use hooks::MAX_REPEAT_GROUPS;
pub use housekeeping::{
    CHECKPOINT_INTERVAL_MS, MAX_JOURNAL_BYTES, MAX_SESSIONS, PRUNE_EVERY_RECORDS, PRUNE_INTERVAL_MS,
    START_GAP_IGNORE_MS,
};
pub use inbound::{
    INTERNET_SCANS_PER_HOUR, InboundStats, LAN_SCANS_PER_HOUR, MAX_CLOSED_MINUTES, MAX_GATEWAYS, MAX_OPEN_MINUTES,
    SCAN_TOKEN_RETURN_MS, SUMMARY_GRACE_MS, ScanRateCap,
};
pub use io::{
    Appended, ClientId, DisconnectReason, Effect, GENERATION_DRAWS, IdentityQuery, InboundDrop, InboundFilter, Input,
    JournalState, NetBlock, PolicyOrigin, RandomSource, RecordSink, RecordSource, Resolution, SelfTestReport,
    SensorSignal, StartConfig, StartError, StartReport, StopReason, StoreError, draw_generation,
};
pub use pending::{
    IDENTITY_WAIT_MS, IMAGE_CACHE_TTL_MS, MAX_AWAITING_PROCESS, MAX_IMAGE_CACHE, MAX_OUTSTANDING_RESOLUTIONS,
    MAX_PENDING, MAX_PENDING_PER_QUERY, RESOLUTION_TIMEOUT_MS,
};
pub use procs::{EXITED_RETENTION_MS, IDENTITY_RETRY_MS, MAX_EXITED_PROCESSES, MAX_PROCESSES};
pub use requests::MAX_LIST_REPLY_BYTES;
pub use selftest::{
    CANARY_RETENTION_MS, MAX_CANARIES, SELFTEST_DELIVERY_MS, SELFTEST_INTERVAL_MS, SELFTEST_REPORT_TIMEOUT_MS,
};
pub use settings::{
    BitProvenance, ControlId, PORT_SCAN_BIT, SaveOutcome, ScanEventsAction, ScanEventsOutcome, ScanEventsReply,
    SettingApplied, SettingError, SettingFacts, SettingPlan, SettingRequest, WriteOutcome, parse_setting_value,
};
pub use startup::{Rebuilt, Started, rebuild};

use clients::Clients;
use flood::FloodLimiter;
use pending::PendingQueue;
use procs::ProcessTable;
use selftest::SelfTests;

/// Counters of things that went wrong or were refused, for diagnostics.
/// None of them is shown to the user as a fact about a program.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreStats {
    /// Records the journal refused (they were not stored and not pushed).
    pub lost_records: u64,
    /// Observations of the service's canaries (never journaled as events).
    pub canary_observations: u64,
    /// Observations the dossier could not attribute (other than "no subject").
    pub dossier_skipped: u64,
    /// Prompts issued.
    pub prompts_issued: u64,
    /// Prompts the prompt book refused to issue.
    pub prompts_refused: u64,
    /// Client messages refused by the rate limit.
    pub rate_limited: u64,
    /// Client frames that did not decode.
    pub bad_frames: u64,
    /// Reads of older records that failed (pages, and replays that rebuild
    /// the dossier after a failed append).
    pub source_errors: u64,
    /// `Rules` replies that the frame budget cut before the number of rules
    /// asked for (the reply says `more`; the client asks for the next page).
    pub rules_truncated: u64,
    /// Clients refused at connection (table full or id in use).
    pub clients_refused: u64,
    /// Times the dossier was rebuilt from the journal because an append
    /// failed after the dossier had taken the observation.
    pub dossier_rebuilds: u64,
    /// Network attempts that arrived without a process and were attributed
    /// to the one instance of their image seen while they waited.
    pub reattributed: u64,
    /// Retention runs that removed at least one segment (each journaled as
    /// `JournalPruned`, unless that append failed).
    pub journal_prunes: u64,
    /// Retention runs the store refused or that failed: before any removal
    /// (nothing journaled), or after removing segments (what was removed is
    /// journaled). The next run is due as usual (the `housekeeping` module).
    pub prune_errors: u64,
}

/// Sizes of the bounded tables and counters kept by their owners, for
/// diagnostics and for tests of the bounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gauges {
    /// Observations held for their identity.
    pub pending: usize,
    /// Of those, network attempts waiting for their process.
    pub awaiting_process: usize,
    /// Identity queries sent and not answered.
    pub outstanding_resolutions: usize,
    /// Image identities remembered.
    pub image_cache: usize,
    /// Held observations released early because a cap of the queue was reached.
    pub forced_releases: u64,
    /// Flood budgets that exist.
    pub flood_subjects: usize,
    /// Observations dropped by the flood limit since the start.
    pub flood_dropped: u64,
    /// Live instances in the process table.
    pub live_processes: usize,
    /// Exited instances still remembered.
    pub exited_processes: usize,
    /// Process starts refused because the table was full.
    pub processes_refused: u64,
    /// Canary instances remembered.
    pub canaries: usize,
    /// Connected clients.
    pub clients: usize,
    /// Open prompts.
    pub open_prompts: usize,
    /// Records in the ring of recent records.
    pub ring_records: usize,
    /// Encoded size of the ring.
    pub ring_bytes: usize,
    /// Instances in the session directory.
    pub directory: usize,
    /// Sessions with their own history.
    pub session_histories: usize,
    /// Minutes of inbound drops being counted.
    pub open_minutes: usize,
    /// Summarised minutes remembered so that none is summarised twice.
    pub closed_minutes: usize,
    /// Remotes the port-scan detector tracks.
    pub scan_remotes: usize,
    /// Addresses on the port-scan allowlist (the default gateways).
    pub scan_allowlisted: usize,
    /// Open groups of repeated hooks (the `hooks` module).
    pub hook_groups: usize,
    /// Groups of repeated hooks summarised early because the cap was reached.
    pub hook_groups_evicted: u64,
    /// Incidents remembered as in the digest (the `decide` module, *The
    /// digest*).
    pub digest: usize,
    /// Downtimes of the service remembered for the activity chart (the
    /// `history` module, *Runs of the service*).
    pub downtimes: usize,
}

/// A prompt that is open, with who may see it and who was shown it.
#[derive(Clone, Debug)]
struct OpenPrompt {
    prompt: Prompt,
    scope: Scope,
    shown: BTreeSet<ClientId>,
    /// The account the subject process runs as, when known.
    user: Option<String>,
}

/// The core. See the [module documentation](self).
pub struct Core {
    config: StartConfig,
    sink: Box<dyn RecordSink + Send>,
    source: Box<dyn RecordSource + Send>,
    random: Box<dyn RandomSource + Send>,
    store: PolicyStore,
    prompts: PromptBook,
    open_prompts: BTreeMap<u64, OpenPrompt>,
    grouper: IncidentGrouper,
    dossier: DossierBook,
    components: Vec<r13_model::AppSummary>,
    history: History,
    coverage: CoverageLog,
    monitor: HealthMonitor,
    normalizer: ClipboardNormalizer,
    processes: ProcessTable,
    pending: PendingQueue,
    flood: FloodLimiter,
    selftests: SelfTests,
    clients: Clients,
    inbound: inbound::Inbound,
    setting: settings::SettingState,
    sessions: BTreeMap<u32, SessionInfo>,
    /// A successful WTS snapshot has established this run's baseline, even when empty.
    sessions_seen: bool,
    beat: u64,
    head: ChainPoint,
    blocked: Option<Vec<NetBlock>>,
    /// Incidents that went to the digest, with the scope of their latest
    /// candidate (the `decide` module, *The digest*); at most
    /// `MAX_INCIDENTS` entries.
    digest: BTreeMap<u64, Scope>,
    last_checkpoint_mono_ns: u64,
    /// When retention last ran; `None` until the first tick.
    last_prune_mono_ns: Option<u64>,
    /// Records appended since retention last ran (saturating).
    appended_since_prune: u64,
    journal_failing: bool,
    os_security: r13_model::SecurityStatus,
    security: r13_analytics::security::SecurityBook,
    security_partial: BTreeMap<r13_model::SourceId, String>,
    stopped: bool,
    stats: CoreStats,
}

impl fmt::Debug for Core {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Core")
            .field("generation", &self.config.generation)
            .field("beat", &self.beat)
            .field("head", &self.head)
            .field("policy_version", &self.store.version())
            .field("clients", &self.clients.len())
            .field("open_prompts", &self.open_prompts.len())
            .field("pending", &self.pending.len())
            .field("stopped", &self.stopped)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Core {
    /// Handles one input at time `now` and returns the effects, in the order
    /// the runtime must carry them out. Never panics on any input; after
    /// [`Input::Shutdown`] every input is ignored.
    ///
    /// The groups of repeated hooks (the `hooks` module) are closed here:
    /// at a tick after the housekeeping of the tick, those no call can join
    /// any more; at the shutdown before anything else, all of them.
    pub fn handle(&mut self, input: Input, now: Timestamp) -> Vec<Effect> {
        let mut fx = Vec::new();
        if self.stopped {
            return fx;
        }
        match input {
            Input::SecurityStatus { mut status } => {
                status.bound();
                if status.updated_utc_ms > 0
                    && status.updated_utc_ms >= self.os_security.updated_utc_ms
                    && status.updated_utc_ms <= now.utc_ms.saturating_add(5000)
                {
                    self.os_security = status;
                }
            }
            Input::Components { apps } => {
                let previous = &self.components;
                self.components = apps
                    .into_iter()
                    .take(1024)
                    .map(|app| {
                        let first = previous
                            .iter()
                            .find(|row| row.app.key == app.key)
                            .map_or(now.utc_ms, |row| row.first_seen_utc_ms);
                        r13_model::AppSummary {
                            app,
                            first_seen_utc_ms: first,
                            last_seen_utc_ms: now.utc_ms,
                            running_instances: 0,
                            running_users: Vec::new(),
                            activity: Vec::new(),
                            risk: None,
                        }
                    })
                    .collect();
            }
            Input::Sensor { source, signal } => self.on_sensor(source, signal, now, &mut fx),
            Input::IdentityResolved { query, resolution } => self.on_resolved(query, resolution, now, &mut fx),
            Input::Sessions { sessions } => self.on_sessions(sessions, now, &mut fx),
            Input::Tick => {
                self.on_tick(now, &mut fx);
                self.close_hook_groups(now, &mut fx);
            }
            Input::ClientConnected { client, token } => self.on_connected(client, &token, now, &mut fx),
            Input::ClientMessage { client, body } => self.on_client_message(client, &body, now, &mut fx),
            Input::ClientBacklog { client, queued_frames, queued_bytes } => {
                if backlog_too_long(queued_frames, queued_bytes) && self.clients.get(client).is_some() {
                    self.drop_client(client);
                    fx.push(Effect::Disconnect { client, reason: DisconnectReason::SlowClient });
                }
            }
            Input::ClientGone { client } => self.drop_client(client),
            Input::Shutdown { reason } => {
                self.stop_hook_groups(now, &mut fx);
                self.on_shutdown(reason, now, &mut fx);
            }
            Input::Gateways { addresses } => self.on_gateways(&addresses),
            Input::ScanEvents { request } => self.on_scan_events(request, &mut fx),
            Input::SettingRead { request, facts } => self.on_setting_read(request, facts, now, &mut fx),
            Input::SettingApplied { request, facts, plan, applied } => {
                self.on_setting_applied(request, &facts, &plan, &applied, now, &mut fx);
            }
        }
        fx
    }

    /// Counters of the inbound path (source `wfp_inbound`).
    pub fn inbound_stats(&self) -> InboundStats {
        self.inbound.stats()
    }

    /// The newest net-event keywords the core knows (from the sensor or a
    /// control request); `None` before the first read.
    pub fn net_event_keywords(&self) -> Option<u32> {
        self.inbound.keywords
    }

    /// The capability table at `now`, as the heartbeat reports it.
    pub fn capabilities(&self, now: Timestamp) -> Vec<CapabilityStatus> {
        capability_table(&self.monitor.snapshot(now))
    }

    /// The policy store.
    pub fn policy(&self) -> &PolicyStore {
        &self.store
    }

    /// The application dossiers.
    pub fn dossier(&self) -> &DossierBook {
        &self.dossier
    }

    /// What the core derived from the journal records.
    pub fn history(&self) -> &History {
        &self.history
    }

    /// Diagnostic counters.
    pub fn stats(&self) -> CoreStats {
        self.stats
    }

    /// Sizes of the bounded tables.
    pub fn gauges(&self) -> Gauges {
        Gauges {
            pending: self.pending.len(),
            awaiting_process: self.pending.awaiting(),
            outstanding_resolutions: self.pending.outstanding(),
            image_cache: self.pending.images(),
            forced_releases: self.pending.forced_releases(),
            flood_subjects: self.flood.len(),
            flood_dropped: self.flood.dropped_total(),
            live_processes: self.processes.live_len(),
            exited_processes: self.processes.exited_len(),
            processes_refused: self.processes.refused(),
            canaries: self.selftests.canary_count(),
            clients: self.clients.len(),
            open_prompts: self.open_prompts.len(),
            ring_records: self.history.ring().len(),
            ring_bytes: self.history.ring_bytes(),
            directory: self.history.directory_len(),
            session_histories: self.history.session_count(),
            open_minutes: self.inbound.open_minutes(),
            closed_minutes: self.inbound.closed_minutes(),
            scan_remotes: self.inbound.detector().stats().tracked_remotes,
            scan_allowlisted: self.inbound.detector().stats().allowlisted,
            hook_groups: self.processes.hooks().len(),
            hook_groups_evicted: self.processes.hooks().evicted(),
            digest: self.digest.len(),
            downtimes: self.history.downtime_count(),
        }
    }

    /// The refusal counters of `Status.counters`: what the service did not
    /// record, attribute, ask or track since it started (crate
    /// documentation, *Requests*).
    pub fn service_counters(&self) -> ServiceCounters {
        ServiceCounters {
            lost_records: self.stats.lost_records,
            dossier_skipped: self.stats.dossier_skipped,
            prompts_refused: self.stats.prompts_refused,
            digest_evicted: self.grouper.evicted_unshown(),
            processes_refused: self.processes.refused(),
        }
    }

    /// The sessions of the last WTS snapshot.
    pub fn sessions(&self) -> impl Iterator<Item = &SessionInfo> {
        self.sessions.values()
    }

    /// Whether the core has stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// The generation of this run.
    pub fn generation(&self) -> u64 {
        self.config.generation
    }

    /// A fresh heartbeat: `beat` grows by one for every heartbeat built, so
    /// it is strictly increasing on every connection, whichever message
    /// carries it.
    fn heartbeat(&mut self, now: Timestamp) -> Heartbeat {
        self.beat = self.beat.saturating_add(1).min(MAX_SAFE_JSON_INT);
        let sources = self.monitor.snapshot(now);
        let capabilities = capability_table(&sources);
        Heartbeat {
            generation: self.config.generation,
            beat: self.beat,
            utc_ms: now.utc_ms,
            boot: self.config.boot.clone(),
            journal_seq: self.head.seq,
            journal_head: self.head.hash.clone(),
            policy_version: self.store.version(),
            mode: self.store.mode(),
            sources,
            capabilities,
            os_security: self.os_security.clone(),
        }
    }

    /// Forgets a client and its place in prompt audiences.
    fn drop_client(&mut self, client: ClientId) {
        if self.clients.remove(client) {
            for open in self.open_prompts.values_mut() {
                open.shown.remove(&client);
            }
        }
    }

    /// A nonce: 16 random bytes as 32 lower-case hex digits (128 bits).
    fn nonce(&mut self) -> String {
        let mut bytes = [0u8; 16];
        self.random.fill(&mut bytes);
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn send(fx: &mut Vec<Effect>, client: ClientId, message: ServerMessage) {
    fx.push(Effect::Send { client, message: Box::new(message) });
}

/// A rule as a client of the account `viewer_sid` may see it: the creator's
/// SID only for that account itself, otherwise `r13_model::ANOTHER_USER`
/// (crate documentation, *Visibility*).
fn rule_as_seen_by(rule: &Rule, viewer_sid: &str) -> Rule {
    Rule { created_by: rule.created_by.as_seen_by(viewer_sid), ..rule.clone() }
}

/// Whether a client of the account `viewer_sid` may see `rule` at all: a
/// rule of the user scope that another account created is seen only by
/// elevated administrators, because its subject is a path that may name the
/// other account's profile (crate documentation, *Visibility*).
fn rule_visible_to(rule: &Rule, viewer: Viewer, viewer_sid: &str) -> bool {
    viewer.admin || rule.scope != RuleScope::User || rule.created_by.sid.eq_ignore_ascii_case(viewer_sid)
}

/// Whether a client of the account `viewer_sid` may see `record`, beyond its
/// [`Scope`]: the record of a rule added that the client may not see
/// ([`rule_visible_to`]) is left out.
fn record_visible_to(record: &JournalRecord, viewer: Viewer, viewer_sid: &str) -> bool {
    match &record.body {
        RecordBody::Policy { change: PolicyChange::RuleAdded { rule } } => rule_visible_to(rule, viewer, viewer_sid),
        _ => true,
    }
}

/// A journal record as a client of the account `viewer_sid` may see it, when
/// that differs from the stored record (`None` otherwise): every actor of
/// another account (the creator of an added rule, who revoked a rule,
/// changed the mode or a system setting) has its SID replaced by
/// `r13_model::ANOTHER_USER`. Every other field, `hash` and `prev` included,
/// is the stored one, so the body of such a copy no longer hashes to `hash`:
/// the journal file, not a reply, is what is verified.
fn record_as_seen_by(record: &JournalRecord, viewer_sid: &str) -> Option<JournalRecord> {
    let foreign = |actor: &r13_model::Actor| !actor.sid.eq_ignore_ascii_case(viewer_sid);
    let carries_foreign = match &record.body {
        RecordBody::Policy { change } => match change {
            PolicyChange::RuleAdded { rule } => foreign(&rule.created_by),
            PolicyChange::RuleRevoked { by, .. } | PolicyChange::ModeChanged { by, .. } => foreign(by),
            PolicyChange::RuleExpired { .. } => false,
        },
        RecordBody::SystemSettingChanged { by, .. } => foreign(by),
        _ => false,
    };
    if !carries_foreign {
        return None;
    }
    let body = match &record.body {
        RecordBody::Policy { change } => {
            let change = match change {
                PolicyChange::RuleAdded { rule } => PolicyChange::RuleAdded { rule: rule_as_seen_by(rule, viewer_sid) },
                PolicyChange::RuleRevoked { id, by } => {
                    PolicyChange::RuleRevoked { id: *id, by: by.as_seen_by(viewer_sid) }
                }
                PolicyChange::ModeChanged { from, to, by } => {
                    PolicyChange::ModeChanged { from: *from, to: *to, by: by.as_seen_by(viewer_sid) }
                }
                other => other.clone(),
            };
            RecordBody::Policy { change }
        }
        RecordBody::SystemSettingChanged { setting, before, after, by } => RecordBody::SystemSettingChanged {
            setting: setting.clone(),
            before: before.clone(),
            after: after.clone(),
            by: by.as_seen_by(viewer_sid),
        },
        _ => return None,
    };
    Some(JournalRecord { body, ..record.clone() })
}

/// Longest diagnostic text put into an `IpcError`.
const MAX_DIAGNOSTIC_CHARS: usize = 160;

/// An `IpcError` with a diagnostic text cut to [`MAX_DIAGNOSTIC_CHARS`]
/// characters and without control characters.
fn ipc_error(code: IpcErrorCode, message: &str) -> IpcError {
    let mut text = String::new();
    for (index, ch) in message.chars().enumerate() {
        if index == MAX_DIAGNOSTIC_CHARS {
            text.push_str("...");
            break;
        }
        text.push(if ch.is_control() { ' ' } else { ch });
    }
    IpcError { code, message: text }
}
