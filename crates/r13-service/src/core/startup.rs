//! Start of the core: rebuilding what it derives from the journal, the
//! policy, and the first records of the run.
//!
//! # Steps
//!
//! 1. The generation must lie in `1..=MAX_SAFE_JSON_INT`
//!    ([`super::StartError::InvalidGeneration`]).
//! 2. [`rebuild`]: the journal is read oldest first through
//!    [`super::RecordSource::replay`]. Every record goes to the dossier book
//!    (`DossierBook::apply_record`) and to the [`super::History`], exactly as
//!    the live path feeds them, so a restart rebuilds the same dossiers,
//!    scopes, activity counts and ring. When the first record is not number
//!    1 (the journal was pruned) or the replay fails, the ring is marked
//!    incomplete: older events are then read from the journal on demand.
//!    The same pass derives who set the port-scanning keyword bit (every
//!    `SystemSettingChanged` record, [`super::BitProvenance::on_record`];
//!    `Unknown` when the replay fails) and
//!    the minutes of the newest `MAX_CLOSED_MINUTES` = 1 440
//!    `InboundSummary` records, so that a minute summarised before a restart
//!    is not summarised a second time (`super::inbound`). The same pass
//!    feeds a `r13_journal::CoverageReplay` with every record (its rule G:
//!    earlier starts, `SourceStateChanged`, `CoverageGap`).
//! 3. The policy: the snapshot is validated; policy records of the journal
//!    whose `policy_version` is above the snapshot's are applied on top of it
//!    ("roll forward": the snapshot is written after the journal, so a crash
//!    between the two loses nothing). Without a valid snapshot an empty store
//!    in the default mode is rolled forward instead. If the rolled-forward
//!    state does not validate, the unrolled one is used.
//! 4. The coverage log is the replay of step 2, finished for this start:
//!    the earlier runs of the last 24 hours as the journal recorded them,
//!    then "the service was not running" from the time of the last journal
//!    record to now — reason `service.not_running`, or
//!    `service.unclean_stop` when the previous run did not end with
//!    `ServiceStop` — and every source `not_subscribed` from now on. Time
//!    before the first retained start or older than 24 hours is unknown.
//!    When the replay failed, only the "not running" part is kept (as
//!    before the replay existed). What was rebuilt is in
//!    [`super::StartReport::coverage`].
//! 5. `ServiceStart` is journaled, with `gap_from_utc_ms` = the time of the
//!    last record and `reason` = `service.unclean_stop` when the previous run
//!    did not end with `ServiceStop`.
//! 6. The journal source is marked subscribed (and its integrity problem, if
//!    the chain did not verify, is reported); the self-tested sources are
//!    configured.
//! 7. The block list is sent (always), and the policy is persisted when it
//!    did not come unchanged from the snapshot.

use std::collections::{BTreeMap, VecDeque};

use r13_analytics::dossier::DossierBook;
use r13_journal::{ChainPoint, CoverageReplay, HealthMonitor, SourceConfig};
use r13_model::{
    Mode, ObservationKind, PolicyChange, RecordBody, SourceId, Timestamp, reason, wire::MAX_SAFE_JSON_INT,
};
use r13_policy::store::MAX_RULES;
use r13_policy::{PolicySnapshot, PolicyStore, PromptBook};

use r13_analytics::grouping::IncidentGrouper;

use super::clients::Clients;
use super::flood::FloodLimiter;
use super::history::History;
use super::inbound::MAX_CLOSED_MINUTES;
use super::io::{
    Effect, PolicyOrigin, RandomSource, RecordSink, RecordSource, StartConfig, StartError, StartReport, StoreError,
};
use super::observe::new_normalizer;
use super::pending::PendingQueue;
use super::procs::ProcessTable;
use super::selftest::SelfTests;
use super::settings::BitProvenance;
use super::{Core, CoreStats};

/// What [`rebuild`] derived from the journal and the snapshot.
#[derive(Debug)]
pub struct Rebuilt {
    /// Application dossiers.
    pub dossier: DossierBook,
    /// Scopes, ring and activity counts.
    pub history: History,
    /// The policy store.
    pub store: PolicyStore,
    /// Where the policy came from.
    pub origin: PolicyOrigin,
    /// Records visited.
    pub replayed: u64,
    /// Policy changes applied on top of the snapshot.
    pub rolled_forward: u64,
    /// The replay stopped early with this error.
    pub error: Option<StoreError>,
    /// Who set the port-scanning keyword bit, by the journal's
    /// `SystemSettingChanged` records (`super::settings`, *Who set the bit*).
    pub provenance: BitProvenance,
    /// The minutes of the newest `InboundSummary` records, oldest first, at
    /// most `MAX_CLOSED_MINUTES` (`super::inbound`, *Minute summaries*).
    pub summarised_minutes: Vec<i64>,
    /// The coverage of the earlier runs, replayed from every record (rule G
    /// of `r13_journal::coverage`); finished by the start.
    pub coverage: CoverageReplay,
}

/// A started core, with the effects of the start and a report.
#[derive(Debug)]
pub struct Started {
    /// The core.
    pub core: Core,
    /// Effects of the start, in order.
    pub effects: Vec<Effect>,
    /// How the start went.
    pub report: StartReport,
}

/// Applies one journaled policy change to a snapshot being rolled forward.
/// Returns `false` when the change cannot be applied within the bounds of
/// the store (the roll-forward then stops).
fn roll(snapshot: &mut PolicySnapshot, change: &PolicyChange, version: u64) -> bool {
    match change {
        PolicyChange::RuleAdded { rule } => {
            // The rule it replaced: same subject, capability and owner (the
            // store's rule, `r13_policy::store`, *State*).
            let same_owner = |old: &r13_model::Rule| {
                old.scope == rule.scope
                    && (old.scope.is_machine() || old.created_by.sid.eq_ignore_ascii_case(&rule.created_by.sid))
            };
            snapshot.rules.retain(|old| {
                old.id != rule.id
                    && !(old.subject == rule.subject && old.capability == rule.capability && same_owner(old))
            });
            if snapshot.rules.len() >= MAX_RULES {
                return false;
            }
            snapshot.rules.push(rule.clone());
            snapshot.rules.sort_by_key(|rule| rule.id);
            snapshot.next_id = snapshot.next_id.max(rule.id.0.saturating_add(1));
        }
        PolicyChange::RuleRevoked { id, .. } | PolicyChange::RuleExpired { id } => {
            snapshot.rules.retain(|rule| rule.id != *id);
        }
        PolicyChange::ModeChanged { to, .. } => snapshot.mode = *to,
    }
    snapshot.version = snapshot.version.max(version);
    true
}

/// Rebuilds the dossiers, the history and the policy from the journal and
/// the stored snapshot.
///
/// The journal is replayed oldest first; every record goes to the dossier
/// book and to the [`History`] exactly as the live path feeds them. When the
/// first record is not number 1 or the replay fails, the ring is marked
/// incomplete. A snapshot that does not validate is replaced by an empty
/// store in `default_mode`; journaled policy changes whose `policy_version`
/// is above the base snapshot's are applied on top of it, and if the result
/// does not validate the base is used unchanged.
pub fn rebuild(source: &mut dyn RecordSource, snapshot: Option<PolicySnapshot>, default_mode: Mode) -> Rebuilt {
    let (base, origin) = match snapshot {
        Some(snapshot) => match PolicyStore::restore(snapshot.clone()) {
            Ok(_) => (snapshot, PolicyOrigin::Snapshot),
            Err(_) => (PolicyStore::new(default_mode).snapshot(), PolicyOrigin::SnapshotRefused),
        },
        None => (PolicyStore::new(default_mode).snapshot(), PolicyOrigin::Fresh),
    };
    let base_version = base.version;
    let mut rolled = base.clone();
    let mut rolled_forward = 0u64;
    let mut rolling = true;

    let mut dossier = DossierBook::new();
    let mut history = History::new();
    let mut replayed = 0u64;
    let mut first_seq = None;
    let mut provenance = BitProvenance::default();
    let mut summarised = VecDeque::new();
    let mut coverage = CoverageReplay::new();
    let result = source.replay(&mut |record| {
        replayed = replayed.saturating_add(1);
        first_seq.get_or_insert(record.seq);
        dossier.apply_record(record);
        history.on_record(record);
        provenance.on_record(record);
        coverage.on_record(record);
        if let RecordBody::Observation { observation, .. } = &record.body
            && let ObservationKind::InboundSummary { from_utc_ms, .. } = &observation.kind
        {
            if summarised.len() >= MAX_CLOSED_MINUTES {
                summarised.pop_front();
            }
            summarised.push_back(*from_utc_ms);
        }
        if let RecordBody::Policy { change } = &record.body
            && record.policy_version > base_version
            && rolling
        {
            if roll(&mut rolled, change, record.policy_version) {
                rolled_forward = rolled_forward.saturating_add(1);
            } else {
                rolling = false;
            }
        }
    });
    let error = result.err();
    if error.is_some() || first_seq.is_some_and(|seq| seq != 1) {
        history.mark_incomplete();
    }
    if error.is_some() {
        // A record after the point where the replay stopped may have cleared
        // the bit: nothing read so far shows who set the bit standing now.
        provenance = BitProvenance::Unknown;
        // Records after that point may have ended an outage the replay would
        // carry on to the next start: the earlier runs are not rebuilt.
        coverage = CoverageReplay::new();
    }
    let store = match PolicyStore::restore(rolled) {
        Ok(store) => store,
        Err(_) => {
            rolled_forward = 0;
            PolicyStore::restore(base).unwrap_or_else(|_| PolicyStore::new(default_mode))
        }
    };
    Rebuilt {
        dossier,
        history,
        store,
        origin,
        replayed,
        rolled_forward,
        error,
        provenance,
        summarised_minutes: summarised.into(),
        coverage,
    }
}

impl Core {
    /// Starts the core. `now` is the time of the start; `random` supplies
    /// the prompt nonces from now on.
    ///
    /// In order: the generation must lie in `1..=MAX_SAFE_JSON_INT`
    /// ([`StartError::InvalidGeneration`]); [`rebuild`] replays the journal
    /// and rolls the policy forward; the coverage log is rebuilt from that
    /// replay for the last 24 hours and reports the time from the last
    /// journal record to `now` as "the service was not running"
    /// (`service.unclean_stop` after an unclean end); `ServiceStart` is
    /// journaled (with the gap and the reason `service.unclean_stop` when the
    /// previous run did not end with `ServiceStop`); the journal source is
    /// marked subscribed and the self-tested sources configured; the block
    /// list is sent, and the policy is persisted unless it came unchanged
    /// from the snapshot. The steps are described in the documentation of
    /// the private `core::startup` module.
    pub fn start(
        config: StartConfig,
        policy: Option<PolicySnapshot>,
        sink: Box<dyn RecordSink + Send>,
        mut source: Box<dyn RecordSource + Send>,
        random: Box<dyn RandomSource + Send>,
        now: Timestamp,
    ) -> Result<Started, StartError> {
        if config.generation == 0 || config.generation > MAX_SAFE_JSON_INT {
            return Err(StartError::InvalidGeneration { generation: config.generation });
        }
        let rebuilt = rebuild(source.as_mut(), policy, config.default_mode);
        // 4. Coverage.
        let clean = config.journal.previous_run_closed_cleanly;
        let (coverage, coverage_summary) = rebuilt.coverage.finish(config.journal.last_utc_ms, clean, now.utc_ms);
        let report = StartReport {
            replayed_records: rebuilt.replayed,
            replay_error: rebuilt.error.clone(),
            rolled_forward: rebuilt.rolled_forward,
            policy_origin: rebuilt.origin,
            coverage: coverage_summary,
        };
        let head = if config.journal.head_seq == 0 {
            ChainPoint::genesis()
        } else {
            ChainPoint { seq: config.journal.head_seq, hash: config.journal.head_hash.clone() }
        };
        let selftests = SelfTests::new(config.service_process, &config.selftest_sources, config.selftest_interval_ms);
        let selftest_config =
            SourceConfig { selftest_interval_ms: selftests.interval_ms(), ..SourceConfig::with_selftest() };
        let mut core = Core {
            sink,
            source,
            random,
            store: rebuilt.store,
            prompts: PromptBook::new(),
            open_prompts: std::collections::BTreeMap::new(),
            grouper: IncidentGrouper::new(),
            dossier: rebuilt.dossier,
            history: rebuilt.history,
            coverage,
            monitor: HealthMonitor::new(now),
            normalizer: new_normalizer(now),
            processes: ProcessTable::new(),
            components: Vec::new(),
            pending: PendingQueue::new(),
            flood: FloodLimiter::new(),
            selftests,
            clients: Clients::new(),
            inbound: super::inbound::Inbound::with_closed_minutes(rebuilt.summarised_minutes),
            setting: super::settings::SettingState::new(rebuilt.provenance),
            sessions: std::collections::BTreeMap::new(),
            sessions_seen: false,
            beat: 0,
            head,
            blocked: None,
            digest: std::collections::BTreeMap::new(),
            last_checkpoint_mono_ns: now.mono_ns,
            last_prune_mono_ns: None,
            appended_since_prune: 0,
            journal_failing: false,
            os_security: r13_model::SecurityStatus::default(),
            security: r13_analytics::security::SecurityBook::new(),
            security_partial: BTreeMap::new(),
            stopped: false,
            stats: CoreStats::default(),
            config,
        };
        let mut fx = Vec::new();

        // 5. ServiceStart.
        let start = RecordBody::ServiceStart {
            version: core.config.service_version.clone(),
            previous_run_closed_cleanly: clean,
            gap_from_utc_ms: if clean { None } else { core.config.journal.last_utc_ms },
            reason: (!clean).then(|| reason::SERVICE_UNCLEAN_STOP.to_string()),
        };
        if let Some((record, _)) = core.journal(start, now, &mut fx) {
            core.dossier.apply_record(&record);
        }

        // 6. Sources.
        let mut events = core.monitor.on_subscribed(SourceId::Journal, now);
        if let Some(problem) = core.config.journal.integrity_problem.clone() {
            events.extend(core.monitor.set_integrity(SourceId::Journal, false, &problem, now));
        }
        for source in core.config.selftest_sources.clone() {
            events.extend(core.monitor.configure(source, selftest_config, now));
        }
        for source in [
            SourceId::OsProtection,
            SourceId::Persistence,
            SourceId::WindowsSecurity,
            SourceId::SystemMonitor,
            SourceId::ProcessAccess,
            SourceId::FileActivity,
            SourceId::ProcessExecution,
        ] {
            events.extend(core.monitor.configure(
                source,
                SourceConfig { expects_selftest: true, selftest_interval_ms: 90_000, selftest_grace_ms: 15_000 },
                now,
            ));
        }
        core.apply_health(events, now, &mut fx);

        // 7. Block list and policy.
        core.update_blocked(now, &mut fx);
        if report.rolled_forward > 0 || report.policy_origin != PolicyOrigin::Snapshot {
            core.persist_policy(&mut fx);
        }
        Ok(Started { core, effects: fx, report })
    }
}
