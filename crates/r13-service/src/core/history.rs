//! What the core derives from journal records, the same way live and when
//! it replays the journal at start: the visibility scope of every record,
//! the ring of recent records, and the activity counts per session.
//!
//! # Scope of a record
//!
//! [`History::scope_of`] decides who may see a record **from the record
//! alone**: an observation record stores `session`, the Terminal Services
//! session of its subject process as the service established it when it
//! wrote the record. Live and replay therefore give the same answer,
//! whatever the replay still knows about the process (a pruned journal, a
//! directory that forgot the instance).
//!
//! | record | scope |
//! |---|---|
//! | `SessionChanged` | the session the record is about |
//! | `SourceStateChanged`, `CoverageGap`, `SelfTest` | system |
//! | `PortScan`, `InboundSummary` (traffic that reached the computer; no process) | system |
//! | any other observation with `session: Some(s)` | session `s` |
//! | any other observation with `session: None` | restricted (elevated administrators only) |
//! | `NetBlockChanged` | session `s` of its `session: Some(s)`, restricted with `None` |
//! | policy changes, `SystemSettingChanged`, `JournalPruned`, service start and stop, checkpoints | system |
//!
//! "Restricted" is the fail-closed answer: a network attempt that names no
//! single process, a weak key, a process whose session the service did not
//! know when it wrote the record. Inbound findings are system-wide because
//! they are about the computer's network, not about anything a user of one
//! session did.
//!
//! # The session directory
//!
//! The directory maps process instances to their session and is fed by
//! journaled `ProcessStarted` and `ProcessSeen` records. It no longer decides
//! visibility; the core asks it ([`History::session_of`]) for the session of
//! a subject the process table does not know, when it writes a record.
//!
//! # Runs of the service
//!
//! The history also keeps what the activity chart needs to say what time
//! that was not observed was ([`History::journal_start`],
//! [`History::downtime_within`]):
//!
//! * the **journal start**: the first record taken in (the first record of
//!   the journal, or the first kept one after retention). When a prune
//!   during the run removes it, the core sets the first kept record from the
//!   journal; until then, and when that record cannot be read, it is unknown
//!   (`None`), never a later record;
//! * one **downtime** per `ServiceStart` that follows an earlier record:
//!   from the time of the earlier run's `ServiceStop` when the start says
//!   the run closed cleanly and the history saw that stop, otherwise from
//!   `gap_from_utc_ms` (the time of the last record of that run), to the
//!   time of the start. It is `clean` when it began with a `ServiceStop`
//!   whose reason is not `service.stop_fatal`; its `reason` is that stop
//!   reason, or the start's reason (`service.unclean_stop`). Checkpoints
//!   between the stop and the start do not count as records of the run.
//!
//! The same records give the same answer live and on replay. A downtime
//! whose `ServiceStart` retention removed is forgotten with it.
//!
//! # Bounds
//!
//! | what | cap | at the cap |
//! |---|---|---|
//! | downtimes | [`MAX_DOWNTIMES`] = 512 | the oldest is forgotten |
//! | directory | [`MAX_DIRECTORY`] = 65 536 instances | the oldest entry is forgotten; a later record of that process gets its session from the process table, or `None` (restricted) when the table forgot it too |
//! | ring of recent records | [`EVENT_RING_RECORDS`] = 4 096 records and [`EVENT_RING_BYTES`] = 16 MiB | the oldest record leaves the ring; older pages come from the journal |
//! | per-session activity and application lists | [`MAX_SESSION_SCOPES`] = 16 sessions | the least recently updated session is forgotten; its clients get empty activity and application answers |
//! | applications per session | [`MAX_APPS_PER_SESSION`] = 4 096 | further applications are not listed for that session |

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use r13_analytics::activity::ActivityIndex;
use r13_model::{
    AppKey, JournalRecord, JournalStart, MAX_DOWNTIMES, ObservationKind, ProcessKey, RecordBody, ServiceDowntime,
    reason,
};

/// Largest number of instances in the session directory.
pub const MAX_DIRECTORY: usize = 65_536;
/// Largest number of records in the ring.
pub const EVENT_RING_RECORDS: usize = 4_096;
/// Largest encoded size of the records in the ring.
pub const EVENT_RING_BYTES: usize = 16 * 1024 * 1024;
/// Largest number of sessions with their own activity index.
pub const MAX_SESSION_SCOPES: usize = 16;
/// Largest number of applications listed per session.
pub const MAX_APPS_PER_SESSION: usize = 4_096;

/// Who may see a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Every client that may see events.
    System,
    /// Clients of this Terminal Services session, and elevated administrators.
    Session(u32),
    /// Elevated administrators only.
    Restricted,
}

/// The viewer side of [`Scope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Viewer {
    /// The client's session.
    pub session: u32,
    /// The client is an elevated administrator.
    pub admin: bool,
}

impl Scope {
    /// Whether `viewer` may see a record of this scope.
    pub fn visible_to(self, viewer: Viewer) -> bool {
        viewer.admin
            || match self {
                Scope::System => true,
                Scope::Session(session) => session == viewer.session,
                Scope::Restricted => false,
            }
    }
}

/// One record in the ring.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingEntry {
    /// The record.
    pub record: JournalRecord,
    /// Its scope.
    pub scope: Scope,
    /// Length of its compact JSON.
    pub encoded_len: usize,
}

/// Activity and applications of one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionHistory {
    /// Activity counts of the records of this session.
    pub activity: ActivityIndex,
    /// Applications with an observation record in this session.
    pub apps: BTreeSet<AppKey>,
    used: u64,
}

/// What the core derives from journal records, identically live and on
/// replay: the scope of every record ([`History::scope_of`]), the ring of
/// recent records and the activity counts, globally and per session.
///
/// Bounds: the session directory holds [`MAX_DIRECTORY`] instances (the
/// oldest is forgotten); the ring holds [`EVENT_RING_RECORDS`] records and
/// [`EVENT_RING_BYTES`] bytes (older pages come from the journal); at most
/// [`MAX_SESSION_SCOPES`] sessions keep their own activity index (the least
/// recently updated is forgotten) with at most [`MAX_APPS_PER_SESSION`]
/// applications each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    directory: BTreeMap<ProcessKey, u32>,
    directory_order: VecDeque<ProcessKey>,
    ring: VecDeque<RingEntry>,
    ring_bytes: usize,
    /// Activity counts of every record.
    pub activity: ActivityIndex,
    sessions: BTreeMap<u32, SessionHistory>,
    clock: u64,
    /// The ring holds every record since the start of the journal.
    complete: bool,
    /// The first record the journal holds, as far as the history knows.
    journal_start: Option<JournalStart>,
    /// Downtimes, oldest first, each with the `seq` of the `ServiceStart`
    /// that ended it; at most [`MAX_DOWNTIMES`].
    downtime: VecDeque<(u64, ServiceDowntime)>,
    /// Time of the newest record taken in.
    last_utc_ms: Option<i64>,
    /// Time and reason of the `ServiceStop` that is the newest record other
    /// than a checkpoint, if it is one.
    last_stop: Option<(i64, String)>,
}

impl Default for History {
    fn default() -> Self {
        Self::new()
    }
}

impl History {
    /// Nothing known yet.
    pub fn new() -> Self {
        Self {
            directory: BTreeMap::new(),
            directory_order: VecDeque::new(),
            ring: VecDeque::new(),
            ring_bytes: 0,
            activity: ActivityIndex::new(),
            sessions: BTreeMap::new(),
            clock: 0,
            complete: true,
            journal_start: None,
            downtime: VecDeque::new(),
            last_utc_ms: None,
            last_stop: None,
        }
    }

    /// The session of an instance, from the directory.
    pub fn session_of(&self, process: &ProcessKey) -> Option<u32> {
        self.directory.get(process).copied()
    }

    /// Who may see `record`, decided from the record alone (module
    /// documentation, *Scope of a record*):
    ///
    /// | record | scope |
    /// |---|---|
    /// | `SessionChanged` | the session the record is about |
    /// | `SourceStateChanged`, `CoverageGap`, `SelfTest` | system |
    /// | `PortScan`, `InboundSummary` | system |
    /// | any other observation with `session: Some(s)` | session `s` |
    /// | any other observation with `session: None` | restricted (elevated administrators only) |
    /// | `NetBlockChanged` | session `s` of its `session: Some(s)`, restricted with `None` |
    /// | policy changes, `SystemSettingChanged`, `JournalPruned`, service start and stop, checkpoints | system |
    pub fn scope_of(record: &JournalRecord) -> Scope {
        if let RecordBody::NetBlockChanged { session, .. } = &record.body {
            return session.map_or(Scope::Restricted, Scope::Session);
        }
        let RecordBody::Observation { observation, session, .. } = &record.body else {
            return Scope::System;
        };
        match &observation.kind {
            ObservationKind::SessionChanged { session, .. } => Scope::Session(*session),
            ObservationKind::SourceStateChanged { .. }
            | ObservationKind::CoverageGap { .. }
            | ObservationKind::SelfTest { .. }
            | ObservationKind::PortScan { .. }
            | ObservationKind::InboundSummary { .. } => Scope::System,
            _ => session.map_or(Scope::Restricted, Scope::Session),
        }
    }

    /// Takes in one journal record (live after the append, or from the
    /// replay) and returns its scope.
    pub fn on_record(&mut self, record: &JournalRecord) -> Scope {
        if let RecordBody::Observation { observation, .. } = &record.body {
            match &observation.kind {
                ObservationKind::ProcessStarted { process, session, .. }
                | ObservationKind::ProcessSeen { process, session, .. }
                    if process.is_exact() =>
                {
                    self.remember(*process, *session);
                }
                _ => {}
            }
        }
        let scope = Self::scope_of(record);
        self.activity.apply_record(record);
        if let Scope::Session(session) = scope {
            self.session_record(session, record);
        }
        self.push_ring(record, scope);
        self.track_runs(record);
        scope
    }

    /// Module documentation, *Runs of the service*.
    fn track_runs(&mut self, record: &JournalRecord) {
        let at = record.at.utc_ms;
        if self.journal_start.is_none() && self.last_utc_ms.is_none() {
            self.journal_start = Some(JournalStart { seq: record.seq, utc_ms: at });
        }
        match &record.body {
            RecordBody::ServiceStart { previous_run_closed_cleanly, gap_from_utc_ms, reason: why, .. } => {
                let stop = self.last_stop.take();
                if let Some(last) = self.last_utc_ms {
                    let (from, clean, why) = match stop {
                        Some((stopped, stop)) if *previous_run_closed_cleanly => {
                            (stopped, stop != reason::SERVICE_STOP_FATAL, Some(stop))
                        }
                        _ => (gap_from_utc_ms.unwrap_or(last), false, why.clone()),
                    };
                    let downtime = ServiceDowntime { from_utc_ms: from.min(at), to_utc_ms: at, clean, reason: why };
                    self.downtime.push_back((record.seq, downtime));
                    while self.downtime.len() > MAX_DOWNTIMES {
                        self.downtime.pop_front();
                    }
                }
            }
            RecordBody::ServiceStop { reason: why } => self.last_stop = Some((at, why.clone())),
            RecordBody::Checkpoint { .. } => {}
            RecordBody::JournalPruned { to_seq, .. } => {
                self.last_stop = None;
                self.downtime.retain(|(seq, _)| seq > to_seq);
                if self.journal_start.is_some_and(|start| start.seq <= *to_seq) {
                    self.journal_start = None;
                }
            }
            _ => self.last_stop = None,
        }
        self.last_utc_ms = Some(at);
    }

    /// Sets the first record the journal holds, when something other than a
    /// record taken in tells it (the core after retention removed records
    /// during the run). Downtimes that ended before it are forgotten.
    pub fn set_journal_start(&mut self, start: JournalStart) {
        self.journal_start = Some(start);
        self.downtime.retain(|(seq, _)| *seq >= start.seq);
    }

    /// The first record the journal holds, as far as the history knows:
    /// `None` before the first record, and after retention removed the
    /// one it knew until the core sets the new one.
    pub fn journal_start(&self) -> Option<JournalStart> {
        self.journal_start
    }

    /// The downtimes that overlap `[from_utc_ms, to_utc_ms)`, oldest first.
    pub fn downtime_within(&self, from_utc_ms: i64, to_utc_ms: i64) -> Vec<ServiceDowntime> {
        self.downtime
            .iter()
            .filter(|(_, downtime)| downtime.to_utc_ms > from_utc_ms && downtime.from_utc_ms < to_utc_ms)
            .map(|(_, downtime)| downtime.clone())
            .collect()
    }

    /// Number of downtimes remembered (at most [`MAX_DOWNTIMES`]).
    pub fn downtime_count(&self) -> usize {
        self.downtime.len()
    }

    fn remember(&mut self, process: ProcessKey, session: u32) {
        if self.directory.insert(process, session).is_none() {
            self.directory_order.push_back(process);
        }
        while self.directory.len() > MAX_DIRECTORY {
            let Some(oldest) = self.directory_order.pop_front() else { break };
            self.directory.remove(&oldest);
        }
    }

    fn session_record(&mut self, session: u32, record: &JournalRecord) {
        self.clock = self.clock.saturating_add(1);
        if !self.sessions.contains_key(&session)
            && self.sessions.len() >= MAX_SESSION_SCOPES
            && let Some(victim) = self.sessions.iter().min_by_key(|(_, history)| history.used).map(|(id, _)| *id)
        {
            self.sessions.remove(&victim);
        }
        let history = self.sessions.entry(session).or_insert_with(|| SessionHistory {
            activity: ActivityIndex::new(),
            apps: BTreeSet::new(),
            used: 0,
        });
        history.used = self.clock;
        history.activity.apply_record(record);
        if let RecordBody::Observation { app: Some(app), .. } = &record.body
            && history.apps.len() < MAX_APPS_PER_SESSION
        {
            history.apps.insert(app.key.clone());
        }
    }

    fn push_ring(&mut self, record: &JournalRecord, scope: Scope) {
        let encoded_len = encoded_len(record);
        self.ring.push_back(RingEntry { record: record.clone(), scope, encoded_len });
        self.ring_bytes = self.ring_bytes.saturating_add(encoded_len);
        while self.ring.len() > EVENT_RING_RECORDS || (self.ring_bytes > EVENT_RING_BYTES && self.ring.len() > 1) {
            let Some(old) = self.ring.pop_front() else { break };
            self.ring_bytes = self.ring_bytes.saturating_sub(old.encoded_len);
            self.complete = false;
        }
    }

    /// The replay started after the beginning of the journal (pruned), or
    /// could not read all of it: the ring cannot answer for older records.
    pub fn mark_incomplete(&mut self) {
        self.complete = false;
    }

    /// The ring, oldest first.
    pub fn ring(&self) -> &VecDeque<RingEntry> {
        &self.ring
    }

    /// Whether the ring holds every record since the start of the journal.
    pub fn ring_is_complete(&self) -> bool {
        self.complete
    }

    /// The history of one session, if it has one.
    pub fn session(&self, session: u32) -> Option<&SessionHistory> {
        self.sessions.get(&session)
    }

    /// Instances in the directory.
    pub fn directory_len(&self) -> usize {
        self.directory.len()
    }

    /// Sessions with their own history.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Encoded size of the ring.
    pub fn ring_bytes(&self) -> usize {
        self.ring_bytes
    }
}

/// A sink that only counts bytes.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Length of the compact JSON of a record (as a reply carries it). A record
/// that cannot be encoded (not reachable with the model types) counts as the
/// largest record the journal stores, so that budgets stay conservative.
pub fn encoded_len(record: &JournalRecord) -> usize {
    let mut count = ByteCount(0);
    match serde_json::to_writer(&mut count, record) {
        Ok(()) => count.0,
        Err(_) => r13_journal::store::MAX_RECORD_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{
        BootId, Evidence, GENESIS_HASH, JOURNAL_SCHEMA, Observation, SessionState, SourceId, SourceState, Timestamp,
    };

    const T: i64 = 1_796_515_200_000;

    fn record(seq: u64, kind: ObservationKind) -> JournalRecord {
        let session = match &kind {
            ObservationKind::ProcessStarted { session, .. } | ObservationKind::ProcessSeen { session, .. } => {
                Some(*session)
            }
            _ => None,
        };
        record_in(seq, kind, session)
    }

    fn record_in(seq: u64, kind: ObservationKind, session: Option<u32>) -> JournalRecord {
        JournalRecord {
            schema: JOURNAL_SCHEMA,
            seq,
            boot: BootId("b".to_string()),
            generation: 1,
            at: Timestamp::new(T + seq as i64, seq),
            policy_version: 1,
            body: RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(T, 0),
                    source: SourceId::KernelProcess,
                    evidence: Evidence::Observed,
                    kind,
                },
                app: None,
                session,
                verdict: None,
                risk: None,
            },
            prev: GENESIS_HASH.to_string(),
            hash: GENESIS_HASH.to_string(),
        }
    }

    fn started(pid: u32, session: u32) -> ObservationKind {
        ObservationKind::ProcessStarted {
            process: ProcessKey::new(pid, 9),
            parent: None,
            creator: None,
            image: "x".to_string(),
            session,
        }
    }

    fn read(pid: u32) -> ObservationKind {
        ObservationKind::ClipboardRead { caller: ProcessKey::new(pid, 9), owner: None, sequence: 1, calls: 1 }
    }

    #[test]
    fn scopes_follow_the_table() {
        let mut history = History::new();
        assert_eq!(history.on_record(&record(1, started(5, 2))), Scope::Session(2));
        assert_eq!(history.on_record(&record_in(2, read(5), Some(2))), Scope::Session(2));
        assert_eq!(history.on_record(&record(3, read(6))), Scope::Restricted, "no session stored");
        let weak = ObservationKind::KeyStatePolling {
            process: ProcessKey::weak(5),
            background_calls: 1,
            ms_since_last_key: Some(1),
        };
        assert_eq!(history.on_record(&record(4, weak)), Scope::Restricted, "weak key");
        let health = ObservationKind::SourceStateChanged {
            source: SourceId::Wfp,
            from: SourceState::Working,
            to: SourceState::Stale,
            reason: "selftest.overdue".to_string(),
        };
        assert_eq!(history.on_record(&record(5, health)), Scope::System);
        let session = ObservationKind::SessionChanged {
            session: 3,
            state: SessionState::Active,
            remote: true,
            client_address: None,
            seen_at_start: false,
            user_changed: false,
            client_name_changed: false,
        };
        assert_eq!(history.on_record(&record(6, session)), Scope::Session(3));
    }

    #[test]
    fn records_without_a_process_since_model_v4_are_system_scoped() {
        let scan = ObservationKind::PortScan {
            remote_address: "203.0.113.7".to_string(),
            scope: r13_model::NetScope::Internet,
            protocols: vec![6],
            local_ports: vec![22],
            port_sweep: None,
            scanner: Some(r13_model::ScannerFinding { failed: 4, succeeded: 0, span_ms: 10 }),
        };
        let summary = ObservationKind::InboundSummary {
            from_utc_ms: T,
            to_utc_ms: T + r13_model::INBOUND_SUMMARY_MS,
            drops: 1,
            remotes: 1,
            lan_drops: 0,
            internet_drops: 1,
            scan_prevention_drops: 0,
            firewall_drops: 1,
            suppressed_alerts: 0,
            reply_shaped_drops: 0,
        };
        let mut history = History::new();
        assert_eq!(history.on_record(&record(1, scan)), Scope::System);
        assert_eq!(history.on_record(&record(2, summary)), Scope::System);
        let mut setting = record(3, read(5));
        setting.body = RecordBody::SystemSettingChanged {
            setting: r13_model::SETTING_WFP_NET_EVENT_KEYWORDS.to_string(),
            before: "0x00000000".to_string(),
            after: "0x00000020".to_string(),
            by: r13_model::Actor { sid: "S-1-5-21-1-2-3-500".to_string(), session: 1, elevated: true },
        };
        assert_eq!(history.on_record(&setting), Scope::System);
        assert!(Scope::System.visible_to(Viewer { session: 2, admin: false }));
    }

    #[test]
    fn the_stored_session_decides_not_the_directory() {
        // A record whose process the directory never saw (a pruned journal)
        // keeps the session stored with it; a known process without a
        // stored session stays restricted.
        let mut history = History::new();
        assert_eq!(history.on_record(&record_in(1, read(8), Some(4))), Scope::Session(4));
        assert_eq!(history.session_of(&ProcessKey::new(8, 9)), None, "the directory does not know it");
        history.on_record(&record(2, started(9, 1)));
        assert_eq!(history.on_record(&record_in(3, read(9), None)), Scope::Restricted);
        assert_eq!(History::scope_of(&record_in(4, read(9), Some(1))), Scope::Session(1));
    }

    #[test]
    fn visibility() {
        let user = Viewer { session: 1, admin: false };
        let admin = Viewer { session: 7, admin: true };
        assert!(Scope::System.visible_to(user));
        assert!(Scope::Session(1).visible_to(user));
        assert!(!Scope::Session(2).visible_to(user));
        assert!(!Scope::Restricted.visible_to(user));
        assert!(Scope::Restricted.visible_to(admin));
        assert!(Scope::Session(2).visible_to(admin));
    }

    #[test]
    fn the_directory_forgets_its_oldest_entry_at_the_cap() {
        let mut history = History::new();
        for pid in 0..=MAX_DIRECTORY as u32 {
            history.remember(ProcessKey::new(pid, 9), 1);
        }
        assert_eq!(history.directory_len(), MAX_DIRECTORY);
        assert_eq!(history.session_of(&ProcessKey::new(0, 9)), None);
        assert_eq!(history.session_of(&ProcessKey::new(1, 9)), Some(1));
    }

    #[test]
    fn the_ring_keeps_the_newest_records() {
        let mut history = History::new();
        for seq in 1..=(EVENT_RING_RECORDS as u64 + 3) {
            history.on_record(&record(seq, read(1)));
        }
        assert_eq!(history.ring().len(), EVENT_RING_RECORDS);
        assert_eq!(history.ring().front().map(|e| e.record.seq), Some(4));
        assert!(!history.ring_is_complete());
        let total: usize = history.ring().iter().map(|e| e.encoded_len).sum();
        assert_eq!(total, history.ring_bytes());
    }

    #[test]
    fn the_ring_is_bounded_by_bytes() {
        let mut history = History::new();
        let big = "x".repeat(EVENT_RING_BYTES / 3);
        for seq in 1..=4u64 {
            let mut r = record(seq, read(1));
            if let RecordBody::Observation { observation, .. } = &mut r.body {
                observation.kind = ObservationKind::ProcessSeen {
                    process: ProcessKey::new(seq as u32, 9),
                    parent: None,
                    image: big.clone(),
                    session: 1,
                };
            }
            history.on_record(&r);
        }
        assert!(history.ring_bytes() <= EVENT_RING_BYTES);
        assert_eq!(history.ring().len(), 2);
    }

    #[test]
    fn session_histories_are_bounded() {
        let mut history = History::new();
        for session in 0..=MAX_SESSION_SCOPES as u32 {
            history.on_record(&record(u64::from(session) + 1, started(session, session)));
        }
        assert_eq!(history.session_count(), MAX_SESSION_SCOPES);
        assert!(history.session(0).is_none(), "the least recently updated session was forgotten");
        assert!(history.session(MAX_SESSION_SCOPES as u32).is_some());
    }

    fn body_record(seq: u64, at: i64, body: RecordBody) -> JournalRecord {
        JournalRecord { at: Timestamp::new(at, seq), body, ..record(seq, read(1)) }
    }

    fn start(seq: u64, at: i64, clean: bool, gap: Option<i64>) -> JournalRecord {
        let body = RecordBody::ServiceStart {
            version: "0.1.0".to_string(),
            previous_run_closed_cleanly: clean,
            gap_from_utc_ms: gap,
            reason: (!clean).then(|| reason::SERVICE_UNCLEAN_STOP.to_string()),
        };
        body_record(seq, at, body)
    }

    fn stop(seq: u64, at: i64, why: &str) -> JournalRecord {
        body_record(seq, at, RecordBody::ServiceStop { reason: why.to_string() })
    }

    fn checkpoint(seq: u64, at: i64) -> JournalRecord {
        body_record(seq, at, RecordBody::Checkpoint { records: seq - 1, head: GENESIS_HASH.to_string() })
    }

    #[test]
    fn runs_give_the_journal_start_and_how_each_downtime_began() {
        let mut history = History::new();
        assert_eq!(history.journal_start(), None);
        history.on_record(&start(1, T, true, None));
        assert_eq!(history.journal_start(), Some(JournalStart { seq: 1, utc_ms: T }));
        assert_eq!(history.downtime_count(), 0, "the first start follows nothing");
        // A clean stop by the service control manager, a checkpoint, a start.
        history.on_record(&stop(2, T + 100, reason::SERVICE_STOP_SCM));
        history.on_record(&checkpoint(3, T + 101));
        history.on_record(&start(4, T + 500, true, None));
        // An unclean end: the last record is a reading at T + 600.
        history.on_record(&body_record(5, T + 600, record(5, read(1)).body));
        history.on_record(&start(6, T + 900, false, Some(T + 600)));
        // A fatal stop is a stop record, but not a deliberate one.
        history.on_record(&stop(7, T + 1_000, reason::SERVICE_STOP_FATAL));
        history.on_record(&start(8, T + 1_200, true, None));
        let all = history.downtime_within(i64::MIN, i64::MAX);
        let expected = [
            (T + 100, T + 500, true, Some(reason::SERVICE_STOP_SCM)),
            (T + 600, T + 900, false, Some(reason::SERVICE_UNCLEAN_STOP)),
            (T + 1_000, T + 1_200, false, Some(reason::SERVICE_STOP_FATAL)),
        ];
        let got: Vec<_> = all.iter().map(|d| (d.from_utc_ms, d.to_utc_ms, d.clean, d.reason.as_deref())).collect();
        assert_eq!(got, expected);
        // Only the overlapping ones are listed.
        let within: Vec<i64> = history.downtime_within(T + 500, T + 1_000).iter().map(|d| d.from_utc_ms).collect();
        assert_eq!(within, [T + 600]);
        // A stop followed by another record is no longer how the run ended.
        history.on_record(&stop(9, T + 1_300, reason::SERVICE_STOP_REQUESTED));
        history.on_record(&body_record(10, T + 1_350, record(10, read(1)).body));
        history.on_record(&start(11, T + 1_400, false, Some(T + 1_350)));
        assert_eq!(history.downtime_within(T + 1_300, T + 1_500)[0].from_utc_ms, T + 1_350);
        assert!(!history.downtime_within(T + 1_300, T + 1_500)[0].clean);
    }

    #[test]
    fn retention_forgets_the_downtimes_it_removed_and_the_cap_holds() {
        let mut history = History::new();
        let mut seq = 0;
        for run in 0..(MAX_DOWNTIMES as i64 + 3) {
            seq += 1;
            history.on_record(&start(seq, T + run * 10, true, None));
            seq += 1;
            history.on_record(&stop(seq, T + run * 10 + 5, reason::SERVICE_STOP_REQUESTED));
        }
        assert_eq!(history.downtime_count(), MAX_DOWNTIMES, "the oldest are forgotten");
        let pruned = RecordBody::JournalPruned {
            from_seq: 1,
            to_seq: 40,
            segments: 1,
            bytes: 1,
            first_kept_seq: Some(41),
            first_kept_hash: None,
        };
        history.on_record(&body_record(seq + 1, T + 100_000, pruned));
        assert_eq!(history.journal_start(), None, "the start it knew was removed");
        history.on_record(&stop(seq + 2, T + 100_001, reason::SERVICE_STOP_REQUESTED));
        assert_eq!(history.journal_start(), None, "a later record is never taken for the start");
        assert!(history.downtime_within(i64::MIN, i64::MAX).iter().all(|d| d.to_utc_ms > T + 190));
        history.set_journal_start(JournalStart { seq: 41, utc_ms: T + 200 });
        assert_eq!(history.journal_start(), Some(JournalStart { seq: 41, utc_ms: T + 200 }));
        history.set_journal_start(JournalStart { seq: 101, utc_ms: T + 500 });
        assert!(history.downtime_within(i64::MIN, i64::MAX).iter().all(|d| d.to_utc_ms >= T + 500));
    }

    #[test]
    fn a_net_block_change_belongs_to_its_session() {
        let body = |session| RecordBody::NetBlockChanged {
            app: AppKey::from_path(r"C:\x.exe"),
            sha256: None,
            blocked: true,
            reason: r13_model::VerdictReason::ContentChanged,
            rule: r13_model::RuleId(1),
            session,
        };
        assert_eq!(History::scope_of(&body_record(1, T, body(Some(3)))), Scope::Session(3));
        assert_eq!(History::scope_of(&body_record(1, T, body(None))), Scope::Restricted);
    }
}
