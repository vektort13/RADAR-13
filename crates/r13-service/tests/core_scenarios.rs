//! Scenario tests of the service core with a fake clock, an in-memory
//! journal and deterministic randomness.
//!
//! Every effect of every input goes through [`Lab::absorb`], which checks the
//! protocol invariants on all of them: every frame fits `MAX_FRAME_BYTES`,
//! `beat` is strictly increasing per connection (`Welcome` and `Status`
//! included), the generation is in range, nothing is sent to a disconnected
//! client, and every block list is sorted and unique.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use r13_etw::ClipboardCall;
use r13_journal::{Anchor, ChainPoint, Page, PageLimit, PruneReport, RecordParts, seal, verify_link};
use r13_model::wire::MAX_SAFE_JSON_INT;
use r13_model::{
    Actor, AppIdentity, AppKey, BootId, Capability, ClientMessage, ClipboardWriteClass, CoverageSpan, Decision,
    DecisionCommand, Enforcement, EventFilter, Evidence, GENESIS_HASH, Heartbeat, IpcErrorCode, JournalRecord,
    MAX_ACTIVITY_BUCKETS, MAX_FRAME_BYTES, MAX_RULES_PER_REPLY, Mode, NetDirection, NetScope, Observation,
    ObservationKind, Offer, PROTOCOL_VERSION, PathClass, PolicyChange, ProcessKey, Prompt, PromptClosedReason,
    PromptTiming, RecordBody, RiskLevel, Rule, RuleId, RuleScope, ServerMessage, SessionInfo, SessionState,
    SignatureState, Signer, SourceId, SourceState, SubjectMatch, Term, Timestamp, WithheldOffer, reason,
    unix_ms_to_filetime,
};
use r13_policy::{PolicySnapshot, PolicyStore};
use r13_service::core::{
    Appended, BitProvenance, CHECKPOINT_INTERVAL_MS, ClientId, ControlId, Core, DisconnectReason, EVENT_RING_RECORDS,
    Effect, FLOOD_BURST, FLOOD_QUIET_MS, HELLO_TIMEOUT_MS, History, IDENTITY_RETRY_MS, IDENTITY_WAIT_MS,
    INTERNET_SCANS_PER_HOUR, IdentityQuery, InboundDrop, InboundFilter, Input, JournalState, LAN_SCANS_PER_HOUR,
    MAX_AWAITING_PROCESS, MAX_BACKLOG_BYTES, MAX_BACKLOG_FRAMES, MAX_CHALLENGE_BYTES, MAX_CLIENTS, MAX_CLOSED_MINUTES,
    MAX_JOURNAL_BYTES, MAX_LIST_REPLY_BYTES, NetBlock, PORT_SCAN_BIT, PROCESS_RECORD_BURST, PROMPT_TTL_MS,
    PRUNE_EVERY_RECORDS, PRUNE_INTERVAL_MS, PolicyOrigin, RandomSource, RecordSink, RecordSource, Resolution,
    START_GAP_IGNORE_MS, SUMMARY_GRACE_MS, SaveOutcome, ScanEventsAction, ScanEventsOutcome, ScanEventsReply, Scope,
    SelfTestReport, SensorSignal, SettingApplied, SettingError, SettingFacts, SettingPlan, SettingRequest, StartConfig,
    StartError, StopReason, StoreError, TEMPORARY_ALLOW_MS, WriteOutcome, after_offers, before_offers, draw_generation,
    own_component_images, rebuild,
};
use r13_winsec::TokenInfo;
use r13_winsec::token::{INTEGRITY_HIGH, INTEGRITY_LOW, INTEGRITY_MEDIUM};

const T0: i64 = 1_796_515_200_000;
const MS: u64 = 1_000_000;
const BOOT: &str = "01dd7d7682335cc0";
/// A medium-integrity client in session 1.
const C1: ClientId = ClientId(1);
/// A medium-integrity client in session 2.
const C2: ClientId = ClientId(2);
/// The image the scenarios' service runs from: its directory holds RADAR-13's
/// own components.
const OWN_SERVICE_IMAGE: &str = r"C:\Program Files\RADAR-13\radar13-service.exe";
/// Every sensor except the journal.
const SENSORS: [SourceId; 5] =
    [SourceId::Win32kClipboard, SourceId::Win32kKeyboard, SourceId::KernelProcess, SourceId::Wts, SourceId::Wfp];

fn boot() -> BootId {
    BootId(BOOT.to_string())
}

#[test]
fn os_inspections_reject_stale_and_future_results_independently_of_heartbeat() {
    use r13_model::{SecurityCheck, SecurityCheckState, SecurityStatus};
    let mut lab = Lab::standard(Mode::Ask);
    let status = |at, state| SecurityStatus {
        updated_utc_ms: at,
        checks: vec![SecurityCheck { id: "firewall".into(), state, value: None, reason: None }],
    };
    lab.input(Input::SecurityStatus { status: status(T0, SecurityCheckState::Enabled) });
    lab.advance(1000);
    lab.input(Input::SecurityStatus { status: status(T0 - 1, SecurityCheckState::Disabled) });
    lab.input(Input::SecurityStatus { status: status(T0 + 60_000, SecurityCheckState::Disabled) });
    let fx = lab.send(C1, &ClientMessage::GetStatus { request: 1, challenge: "inspect".into() });
    let hb = last_heartbeat(&fx, C1);
    assert_eq!(hb.os_security.updated_utc_ms, T0);
    assert_eq!(hb.os_security.checks[0].state, SecurityCheckState::Enabled);
    lab.input(Input::SecurityStatus { status: status(T0 + 1000, SecurityCheckState::Disabled) });
    let fx = lab.send(C1, &ClientMessage::GetStatus { request: 2, challenge: "updated".into() });
    assert_eq!(last_heartbeat(&fx, C1).os_security.checks[0].state, SecurityCheckState::Disabled);
}

#[test]
fn completed_security_polls_prove_life_and_partial_reasons_can_recover() {
    let mut lab = Lab::standard(Mode::Ask);
    let source = SourceId::ProcessAccess;
    lab.sensor(source, SensorSignal::Subscribed);
    lab.sensor(source, SensorSignal::Partial { reason: "security.sampled".into() });
    lab.sensor(source, SensorSignal::Alive);
    let inspect = |lab: &mut Lab| {
        let fx = lab.send(C1, &ClientMessage::GetStatus { request: 1, challenge: "source".into() });
        last_heartbeat(&fx, C1).sources.into_iter().find(|row| row.source == source).unwrap()
    };
    let sampled = inspect(&mut lab);
    assert_eq!((sampled.state, sampled.reason.as_str()), (SourceState::Partial, "security.sampled"));
    assert_eq!(sampled.last_selftest_utc_ms, Some(T0));
    let before = lab.records().len();
    lab.sensor(source, SensorSignal::Partial { reason: "security.sampled".into() });
    assert_eq!(lab.records().len(), before, "an unchanged limitation produces no health churn");
    lab.sensor(source, SensorSignal::Partial { reason: "security.query_failed".into() });
    assert_eq!(inspect(&mut lab).reason, "security.query_failed");
    lab.sensor(source, SensorSignal::Partial { reason: String::new() });
    assert_eq!(inspect(&mut lab).state, SourceState::Working);
    lab.advance(200_000);
    lab.tick();
    assert_eq!(inspect(&mut lab).state, SourceState::Stale);
}

#[test]
fn a_failed_security_append_does_not_consume_the_first_incident_notification() {
    use r13_model::{SecurityEvent, SecurityEventKind, SecurityFlag, SecurityOrigin};
    let mut lab = Lab::standard(Mode::Ask);
    let mut event =
        SecurityEvent::new(SecurityEventKind::ProtectionChanged, "defender_realtime", SecurityOrigin::RegistrySnapshot);
    event.flags.push(SecurityFlag::Disabled);
    lab.journal.lock().fail_appends = true;
    lab.observe(SourceId::OsProtection, ObservationKind::Security { event: event.clone() });
    lab.journal.lock().fail_appends = false;
    lab.advance(1_000);
    lab.tick();
    lab.observe(SourceId::OsProtection, ObservationKind::Security { event: event.clone() });
    lab.advance(1_000);
    lab.observe(SourceId::OsProtection, ObservationKind::Security { event });
    let findings: Vec<_> = lab
        .records()
        .into_iter()
        .filter_map(|record| match record.body {
            RecordBody::Observation {
                observation: Observation { kind: ObservationKind::Security { event }, .. },
                risk,
                ..
            } => Some((event, risk)),
            _ => None,
        })
        .collect();
    assert_eq!(findings.len(), 2);
    assert!(findings[0].0.notify);
    assert!(!findings[1].0.notify);
    assert_eq!(findings[1].0.incident_count, 2);
    assert_eq!(findings[0].0.incident_id, findings[1].0.incident_id);
    assert_eq!(findings[0].1.as_ref().unwrap().level, RiskLevel::Suspicious);
}

fn filetime(utc_ms: i64) -> u64 {
    unix_ms_to_filetime(utc_ms)
}

fn pkey(pid: u32, created_utc_ms: i64) -> ProcessKey {
    ProcessKey::new(pid, filetime(created_utc_ms))
}

fn sid(session: u32) -> String {
    format!("S-1-5-21-1-2-3-{}", 1000 + session)
}

fn token(session: u32, elevated: bool, integrity_rid: u32, is_app_container: bool) -> TokenInfo {
    TokenInfo {
        user_sid: sid(session),
        logon_sid: None,
        session,
        elevated,
        integrity_rid,
        is_system: false,
        is_app_container,
    }
}

// ---------------------------------------------------------------------------
// Fakes

#[derive(Debug, Default)]
struct Store {
    records: Vec<JournalRecord>,
    generation: u64,
    fail_appends: bool,
    fail_pages: bool,
    /// Retention of the fake: 0 = the store does not prune. Otherwise every
    /// record counts as this many bytes, and records `1..=n`, `n+1..=2n`, ...
    /// form segments of `segment_records` records.
    virtual_record_bytes: u64,
    segment_records: u64,
    prune_calls: u64,
    /// Retention of the fake stops with an error after removing this many
    /// segments (as a real one does when a segment cannot be deleted).
    prune_stops_after: Option<usize>,
}

/// The in-memory journal: sink and source over the same records.
#[derive(Clone, Debug, Default)]
struct Journal(Arc<Mutex<Store>>);

impl Journal {
    fn lock(&self) -> MutexGuard<'_, Store> {
        self.0.lock().expect("journal lock")
    }

    fn records(&self) -> Vec<JournalRecord> {
        self.lock().records.clone()
    }

    fn state(&self) -> JournalState {
        let store = self.lock();
        match store.records.last() {
            None => JournalState {
                head_seq: 0,
                head_hash: GENESIS_HASH.to_string(),
                last_utc_ms: None,
                previous_run_closed_cleanly: true,
                integrity_problem: None,
            },
            Some(last) => JournalState {
                head_seq: last.seq,
                head_hash: last.hash.clone(),
                last_utc_ms: Some(last.at.utc_ms),
                previous_run_closed_cleanly: matches!(last.body, RecordBody::ServiceStop { .. }),
                integrity_problem: None,
            },
        }
    }
}

impl RecordSink for Journal {
    fn append(&mut self, body: RecordBody, at: Timestamp, policy_version: u64) -> Result<Appended, StoreError> {
        let mut store = self.lock();
        if store.fail_appends {
            return Err(StoreError { code: reason::JOURNAL_IO.to_string() });
        }
        let parts = RecordParts { boot: boot(), generation: store.generation, at, policy_version, body };
        let record = seal(store.records.last(), parts)
            .map_err(|error| StoreError { code: r13_journal::JournalError::from(error).code().to_string() })?;
        store.records.push(record.clone());
        Ok(Appended { record, checkpoint: None })
    }

    fn checkpoint(&mut self, at: Timestamp, policy_version: u64) -> Result<Option<JournalRecord>, StoreError> {
        let (records, head) = {
            let store = self.lock();
            let head = store.records.last().map_or_else(|| GENESIS_HASH.to_string(), |r| r.hash.clone());
            (store.records.len() as u64, head)
        };
        self.append(RecordBody::Checkpoint { records, head }, at, policy_version).map(|a| Some(a.record))
    }

    /// The rule of `r13_journal::JournalWriter::prune` over the virtual
    /// segments: whole segments, oldest first, while above `keep_bytes`,
    /// never the newest and never the one holding the newest checkpoint.
    fn prune(&mut self, keep_bytes: u64) -> Result<Option<PruneReport>, StoreError> {
        let mut store = self.lock();
        store.prune_calls += 1;
        if store.virtual_record_bytes == 0 {
            return Ok(None);
        }
        let (per, bytes) = (store.segment_records.max(1), store.virtual_record_bytes);
        let segment = |seq: u64| (seq - 1) / per;
        let anchor = |r: &JournalRecord| Anchor { seq: r.seq, hash: r.hash.clone(), utc_ms: r.at.utc_ms };
        let protected =
            store.records.iter().rev().find(|r| matches!(r.body, RecordBody::Checkpoint { .. })).map(|r| r.seq);
        let mut report = PruneReport {
            deleted_segments: 0,
            deleted_bytes: 0,
            remaining_segments: 0,
            remaining_bytes: 0,
            anchor: None,
            removed_seqs: None,
            first_kept: None,
            stopped_by: None,
        };
        while let (Some(first), Some(last)) = (store.records.first(), store.records.last()) {
            if store.prune_stops_after.is_some_and(|after| report.deleted_segments >= after) {
                report.stopped_by = Some("delete segment: access denied".to_string());
                break;
            }
            let oldest = segment(first.seq);
            let total = store.records.len() as u64 * bytes;
            if total <= keep_bytes || oldest == segment(last.seq) || protected.is_some_and(|seq| segment(seq) <= oldest)
            {
                break;
            }
            let count = store.records.iter().take_while(|r| segment(r.seq) == oldest).count();
            let removed: Vec<JournalRecord> = store.records.drain(..count).collect();
            let (Some(head), Some(tail)) = (removed.first(), removed.last()) else { break };
            report.removed_seqs = Some((report.removed_seqs.map_or(head.seq, |(from, _)| from), tail.seq));
            report.anchor = Some(anchor(tail));
            report.deleted_segments += 1;
            report.deleted_bytes += count as u64 * bytes;
        }
        report.first_kept = report.removed_seqs.and_then(|_| store.records.first().map(anchor));
        report.remaining_bytes = store.records.len() as u64 * bytes;
        report.remaining_segments = match (store.records.first(), store.records.last()) {
            (Some(first), Some(last)) => usize::try_from(segment(last.seq) - segment(first.seq) + 1).unwrap_or(0),
            _ => 0,
        };
        Ok(Some(report))
    }
}

impl RecordSource for Journal {
    fn page(
        &mut self,
        before_seq: Option<u64>,
        limit: PageLimit,
        predicate: &mut dyn FnMut(&JournalRecord) -> bool,
    ) -> Result<Page, StoreError> {
        let store = self.lock();
        if store.fail_pages {
            return Err(StoreError { code: reason::JOURNAL_IO.to_string() });
        }
        let max = limit.records.min(4096);
        let mut page = Page { records: Vec::new(), more: false, skipped_lines: 0, encoded_bytes: 0 };
        if max == 0 {
            page.more = !store.records.is_empty();
            return Ok(page);
        }
        let allowance = limit.encoded_bytes.saturating_add(1);
        let mut cost = 0usize;
        for record in store.records.iter().rev() {
            if before_seq.is_some_and(|before| record.seq >= before) || !predicate(record) {
                continue;
            }
            let next = serde_json::to_string(record).expect("encodes").len() + 1;
            if page.records.len() >= max || (!page.records.is_empty() && cost + next > allowance) {
                page.more = true;
                break;
            }
            cost += next;
            page.records.push(record.clone());
        }
        page.encoded_bytes = cost.saturating_sub(1);
        Ok(page)
    }

    fn replay(&mut self, visit: &mut dyn FnMut(&JournalRecord)) -> Result<(), StoreError> {
        for record in &self.records() {
            visit(record);
        }
        Ok(())
    }
}

/// Deterministic randomness (a linear congruential generator).
struct Rng(u64);

impl RandomSource for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            *byte = (self.0 >> 56) as u8;
        }
    }
}

/// A broken randomness source.
struct Zeros;

impl RandomSource for Zeros {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(0);
    }
}

// ---------------------------------------------------------------------------
// Programs

#[derive(Clone, Debug)]
struct Program {
    key: ProcessKey,
    image: String,
    app: AppIdentity,
    session: u32,
    visible: Option<bool>,
}

impl Program {
    fn resolution(&self) -> Resolution {
        Resolution {
            process: Some(self.key),
            app: self.app.clone(),
            session: Some(self.session),
            user_sid: Some(sid(self.session)),
            visible_window: self.visible,
            service: None,
            file_age_days: Some(400),
        }
    }

    fn in_session(mut self, pid: u32, session: u32) -> Self {
        self.key = pkey(pid, T0 - 50_000);
        self.session = session;
        self
    }
}

fn identity(path: &str, class: PathClass, signer: Option<&str>, seed: u8) -> AppIdentity {
    let mut app = AppIdentity::from_path_only(path, class);
    app.sha256 = Some(format!("{seed:02x}").repeat(32));
    app.set_checked_signer(signer.map(|subject| Signer { subject: subject.to_string(), trusted: true }));
    app
}

fn program(pid: u32, image: &str, app: AppIdentity, visible: bool) -> Program {
    Program { key: pkey(pid, T0 - 60_000), image: image.to_string(), app, session: 1, visible: Some(visible) }
}

fn editor() -> Program {
    let app = identity(r"C:\Program Files\Editor\editor.exe", PathClass::ProgramFiles, Some("Example Corp"), 0x11);
    program(1001, r"\Device\HarddiskVolume3\Program Files\Editor\editor.exe", app, true)
}

fn browser() -> Program {
    let app = identity(r"C:\Program Files\Browser\browser.exe", PathClass::ProgramFiles, Some("Example Browser"), 0x22);
    program(1002, r"\Device\HarddiskVolume3\Program Files\Browser\browser.exe", app, true)
}

fn tool() -> Program {
    let app = identity(r"C:\Tools\sync.exe", PathClass::Other, None, 0x33);
    program(1003, r"\Device\HarddiskVolume3\Tools\sync.exe", app, true)
}

fn clipper() -> Program {
    let app = identity(r"C:\Users\u\AppData\Local\Temp\upd.exe", PathClass::Temp, None, 0x44);
    program(1004, r"\Device\HarddiskVolume3\Users\u\AppData\Local\Temp\upd.exe", app, false)
}

/// The block of `program` for every user.
fn machine_block(program: &Program) -> NetBlock {
    NetBlock { path: program.app.key.as_str().to_string(), user_sid: None }
}

/// The block of `program` for the account of session `session` only.
fn user_block(program: &Program, session: u32) -> NetBlock {
    NetBlock { path: program.app.key.as_str().to_string(), user_sid: Some(sid(session)) }
}

fn read(program: &Program, sequence: u32) -> ObservationKind {
    ObservationKind::ClipboardRead { caller: program.key, owner: None, sequence, calls: 1 }
}

fn blocked_drop(program: &Program) -> ObservationKind {
    ObservationKind::NetworkAttempt {
        process: None,
        image: Some(program.image.to_lowercase()),
        direction: Some(NetDirection::Outbound),
        protocol: Some(6),
        remote_address: Some("203.0.113.7".to_string()),
        remote_port: Some(443),
        local_port: Some(50_000),
        blocked: true,
        existing_connection: false,
    }
}

// ---------------------------------------------------------------------------
// The lab

struct Lab {
    core: Core,
    journal: Journal,
    now: Timestamp,
    persisted: Vec<PolicySnapshot>,
    blocked: Vec<Vec<NetBlock>>,
    resolves: Vec<IdentityQuery>,
    selftests: Vec<(SourceId, u64)>,
    setting_reads: Vec<SettingRequest>,
    setting_applies: Vec<(SettingRequest, SettingFacts, SettingPlan)>,
    control_replies: Vec<(ControlId, ScanEventsReply)>,
    beats: BTreeMap<ClientId, u64>,
    gone: BTreeSet<ClientId>,
    start_effects: Vec<Effect>,
    report: r13_service::core::StartReport,
}

fn config(journal: &Journal, mode: Mode, generation: u64) -> StartConfig {
    StartConfig {
        service_version: "0.1.0".to_string(),
        boot: boot(),
        generation,
        service_process: pkey(4000, T0 - 3_600_000),
        own_images: own_component_images(OWN_SERVICE_IMAGE),
        default_mode: mode,
        dev_mode: false,
        journal: journal.state(),
        selftest_sources: Vec::new(),
        selftest_interval_ms: 0,
    }
}

impl Lab {
    fn boot(journal: Journal, config: StartConfig, snapshot: Option<PolicySnapshot>, now: Timestamp) -> Self {
        journal.lock().generation = config.generation;
        let seed = config.generation;
        let started = Core::start(
            config,
            snapshot,
            Box::new(journal.clone()),
            Box::new(journal.clone()),
            Box::new(Rng(seed)),
            now,
        )
        .expect("the core starts");
        let mut lab = Lab {
            core: started.core,
            journal,
            now,
            persisted: Vec::new(),
            blocked: Vec::new(),
            resolves: Vec::new(),
            selftests: Vec::new(),
            setting_reads: Vec::new(),
            setting_applies: Vec::new(),
            control_replies: Vec::new(),
            beats: BTreeMap::new(),
            gone: BTreeSet::new(),
            start_effects: Vec::new(),
            report: started.report,
        };
        lab.absorb(&started.effects);
        lab.start_effects = started.effects;
        lab
    }

    fn new(mode: Mode) -> Self {
        let journal = Journal::default();
        let config = config(&journal, mode, 0x1234_5678);
        Self::boot(journal, config, None, Timestamp::new(T0, 1_000 * MS))
    }

    /// Every sensor working, client 1 in session 1 and client 2 in session 2.
    fn standard(mode: Mode) -> Self {
        let mut lab = Self::new(mode);
        lab.subscribe(&SENSORS);
        lab.client(C1, 1);
        lab.client(C2, 2);
        lab
    }

    fn absorb(&mut self, fx: &[Effect]) {
        for effect in fx {
            match effect {
                Effect::Send { client, message } => {
                    assert!(!self.gone.contains(client), "message to a disconnected client: {message:?}");
                    let bytes = serde_json::to_vec(message.as_ref()).expect("every message encodes");
                    assert!(bytes.len() <= MAX_FRAME_BYTES, "a frame of {} bytes", bytes.len());
                    if let Some(heartbeat) = heartbeat_of(message) {
                        assert!((1..=MAX_SAFE_JSON_INT).contains(&heartbeat.generation));
                        let last = self.beats.insert(*client, heartbeat.beat);
                        assert!(last.is_none_or(|last| heartbeat.beat > last), "beat must increase on a connection");
                    }
                }
                Effect::Disconnect { client, .. } => {
                    self.gone.insert(*client);
                }
                Effect::ResolveIdentity { query } => self.resolves.push(query.clone()),
                Effect::SetNetworkBlocked { targets } => {
                    let mut sorted = targets.clone();
                    sorted.sort();
                    sorted.dedup();
                    assert_eq!(&sorted, targets, "the block list is sorted and unique");
                    self.blocked.push(targets.clone());
                }
                Effect::PersistPolicy { snapshot, .. } => self.persisted.push(snapshot.as_ref().clone()),
                Effect::RunSelfTest { source, test } => self.selftests.push((*source, *test)),
                Effect::ReadSetting { request } => self.setting_reads.push(request.clone()),
                Effect::ApplySetting { request, facts, plan } => {
                    self.setting_applies.push((request.clone(), facts.clone(), *plan))
                }
                Effect::ReplyControl { control, reply } => {
                    self.control_replies.push((*control, reply.as_ref().clone()))
                }
                Effect::Stop => {}
            }
        }
    }

    fn input(&mut self, input: Input) -> Vec<Effect> {
        let fx = self.core.handle(input, self.now);
        self.absorb(&fx);
        fx
    }

    fn advance(&mut self, ms: i64) {
        assert!(ms >= 0);
        self.now = Timestamp::new(self.now.utc_ms + ms, self.now.mono_ns + ms.unsigned_abs() * MS);
    }

    fn tick(&mut self) -> Vec<Effect> {
        self.input(Input::Tick)
    }

    /// `seconds` ticks, one second apart.
    fn run(&mut self, seconds: u32) -> Vec<Effect> {
        let mut all = Vec::new();
        for _ in 0..seconds {
            self.advance(1000);
            all.extend(self.tick());
        }
        all
    }

    fn sensor(&mut self, source: SourceId, signal: SensorSignal) -> Vec<Effect> {
        self.input(Input::Sensor { source, signal })
    }

    fn subscribe(&mut self, sources: &[SourceId]) {
        for source in sources {
            self.sensor(*source, SensorSignal::Subscribed);
        }
    }

    fn observe(&mut self, source: SourceId, kind: ObservationKind) -> Vec<Effect> {
        let observation = Observation { at: self.now, source, evidence: Evidence::Observed, kind };
        self.sensor(source, SensorSignal::Observation(observation))
    }

    fn resolve(&mut self, query: IdentityQuery, resolution: Option<Resolution>) -> Vec<Effect> {
        self.input(Input::IdentityResolved { query, resolution })
    }

    /// Reports the start of `program` and answers the identity query.
    fn start_process(&mut self, program: &Program) -> Vec<Effect> {
        let mut fx = self.started(program);
        let query = IdentityQuery::Process(program.key);
        assert!(
            fx.iter().any(|e| matches!(e, Effect::ResolveIdentity { query: q } if *q == query)),
            "a new process is resolved"
        );
        fx.extend(self.resolve(query, Some(program.resolution())));
        fx
    }

    /// Reports the start of `program` only.
    fn started(&mut self, program: &Program) -> Vec<Effect> {
        self.observe(
            SourceId::KernelProcess,
            ObservationKind::ProcessStarted {
                process: program.key,
                parent: None,
                creator: None,
                image: program.image.clone(),
                session: program.session,
            },
        )
    }

    fn connect(&mut self, client: ClientId, token: TokenInfo) -> Vec<Effect> {
        self.input(Input::ClientConnected { client, token })
    }

    fn send(&mut self, client: ClientId, message: &ClientMessage) -> Vec<Effect> {
        let body = serde_json::to_vec(message).expect("encodes");
        self.input(Input::ClientMessage { client, body })
    }

    fn hello(&mut self, client: ClientId) -> Vec<Effect> {
        self.send(
            client,
            &ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: format!("hello-{}", client.0) },
        )
    }

    /// A medium-integrity, non-elevated client, greeted.
    fn client(&mut self, client: ClientId, session: u32) -> Vec<Effect> {
        self.connect(client, token(session, false, INTEGRITY_MEDIUM, false));
        self.hello(client)
    }

    /// An elevated administrator, greeted.
    fn admin(&mut self, client: ClientId, session: u32) -> Vec<Effect> {
        self.connect(client, token(session, true, INTEGRITY_HIGH, false));
        self.hello(client)
    }

    fn decide(&mut self, client: ClientId, prompt: &Prompt, offer: &Offer, policy_version: u64) -> Vec<Effect> {
        let command = DecisionCommand {
            seq: prompt.seq,
            nonce: prompt.nonce.clone(),
            policy_version,
            subject: prompt.subject.clone(),
            capability: offer.capability,
            decision: offer.decision,
            term: offer.term.clone(),
        };
        self.send(client, &ClientMessage::Decide { request: 77, command })
    }

    fn records(&self) -> Vec<JournalRecord> {
        self.journal.records()
    }

    fn version(&self) -> u64 {
        self.core.policy().version()
    }

    fn last_blocked(&self) -> Option<&Vec<NetBlock>> {
        self.blocked.last()
    }

    fn activity(&mut self, client: ClientId, from_utc_ms: i64, to_utc_ms: i64) -> (i64, Vec<CoverageSpan>, usize) {
        let fx = self.send(
            client,
            &ClientMessage::GetActivity { request: 5, from_utc_ms, to_utc_ms, bucket_ms: 60_000, category: None },
        );
        for message in messages(&fx, client) {
            if let ServerMessage::Activity { from_utc_ms, coverage, buckets, .. } = message {
                return (from_utc_ms, coverage, buckets.len());
            }
        }
        panic!("no activity reply: {fx:?}");
    }

    fn get_events(&mut self, client: ClientId, before_seq: Option<u64>, limit: u32) -> (Vec<JournalRecord>, bool) {
        let filter = EventFilter::default();
        let fx = self.send(client, &ClientMessage::GetEvents { request: 9, before_seq, limit, filter });
        for message in messages(&fx, client) {
            if let ServerMessage::Events { records, more, .. } = message {
                return (records, more);
            }
        }
        panic!("no events reply: {fx:?}");
    }
}

fn heartbeat_of(message: &ServerMessage) -> Option<&Heartbeat> {
    match message {
        ServerMessage::Welcome { heartbeat, .. }
        | ServerMessage::Status { heartbeat, .. }
        | ServerMessage::Heartbeat { heartbeat } => Some(heartbeat),
        _ => None,
    }
}

fn messages(fx: &[Effect], client: ClientId) -> Vec<ServerMessage> {
    fx.iter()
        .filter_map(|effect| match effect {
            Effect::Send { client: to, message } if *to == client => Some(message.as_ref().clone()),
            _ => None,
        })
        .collect()
}

fn prompts(fx: &[Effect], client: ClientId) -> Vec<Prompt> {
    messages(fx, client)
        .into_iter()
        .filter_map(|m| match m {
            ServerMessage::Prompt { prompt } => Some(prompt),
            _ => None,
        })
        .collect()
}

fn events(fx: &[Effect], client: ClientId) -> Vec<JournalRecord> {
    messages(fx, client)
        .into_iter()
        .filter_map(|m| match m {
            ServerMessage::Event { record } => Some(record),
            _ => None,
        })
        .collect()
}

fn closed(fx: &[Effect], client: ClientId) -> Vec<(u64, PromptClosedReason)> {
    messages(fx, client)
        .into_iter()
        .filter_map(|m| match m {
            ServerMessage::PromptClosed { seq, reason } => Some((seq, reason)),
            _ => None,
        })
        .collect()
}

/// The `DecisionResult` sent to `client`: the rule and the error code.
fn result(fx: &[Effect], client: ClientId) -> (Option<RuleId>, Option<IpcErrorCode>) {
    messages(fx, client)
        .into_iter()
        .find_map(|m| match m {
            ServerMessage::DecisionResult { rule, error, .. } => Some((rule, error.map(|e| e.code))),
            _ => None,
        })
        .expect("a decision result")
}

/// The code of the `Error` sent to `client`, if any.
fn error(fx: &[Effect], client: ClientId) -> Option<IpcErrorCode> {
    messages(fx, client).into_iter().find_map(|m| match m {
        ServerMessage::Error { error, .. } => Some(error.code),
        _ => None,
    })
}

fn kind_of(record: &JournalRecord) -> Option<&ObservationKind> {
    match &record.body {
        RecordBody::Observation { observation, .. } => Some(&observation.kind),
        _ => None,
    }
}

fn app_of(record: &JournalRecord) -> Option<&AppIdentity> {
    match &record.body {
        RecordBody::Observation { app, .. } => app.as_ref(),
        _ => None,
    }
}

fn verdict_of(record: &JournalRecord) -> Option<r13_model::Verdict> {
    match &record.body {
        RecordBody::Observation { verdict, .. } => verdict.clone(),
        _ => None,
    }
}

/// The `session` stored with an observation record.
fn session_of(record: &JournalRecord) -> Option<u32> {
    match &record.body {
        RecordBody::Observation { session, .. } => *session,
        _ => None,
    }
}

fn last_heartbeat(fx: &[Effect], client: ClientId) -> Heartbeat {
    messages(fx, client).iter().rev().find_map(|m| heartbeat_of(m).cloned()).expect("a heartbeat")
}

fn enforcement(heartbeat: &Heartbeat, capability: Capability) -> Enforcement {
    heartbeat.capabilities.iter().find(|c| c.capability == capability).map(|c| c.enforcement).expect("listed")
}

fn reads_of(records: &[JournalRecord], program: &Program) -> Vec<JournalRecord> {
    records
        .iter()
        .filter(|r| matches!(kind_of(r), Some(ObservationKind::ClipboardRead { caller, .. }) if *caller == program.key))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// Scenario 1

#[test]
fn s01_unknown_program_reading_the_clipboard_is_asked_once_in_its_own_session() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    let fx = lab.start_process(&editor);
    assert!(events(&fx, C1).iter().any(|r| matches!(kind_of(r), Some(ObservationKind::ProcessStarted { .. }))));
    assert!(events(&fx, C2).is_empty(), "session 2 sees nothing of session 1");

    // One paste: two requests, folded by the clipboard normaliser.
    let at = filetime(lab.now.utc_ms);
    for (offset, sequence) in [(0, 7), (10_000, 7)] {
        let call = ClipboardCall::Read { caller: editor.key, owner: None, sequence, at: at + offset };
        lab.sensor(SourceId::Win32kClipboard, SensorSignal::ClipboardCall(call));
    }
    let fx = lab.run(6);
    let reads = reads_of(&lab.records(), &editor);
    assert_eq!(reads.len(), 1, "one paste, one record");
    let record = &reads[0];
    assert!(matches!(kind_of(record), Some(ObservationKind::ClipboardRead { calls: 2, .. })));
    assert_eq!(app_of(record).map(|a| &a.key), Some(&editor.app.key));
    assert_eq!(session_of(record), Some(1), "the subject's session is stored with the record");
    let verdict = verdict_of(record).expect("a verdict");
    assert_eq!((verdict.decision, verdict.rule), (Decision::Ask, None));
    assert_eq!(verdict.enforcement, Enforcement::RestrictAfter);

    let shown = prompts(&fx, C1);
    assert_eq!(shown.len(), 1);
    assert!(prompts(&fx, C2).is_empty(), "the prompt goes to the program's session only");
    let prompt = &shown[0];
    assert_eq!(prompt.seq, record.seq);
    assert_eq!(
        (prompt.timing, prompt.capability, prompt.on_timeout),
        (PromptTiming::After, Capability::ClipRead, Decision::Ask)
    );
    assert_eq!(prompt.subject, SubjectMatch::pinned(editor.app.key.clone(), None));
    assert_eq!(prompt.offers, after_offers(Capability::ClipRead, Enforcement::PreventBefore, false, &boot()));
    assert!(prompt.withheld.is_empty(), "every choice is offered while the filtering platform works");
    assert_eq!(lab.resolves, vec![IdentityQuery::Process(editor.key)], "resolved once");

    let offer = prompt.offers[0].clone();
    assert_eq!((offer.decision, &offer.term), (Decision::Allow, &Term::UntilReboot { boot: boot() }));
    let version = lab.version();
    let persisted = lab.persisted.len();
    let fx = lab.decide(C1, prompt, &offer, prompt.policy_version);
    let (rule, code) = result(&fx, C1);
    assert_eq!(code, None);
    let rule = rule.expect("the new rule");
    assert_eq!(lab.version(), version + 1);
    assert_eq!(lab.persisted.len(), persisted + 1);
    assert_eq!(lab.persisted.last().map(|s| s.version), Some(version + 1));
    let added = lab
        .records()
        .into_iter()
        .rev()
        .find_map(|r| match r.body {
            RecordBody::Policy { change: PolicyChange::RuleAdded { rule } } => Some(rule),
            _ => None,
        })
        .expect("RuleAdded journaled");
    assert_eq!((added.id, added.origin_seq, added.capability), (rule, Some(record.seq), Capability::ClipRead));
    assert_eq!(added.created_by.session, 1);
    assert_eq!(lab.core.gauges().open_prompts, 0);

    // The next read is decided by the rule: journaled, not asked.
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 8));
    assert!(prompts(&fx, C1).is_empty(), "no second prompt");
    let last = lab.records().pop().expect("a record");
    let verdict = verdict_of(&last).expect("a verdict");
    assert_eq!((verdict.decision, verdict.rule), (Decision::Allow, Some(rule)));
    assert_eq!(lab.resolves.len(), 1, "the identity is not resolved again");
}

// ---------------------------------------------------------------------------
// Scenario 2

#[test]
fn s02_clipper_sequence_ends_in_a_suspicion_with_reasons_and_alternatives() {
    let mut lab = Lab::standard(Mode::Ask);
    let browser = browser();
    let clipper = clipper();
    lab.start_process(&browser);
    lab.start_process(&clipper);

    let write = ObservationKind::ClipboardWrite {
        writer: browser.key,
        class: ClipboardWriteClass::Write,
        calls: 3,
        rewrite: None,
    };
    let fx = lab.observe(SourceId::Win32kClipboard, write);
    assert!(prompts(&fx, C1).is_empty(), "an ordinary copy asks nothing");
    lab.advance(100);
    let read = ObservationKind::ClipboardRead { caller: clipper.key, owner: Some(browser.key), sequence: 11, calls: 1 };
    lab.observe(SourceId::Win32kClipboard, read);
    lab.advance(100);
    let rewrite = ObservationKind::ClipboardWrite {
        writer: clipper.key,
        class: ClipboardWriteClass::SuspectedRewrite,
        calls: 1,
        rewrite: None,
    };
    let fx = lab.observe(SourceId::Win32kClipboard, rewrite);

    let record = lab.records().pop().expect("the rewrite is journaled");
    let RecordBody::Observation { risk: Some(risk), .. } = &record.body else { panic!("a risk summary: {record:?}") };
    assert_eq!(risk.level, RiskLevel::Suspicious);
    assert!(risk.reasons.iter().any(|r| r.code == "clipper_suspect"), "{risk:?}");
    assert!(risk.reasons.iter().any(|r| r.code == "unsigned"), "{risk:?}");
    assert!(!risk.alternatives.is_empty(), "a suspicion always names innocent explanations");

    let shown: Vec<Prompt> = prompts(&fx, C1).into_iter().filter(|p| p.capability == Capability::ClipWrite).collect();
    assert_eq!(shown.len(), 1);
    let prompt = &shown[0];
    assert_eq!((prompt.timing, prompt.seq), (PromptTiming::Suspicion, record.seq));
    assert_eq!(prompt.risk.as_ref(), Some(risk));
    assert_eq!(prompt.offers, after_offers(Capability::ClipWrite, Enforcement::PreventBefore, false, &boot()));
    assert!(
        !prompt.offers.iter().any(|o| o.capability == Capability::ClipWrite && o.decision == Decision::Deny),
        "nothing offered claims to forbid what already happened"
    );
    assert!(prompts(&fx, C2).is_empty());
}

// ---------------------------------------------------------------------------
// Scenario 3

#[test]
fn s03_blocked_connection_of_a_restricted_program_allow_for_ten_minutes_then_blocked_again() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    assert_eq!(lab.last_blocked(), Some(&Vec::new()), "nothing is blocked at start");

    // After a clipboard read the user restricts the program's network.
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("a prompt");
    let restrict = prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("restrict offer");
    assert_eq!((restrict.decision, &restrict.term), (Decision::Deny, &Term::Forever));
    let fx = lab.decide(C1, &prompt, &restrict, lab.version());
    assert_eq!(result(&fx, C1).1, None);
    // The client is not elevated: the restriction is for its own account.
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]));

    // The filtering platform drops a connection: a Before prompt.
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let record = lab.records().pop().expect("the drop is journaled");
    match kind_of(&record) {
        Some(ObservationKind::NetworkAttempt { process, .. }) => assert_eq!(*process, Some(tool.key), "attributed"),
        other => panic!("{other:?}"),
    }
    let verdict = verdict_of(&record).expect("a verdict");
    assert_eq!((verdict.decision, verdict.enforcement), (Decision::Deny, Enforcement::PreventBefore));
    let prompt = prompts(&fx, C1).pop().expect("a Before prompt");
    assert_eq!((prompt.timing, prompt.on_timeout, prompt.seq), (PromptTiming::Before, Decision::Deny, record.seq));
    assert_eq!(prompt.subject, SubjectMatch::pinned(tool.app.key.clone(), tool.app.sha256.clone()));
    assert_eq!(prompt.offers, before_offers(lab.now.utc_ms, &boot()));
    assert!(prompts(&fx, C2).is_empty());

    let ten_minutes = prompt.offers[1].clone();
    let Term::Until { utc_ms: until } = ten_minutes.term.clone() else { panic!("{ten_minutes:?}") };
    assert_eq!(until, lab.now.utc_ms + TEMPORARY_ALLOW_MS);
    let fx = lab.decide(C1, &prompt, &ten_minutes, lab.version());
    let (rule, code) = result(&fx, C1);
    assert_eq!(code, None);
    let rule = rule.expect("rule");
    assert_eq!(lab.last_blocked(), Some(&Vec::new()), "the exception lifts the block");

    // One millisecond before the end nothing changes.
    let blocks = lab.blocked.len();
    lab.advance(until - 1 - lab.now.utc_ms);
    lab.tick();
    assert_eq!(lab.blocked.len(), blocks);
    assert!(lab.core.policy().rule(rule).is_some());

    // At the end the rule expires and the block is back.
    lab.advance(1);
    let fx = lab.tick();
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]));
    assert!(fx.iter().any(|e| matches!(e, Effect::PersistPolicy { .. })));
    let expired = lab
        .records()
        .into_iter()
        .any(|r| matches!(r.body, RecordBody::Policy { change: PolicyChange::RuleExpired { id } } if id == rule));
    assert!(expired, "RuleExpired is journaled");
    assert!(lab.core.policy().rule(rule).is_none());
}

// ---------------------------------------------------------------------------
// Scenario 4

#[test]
fn s04_identity_that_never_arrives_is_journaled_path_only_after_two_seconds_and_blocks_nothing() {
    let mut lab = Lab::standard(Mode::Ask);
    let unknown = clipper();
    let started_at = lab.now;
    let records = lab.records().len();
    lab.started(&unknown);
    assert_eq!(lab.resolves, vec![IdentityQuery::Process(unknown.key)]);
    assert_eq!(lab.records().len(), records, "held, not journaled yet");
    lab.advance(500);
    lab.observe(SourceId::Win32kClipboard, read(&unknown, 3));
    assert_eq!(lab.resolves.len(), 1, "one query per process");
    assert_eq!(lab.core.gauges().pending, 2);

    // Others are served meanwhile.
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 4));
    assert_eq!(reads_of(&lab.records(), &editor).len(), 1);
    assert_eq!(prompts(&fx, C1).len(), 1);

    // One millisecond before the wait ends: still held.
    let wait = i64::try_from(IDENTITY_WAIT_MS).expect("small");
    lab.advance(started_at.utc_ms + wait - 1 - lab.now.utc_ms);
    lab.tick();
    assert_eq!(lab.core.gauges().pending, 2);
    lab.advance(1);
    let fx = lab.tick();
    assert_eq!(lab.core.gauges().pending, 1, "the start record is released at exactly the wait");
    let start = lab
        .records()
        .into_iter()
        .find(
            |r| matches!(kind_of(r), Some(ObservationKind::ProcessStarted { process, .. }) if *process == unknown.key),
        )
        .expect("journaled");
    let app = app_of(&start).expect("a path-only identity");
    assert_eq!(
        (app.path.as_str(), app.signature, app.sha256.as_ref()),
        (unknown.image.as_str(), SignatureState::Unknown, None)
    );
    assert!(prompts(&fx, C1).is_empty());

    lab.advance(500);
    let fx = lab.tick();
    assert_eq!(lab.core.gauges().pending, 0);
    let held_read = reads_of(&lab.records(), &unknown).pop().expect("the read is journaled");
    assert_eq!(app_of(&held_read).map(|a| a.signature), Some(SignatureState::Unknown));
    assert!(prompts(&fx, C1).is_empty(), "no prompt on a path-only identity");

    // The late answer is used for later events.
    lab.resolve(IdentityQuery::Process(unknown.key), Some(unknown.resolution()));
    let fx = lab.observe(SourceId::Win32kClipboard, read(&unknown, 5));
    let last = reads_of(&lab.records(), &unknown).pop().expect("journaled");
    assert_eq!(app_of(&last).map(|a| &a.key), Some(&unknown.app.key));
    assert_eq!(prompts(&fx, C1).len(), 1);
}

#[test]
fn s04b_an_unresolvable_process_is_not_asked_about_again_until_its_retry_delay() {
    let mut lab = Lab::standard(Mode::Ask);
    let gone = clipper();
    lab.started(&gone);
    lab.resolve(IdentityQuery::Process(gone.key), None);
    assert_eq!(lab.core.gauges().pending, 0, "released at once with what is known");
    lab.observe(SourceId::Win32kClipboard, read(&gone, 1));
    assert_eq!(lab.resolves.len(), 1);
    assert_eq!(reads_of(&lab.records(), &gone).len(), 1);
}

#[test]
fn a_transient_identity_refusal_recovers_for_a_process_that_keeps_running() {
    let mut lab = Lab::standard(Mode::Ask);
    let app = clipper();
    lab.started(&app);
    lab.resolve(IdentityQuery::Process(app.key), None);
    lab.advance(IDENTITY_RETRY_MS as i64 - 1);
    lab.observe(SourceId::Win32kClipboard, read(&app, 1));
    assert_eq!(lab.resolves.len(), 1, "later activity backs off instead of retrying every event");
    lab.advance(1);
    lab.observe(SourceId::Win32kClipboard, read(&app, 2));
    assert_eq!(lab.resolves.len(), 2, "the process must not remain unresolvable after a full worker queue");
    let fx = lab.resolve(IdentityQuery::Process(app.key), Some(app.resolution()));
    assert_eq!(prompts(&fx, C1).len(), 1, "a recovered identity restores normal decisions");
    let record = reads_of(&lab.records(), &app).pop().expect("recovered read is journaled");
    assert_eq!(app_of(&record).map(|identity| &identity.key), Some(&app.app.key));
    lab.observe(SourceId::Win32kClipboard, read(&app, 3));
    assert_eq!(lab.resolves.len(), 2, "a successful identity stays cached");
}

// ---------------------------------------------------------------------------
// Scenario 5

#[test]
fn s05_a_flood_of_reads_is_bounded_and_other_programs_are_still_served() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    let browser = browser();
    lab.start_process(&editor);
    lab.start_process(&browser);

    let mut prompted = 0;
    for sequence in 0..1000 {
        let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, sequence));
        prompted += prompts(&fx, C1).len();
    }
    let burst = usize::try_from(FLOOD_BURST).expect("small");
    assert_eq!(reads_of(&lab.records(), &editor).len(), burst, "exactly the burst is journaled");
    let gauges = lab.core.gauges();
    assert_eq!(gauges.flood_dropped, 1000 - FLOOD_BURST);
    assert_eq!(gauges.pending, 0);
    assert!(gauges.ring_records <= EVENT_RING_RECORDS);
    assert_eq!(prompted, 1, "one incident, one prompt");

    let fx = lab.observe(SourceId::Win32kClipboard, read(&browser, 1));
    assert_eq!(reads_of(&lab.records(), &browser).len(), 1, "another program is served");
    assert_eq!(prompts(&fx, C1).len(), 1);

    // The drops are reported once nothing was dropped for the quiet time.
    let quiet = FLOOD_QUIET_MS;
    lab.advance(quiet - 1);
    lab.tick();
    let gaps = |lab: &Lab| {
        lab.records()
            .iter()
            .filter_map(|r| match kind_of(r) {
                Some(ObservationKind::CoverageGap { lost_events, reason: why, source, .. })
                    if why == reason::EVENTS_LOST =>
                {
                    Some((*source, *lost_events))
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(gaps(&lab).is_empty());
    lab.advance(1);
    lab.tick();
    assert_eq!(gaps(&lab), vec![(SourceId::Win32kClipboard, Some(1000 - FLOOD_BURST))]);

    // The budget refills at two records per second: 5 s give 10 tokens.
    for sequence in 2000..2011 {
        lab.observe(SourceId::Win32kClipboard, read(&editor, sequence));
    }
    let refilled = reads_of(&lab.records(), &editor).len() - burst;
    assert_eq!(refilled, 10, "5 s of refill is 10 tokens");
}

/// The heartbeat line of `source`: state, reason and events not recorded.
fn source_line(heartbeat: &Heartbeat, source: SourceId) -> (SourceState, String, u64) {
    let line = heartbeat.sources.iter().find(|s| s.source == source).expect("every source is listed");
    (line.state, line.reason.clone(), line.lost_events)
}

/// The journaled state changes of `of`, as `(at, from, to, reason)`.
fn state_changes(records: &[JournalRecord], of: SourceId) -> Vec<(i64, SourceState, SourceState, String)> {
    records
        .iter()
        .filter_map(|r| match kind_of(r) {
            Some(ObservationKind::SourceStateChanged { source, from, to, reason: why }) if *source == of => {
                Some((r.at.utc_ms, *from, *to, why.clone()))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn s05b_a_flood_makes_its_source_partial_for_the_freshness_window_then_working_again() {
    let mut lab = Lab::standard(Mode::Ask);
    let clip = SourceId::Win32kClipboard;
    let editor = editor();
    lab.start_process(&editor);
    let mark = lab.records().len();
    let burst = u32::try_from(FLOOD_BURST).expect("small");
    for sequence in 0..burst {
        lab.observe(clip, read(&editor, sequence));
    }
    assert!(state_changes(&lab.records()[mark..], clip).is_empty(), "the burst is no flood");

    // The first suppressed record makes the source partial at once, with the
    // reason of lost events: one rule for "not everything was recorded".
    let flooded = lab.now.utc_ms;
    for sequence in burst..burst + 100 {
        lab.observe(clip, read(&editor, sequence));
    }
    assert_eq!(
        state_changes(&lab.records()[mark..], clip),
        vec![(flooded, SourceState::Working, SourceState::Partial, reason::ETW_EVENTS_LOST.to_string())]
    );
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(source_line(&heartbeat, clip), (SourceState::Partial, reason::ETW_EVENTS_LOST.to_string(), 100));
    assert_eq!(enforcement(&heartbeat, Capability::ClipRead), Enforcement::RestrictAfter, "partial still delivers");
    assert_eq!(source_line(&heartbeat, SourceId::Win32kKeyboard).0, SourceState::Working, "only the flooded source");

    // The quiet time later the flood is journaled as a gap that counts it.
    lab.run(4);
    assert_eq!(loss_gap(&lab, clip), Some((flooded, flooded + 1, Some(100), reason::EVENTS_LOST.to_string())));

    // Partial for the freshness window (75 s) after the last suppression, then working again.
    let heartbeat = last_heartbeat(&lab.run(69), C1);
    assert_eq!(source_line(&heartbeat, clip).0, SourceState::Partial);
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(source_line(&heartbeat, clip), (SourceState::Working, reason::OK.to_string(), 100));
    assert_eq!(
        state_changes(&lab.records()[mark..], clip).last(),
        Some(&(flooded + 75_000, SourceState::Partial, SourceState::Working, reason::OK.to_string()))
    );
    // The history shows exactly that window as partial.
    let (_, coverage, _) = lab.activity(C1, T0, lab.now.utc_ms + 60_000);
    assert!(spans_of(&coverage, clip).contains(&(flooded, flooded + 75_000, SourceState::Partial)), "{coverage:?}");
}

#[test]
fn s05c_a_storm_of_process_records_is_limited_in_its_own_bucket_and_counted() {
    let mut lab = Lab::standard(Mode::Ask);
    let kp = SourceId::KernelProcess;
    let editor = editor();
    // The editor's start takes one token of the process-record budget.
    lab.start_process(&editor);
    let count = |lab: &Lab, pick: fn(&ObservationKind) -> bool| {
        lab.records().iter().filter(|r| kind_of(r).is_some_and(pick)).count()
    };

    // The snapshot of the processes already running is never limited.
    let storm: u32 = 300;
    for n in 0..storm {
        let kind = ObservationKind::ProcessSeen {
            process: pkey(20_000 + n, T0 - 60_000),
            parent: None,
            image: format!(r"C:\Tools\seen{n}.exe"),
            session: 1,
        };
        lab.observe(kp, kind);
    }
    assert_eq!(lab.core.gauges().flood_dropped, 0);

    // A storm of starts: the rest of the burst is journaled, the others are counted.
    let flooded = lab.now.utc_ms;
    for n in 0..storm {
        let kind = ObservationKind::ProcessStarted {
            process: pkey(30_000 + n, flooded),
            parent: None,
            creator: None,
            image: format!(r"C:\Tools\storm{n}.exe"),
            session: 1,
        };
        lab.observe(kp, kind);
    }
    let started_dropped = u64::from(storm) - (PROCESS_RECORD_BURST - 1);
    assert_eq!(lab.core.gauges().flood_dropped, started_dropped);
    assert_eq!(
        state_changes(&lab.records(), kp).last(),
        Some(&(flooded, SourceState::Working, SourceState::Partial, reason::ETW_EVENTS_LOST.to_string()))
    );

    // One second refills 20 tokens: of 30 exits, 20 are journaled.
    lab.advance(1_000);
    let exited_at = lab.now.utc_ms;
    for n in 0..30 {
        lab.observe(kp, ObservationKind::ProcessExited { process: pkey(20_000 + n, T0 - 60_000), exit_code: Some(0) });
    }
    let dropped = started_dropped + 10;
    assert_eq!(lab.core.gauges().flood_dropped, dropped);

    // Other budgets are untouched: the editor's clipboard read is journaled.
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(source_line(&heartbeat, kp), (SourceState::Partial, reason::ETW_EVENTS_LOST.to_string(), dropped));
    lab.run(5);
    assert_eq!(reads_of(&lab.records(), &editor).len(), 1);

    // Journaled: every snapshot entry, exactly the burst of starts, 20 exits;
    // the rest is counted in one gap of the process sensor.
    let burst = usize::try_from(PROCESS_RECORD_BURST).expect("small");
    assert_eq!(count(&lab, |k| matches!(k, ObservationKind::ProcessSeen { .. })), 300);
    assert_eq!(count(&lab, |k| matches!(k, ObservationKind::ProcessStarted { .. })), burst);
    assert_eq!(count(&lab, |k| matches!(k, ObservationKind::ProcessExited { .. })), 20);
    assert_eq!(loss_gap(&lab, kp), Some((flooded, exited_at + 1, Some(dropped), reason::EVENTS_LOST.to_string())));
}

// ---------------------------------------------------------------------------
// Scenario 6

#[test]
fn s06_sensor_failure_and_recovery_are_journaled_and_shown_as_a_hatch() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.advance(10_000);
    let failed_at = lab.now.utc_ms;
    let fx = lab.sensor(SourceId::Win32kClipboard, SensorSignal::Failed { reason: reason::ETW_SESSION_STOPPED.into() });
    for client in [C1, C2] {
        let change = events(&fx, client).into_iter().find_map(|r| match kind_of(&r) {
            Some(ObservationKind::SourceStateChanged { source, from, to, reason: why }) => {
                Some((*source, *from, *to, why.clone()))
            }
            _ => None,
        });
        assert_eq!(
            change,
            Some((
                SourceId::Win32kClipboard,
                SourceState::Working,
                SourceState::Unavailable,
                reason::ETW_SESSION_STOPPED.to_string()
            )),
            "a system record reaches every session"
        );
    }
    let fx = lab.run(1);
    let heartbeat = last_heartbeat(&fx, C1);
    assert_eq!(enforcement(&heartbeat, Capability::ClipRead), Enforcement::None);
    assert_eq!(enforcement(&heartbeat, Capability::Net), Enforcement::PreventBefore);

    lab.advance(29_000);
    let recovered_at = lab.now.utc_ms;
    lab.sensor(SourceId::Win32kClipboard, SensorSignal::Subscribed);
    let gap = lab
        .records()
        .into_iter()
        .find_map(|r| match kind_of(&r) {
            Some(ObservationKind::CoverageGap {
                source: SourceId::Win32kClipboard,
                from_utc_ms,
                to_utc_ms,
                reason: why,
                ..
            }) => Some((*from_utc_ms, *to_utc_ms, why.clone())),
            _ => None,
        })
        .expect("a CoverageGap");
    assert!(gap.0 <= failed_at);
    assert_eq!((gap.1, gap.2.as_str()), (recovered_at, reason::ETW_SESSION_STOPPED));
    let fx = lab.run(1);
    assert_eq!(enforcement(&last_heartbeat(&fx, C1), Capability::ClipRead), Enforcement::RestrictAfter);

    let (from, coverage, buckets) = lab.activity(C1, T0, lab.now.utc_ms + 60_000);
    assert_eq!(from, T0);
    assert!(buckets >= 1);
    assert!(
        coverage.iter().any(|span| span.source == SourceId::Win32kClipboard
            && span.state == SourceState::Unavailable
            && span.from_utc_ms <= failed_at
            && span.to_utc_ms >= recovered_at),
        "the outage is hatched: {coverage:?}"
    );
}

// ---------------------------------------------------------------------------
// Scenarios 7 to 9: decisions

fn two_prompts(lab: &mut Lab) -> (Prompt, Prompt) {
    let editor = editor();
    let browser = browser();
    lab.start_process(&editor);
    lab.start_process(&browser);
    let a = prompts(&lab.observe(SourceId::Win32kClipboard, read(&editor, 1)), C1).pop().expect("prompt");
    let b = prompts(&lab.observe(SourceId::Win32kClipboard, read(&browser, 2)), C1).pop().expect("prompt");
    (a, b)
}

#[test]
fn s07_a_stale_policy_version_is_refused_and_the_prompt_stays_answerable() {
    let mut lab = Lab::standard(Mode::Ask);
    let (a, b) = two_prompts(&mut lab);
    let version = lab.version();
    assert_eq!((a.policy_version, b.policy_version), (version, version));
    assert_eq!(result(&lab.decide(C1, &a, &a.offers[0], version), C1).1, None);
    let fx = lab.decide(C1, &b, &b.offers[0], version);
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::StalePolicy)));
    assert!(closed(&fx, C1).is_empty());
    assert_eq!(lab.core.gauges().open_prompts, 1, "a stale answer keeps the prompt open");
    let fx = lab.decide(C1, &b, &b.offers[0], lab.version());
    assert_eq!(result(&fx, C1).1, None, "the same nonce works with the current version");
}

#[test]
fn s08_a_replayed_nonce_is_refused() {
    let mut lab = Lab::standard(Mode::Ask);
    let (a, _) = two_prompts(&mut lab);
    let version = lab.version();
    assert_eq!(result(&lab.decide(C1, &a, &a.offers[0], version), C1).1, None);
    let fx = lab.decide(C1, &a, &a.offers[0], lab.version());
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::Replay)));
    let mut forged = a.clone();
    forged.nonce = "0".repeat(32);
    let fx = lab.decide(C1, &forged, &a.offers[0], lab.version());
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::Replay)));
}

#[test]
fn s08b_refusals_inside_the_gate_do_not_use_up_the_nonce() {
    let mut lab = Lab::standard(Mode::Strict);
    lab.admin(ClientId(9), 3);
    let clipper = clipper();
    lab.start_process(&clipper);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&clipper, 1));
    let prompt = prompts(&fx, C1).pop().expect("a prompt");
    assert_eq!(prompts(&fx, ClientId(9)).len(), 1, "an elevated administrator sees every session");
    let version = lab.version();
    let until_reboot = prompt.offers[0].clone();
    let forever = prompt.offers[1].clone();
    let restrict = prompt.offers[2].clone();
    assert_eq!(forever.term, Term::Forever);

    let fx = lab.decide(C1, &prompt, &until_reboot, version);
    assert_eq!(
        result(&fx, C1),
        (None, Some(IpcErrorCode::ElevationRequired)),
        "weakening needs elevation in strict mode"
    );
    let fx = lab.decide(ClientId(9), &prompt, &forever, version);
    assert_eq!(
        result(&fx, ClientId(9)),
        (None, Some(IpcErrorCode::PolicyRefused)),
        "no permanent trust for a temp path"
    );
    assert_eq!(lab.core.gauges().open_prompts, 1);
    let fx = lab.decide(C1, &prompt, &restrict, version);
    assert_eq!(result(&fx, C1).1, None, "tightening is open to the user");
    assert_eq!(closed(&fx, ClientId(9)), vec![(prompt.seq, PromptClosedReason::Answered)]);
    assert!(closed(&fx, C1).is_empty());
}

#[test]
fn s08c_altered_answers_close_the_prompt_as_rejected() {
    let mut lab = Lab::standard(Mode::Ask);
    let (a, b) = two_prompts(&mut lab);
    let mut altered = a.clone();
    altered.seq += 1_000;
    let fx = lab.decide(C1, &altered, &a.offers[0], lab.version());
    assert_eq!(result(&fx, C1).1, Some(IpcErrorCode::Mismatch));
    assert_eq!(closed(&fx, C1), vec![(a.seq, PromptClosedReason::Rejected)]);
    let not_offered = Offer { capability: Capability::ClipRead, decision: Decision::Deny, term: Term::Forever };
    let fx = lab.decide(C1, &b, &not_offered, lab.version());
    assert_eq!(result(&fx, C1).1, Some(IpcErrorCode::NotOffered));
    assert_eq!(closed(&fx, C1), vec![(b.seq, PromptClosedReason::Rejected)]);
    assert_eq!(lab.core.gauges().open_prompts, 0);
}

#[test]
fn s09_a_client_of_another_session_cannot_answer_and_does_not_disturb_the_prompt() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 2);
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    assert!(prompts(&fx, C2).is_empty());
    assert_eq!(prompts(&fx, admin).len(), 1);

    let fx = lab.decide(C2, &prompt, &prompt.offers[0], lab.version());
    assert_eq!(result(&fx, C2), (None, Some(IpcErrorCode::Unauthorized)));
    assert!(closed(&fx, C1).is_empty(), "the refusal does not close the prompt");
    assert_eq!(lab.core.gauges().open_prompts, 1);

    let fx = lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    assert_eq!(result(&fx, C1).1, None);
    assert_eq!(closed(&fx, admin), vec![(prompt.seq, PromptClosedReason::Answered)]);
    assert!(closed(&fx, C2).is_empty() && prompts(&fx, C2).is_empty());
}

// ---------------------------------------------------------------------------
// Scenario 10

#[test]
fn s10_appcontainer_and_low_integrity_clients_get_status_only() {
    let mut lab = Lab::standard(Mode::Ask);
    let sandboxed = ClientId(3);
    let low = ClientId(4);
    lab.connect(sandboxed, token(1, false, INTEGRITY_MEDIUM, true));
    lab.connect(low, token(1, false, INTEGRITY_LOW, false));
    for client in [sandboxed, low] {
        let fx = lab.hello(client);
        assert!(matches!(messages(&fx, client).first(), Some(ServerMessage::Welcome { session: 1, .. })));
        let fx = lab.send(client, &ClientMessage::GetStatus { request: 1, challenge: "s".into() });
        assert!(matches!(messages(&fx, client).first(), Some(ServerMessage::Status { request: 1, .. })));
        for message in [
            ClientMessage::GetEvents { request: 2, before_seq: None, limit: 10, filter: EventFilter::default() },
            ClientMessage::GetApps { request: 3 },
            ClientMessage::GetRules { request: 4, after: None, limit: 100 },
            ClientMessage::GetSessions { request: 5 },
            ClientMessage::GetActivity {
                request: 6,
                from_utc_ms: T0,
                to_utc_ms: T0 + 60_000,
                bucket_ms: 60_000,
                category: None,
            },
        ] {
            assert_eq!(error(&lab.send(client, &message), client), Some(IpcErrorCode::Unauthorized), "{message:?}");
        }
        let revoke = ClientMessage::RevokeRule { request: 7, rule: RuleId(1), policy_version: lab.version() };
        assert_eq!(result(&lab.send(client, &revoke), client), (None, Some(IpcErrorCode::Unauthorized)));
    }
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    for client in [sandboxed, low] {
        assert!(messages(&fx, client).is_empty(), "no events and no prompts");
        let fx = lab.decide(client, &prompt, &prompt.offers[0], lab.version());
        assert_eq!(result(&fx, client), (None, Some(IpcErrorCode::Unauthorized)));
    }
    let fx = lab.run(1);
    for client in [sandboxed, low] {
        assert!(matches!(messages(&fx, client).as_slice(), [ServerMessage::Heartbeat { .. }]));
    }
}

// ---------------------------------------------------------------------------
// Scenario 11

#[test]
fn s11_a_slow_client_is_disconnected_and_never_stalls_the_core() {
    let mut lab = Lab::standard(Mode::Ask);
    let at_limit =
        Input::ClientBacklog { client: C2, queued_frames: MAX_BACKLOG_FRAMES, queued_bytes: MAX_BACKLOG_BYTES };
    assert!(lab.input(at_limit).is_empty(), "at the limit the client stays");
    let fx = lab.input(Input::ClientBacklog { client: C2, queued_frames: MAX_BACKLOG_FRAMES + 1, queued_bytes: 0 });
    assert!(matches!(fx.as_slice(), [Effect::Disconnect { client: C2, reason: DisconnectReason::SlowClient }]));
    let third = ClientId(3);
    lab.client(third, 2);
    let fx = lab.input(Input::ClientBacklog { client: third, queued_frames: 0, queued_bytes: MAX_BACKLOG_BYTES + 1 });
    assert!(matches!(
        fx.as_slice(),
        [Effect::Disconnect { client: ClientId(3), reason: DisconnectReason::SlowClient }]
    ));
    assert_eq!(lab.core.gauges().clients, 1);
    // The core goes on; nothing more is sent to the disconnected clients
    // (Lab::absorb fails otherwise).
    let editor = editor().in_session(2001, 2);
    lab.start_process(&editor);
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    lab.run(2);
    let fx = lab.send(C2, &ClientMessage::GetStatus { request: 1, challenge: "s".into() });
    assert!(fx.is_empty(), "a disconnected client is unknown");
}

// ---------------------------------------------------------------------------
// Scenario 12

#[test]
fn s12_protocol_mismatch_is_refused_and_disconnected() {
    let mut lab = Lab::standard(Mode::Ask);
    let client = ClientId(5);
    lab.connect(client, token(1, false, INTEGRITY_MEDIUM, false));
    let fx = lab.send(client, &ClientMessage::GetApps { request: 1 });
    assert_eq!(error(&fx, client), Some(IpcErrorCode::BadFrame), "hello comes first");
    let fx = lab.send(client, &ClientMessage::Hello { protocol: PROTOCOL_VERSION + 1, challenge: "c".into() });
    assert_eq!(error(&fx, client), Some(IpcErrorCode::UnsupportedProtocol));
    assert!(matches!(fx.last(), Some(Effect::Disconnect { reason: DisconnectReason::UnsupportedProtocol, .. })));
    assert_eq!(lab.core.gauges().clients, 2);
    assert!(lab.send(client, &ClientMessage::GetApps { request: 2 }).is_empty());
}

#[test]
fn s12c_a_client_without_an_accepted_hello_is_disconnected_at_the_deadline() {
    let mut lab = Lab::standard(Mode::Ask);
    let silent = ClientId(7);
    let chatty = ClientId(8);
    lab.connect(silent, token(1, false, INTEGRITY_MEDIUM, false));
    lab.connect(chatty, token(1, false, INTEGRITY_MEDIUM, false));
    // Messages that are not an accepted hello do not extend the deadline.
    let fx = lab.send(chatty, &ClientMessage::GetApps { request: 1 });
    assert_eq!(error(&fx, chatty), Some(IpcErrorCode::BadFrame));
    let fx = lab.send(chatty, &ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: String::new() });
    assert_eq!(error(&fx, chatty), Some(IpcErrorCode::BadFrame), "a refused hello is no greeting");
    let disconnects = |fx: &[Effect]| -> Vec<(ClientId, DisconnectReason)> {
        fx.iter()
            .filter_map(|effect| match effect {
                Effect::Disconnect { client, reason } => Some((*client, *reason)),
                _ => None,
            })
            .collect()
    };
    let whole_seconds = u32::try_from(HELLO_TIMEOUT_MS / 1_000).expect("small");
    let fx = lab.run(whole_seconds - 1);
    assert!(disconnects(&fx).is_empty(), "before the deadline");
    lab.advance(999);
    assert!(disconnects(&lab.tick()).is_empty(), "one millisecond before the deadline");
    lab.advance(1);
    let fx = lab.tick();
    assert_eq!(
        disconnects(&fx),
        vec![(silent, DisconnectReason::HelloTimeout), (chatty, DisconnectReason::HelloTimeout)],
        "at the deadline, in id order"
    );
    assert!(messages(&fx, silent).is_empty() && messages(&fx, chatty).is_empty(), "nothing is sent to them");
    assert_eq!(lab.core.gauges().clients, 2, "the greeted clients stay");
    assert!(lab.hello(silent).is_empty(), "a disconnected client is unknown");
    assert!(disconnects(&lab.run(30)).is_empty(), "greeted clients have no deadline");
}

#[test]
fn s12b_hello_rules_challenge_echo_and_bounds() {
    let mut lab = Lab::standard(Mode::Ask);
    let fx = lab.hello(C1);
    assert_eq!(error(&fx, C1), Some(IpcErrorCode::BadFrame), "a second hello is refused");
    let client = ClientId(6);
    lab.connect(client, token(1, false, INTEGRITY_MEDIUM, false));
    for challenge in [String::new(), "x".repeat(MAX_CHALLENGE_BYTES + 1)] {
        let fx = lab.send(client, &ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge });
        assert_eq!(error(&fx, client), Some(IpcErrorCode::BadFrame));
    }
    let challenge = "x".repeat(MAX_CHALLENGE_BYTES);
    let fx = lab.send(client, &ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: challenge.clone() });
    match messages(&fx, client).first() {
        Some(ServerMessage::Welcome {
            challenge: echoed, session: 1, protocol, dev_mode: false, heartbeat, ..
        }) => {
            assert_eq!((echoed, *protocol), (&challenge, PROTOCOL_VERSION));
            assert_eq!(heartbeat.generation, lab.core.generation());
        }
        other => panic!("{other:?}"),
    }
    let fx = lab.send(client, &ClientMessage::GetStatus { request: 3, challenge: "abc".into() });
    assert!(
        matches!(messages(&fx, client).first(), Some(ServerMessage::Status { request: 3, challenge, .. }) if challenge == "abc")
    );
}

// ---------------------------------------------------------------------------
// Scenario 13

/// A run with a bit of everything; returns the tool, which ends up restricted.
fn busy_run(lab: &mut Lab) -> Program {
    let editor = editor();
    let browser = browser();
    let tool = tool();
    let clipper = clipper();
    let other = editor.clone().in_session(2001, 2);
    for program in [&editor, &browser, &tool, &clipper, &other] {
        lab.start_process(program);
    }
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 2));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    let restrict = prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("offer");
    lab.decide(C1, &prompt, &restrict, lab.version());
    lab.advance(300);
    lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let write = ObservationKind::ClipboardWrite {
        writer: browser.key,
        class: ClipboardWriteClass::Write,
        calls: 2,
        rewrite: None,
    };
    lab.observe(SourceId::Win32kClipboard, write);
    lab.advance(100);
    lab.observe(SourceId::Win32kClipboard, read(&clipper, 3));
    lab.advance(100);
    let rewrite = ObservationKind::ClipboardWrite {
        writer: clipper.key,
        class: ClipboardWriteClass::SuspectedRewrite,
        calls: 1,
        rewrite: None,
    };
    lab.observe(SourceId::Win32kClipboard, rewrite);
    lab.observe(SourceId::Win32kClipboard, read(&other, 4));
    for sequence in 10..100 {
        lab.observe(SourceId::Win32kClipboard, read(&browser, sequence));
    }
    lab.run(3);
    lab.sensor(SourceId::Win32kKeyboard, SensorSignal::Failed { reason: reason::ETW_SESSION_STOPPED.into() });
    lab.run(10);
    lab.sensor(SourceId::Win32kKeyboard, SensorSignal::Subscribed);
    let session = |id: u32, state: SessionState| SessionInfo {
        session: id,
        state,
        remote: id == 2,
        station: format!("Station#{id}"),
        user: None,
        client_name: None,
        client_address: (id == 2).then(|| "198.51.100.4".to_string()),
    };
    lab.input(Input::Sessions { sessions: vec![session(1, SessionState::Active), session(2, SessionState::Active)] });
    lab.observe(SourceId::KernelProcess, ObservationKind::ProcessExited { process: clipper.key, exit_code: Some(0) });
    let interval = i64::try_from(CHECKPOINT_INTERVAL_MS).expect("small");
    lab.advance(interval);
    lab.tick();
    assert!(lab.records().iter().any(|r| matches!(r.body, RecordBody::Checkpoint { .. })));
    tool
}

#[test]
fn s13_a_restart_rebuilds_the_same_state_from_the_journal() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = busy_run(&mut lab);
    let live_dossier = format!("{:?}", lab.core.dossier());
    let live_history = lab.core.history().clone();
    let live_policy = lab.core.policy().snapshot();
    let mut source = lab.journal.clone();

    let rebuilt = rebuild(&mut source, lab.persisted.last().cloned(), Mode::Ask);
    assert_eq!(rebuilt.error, None);
    assert_eq!(rebuilt.replayed, lab.records().len() as u64);
    assert_eq!(format!("{:?}", rebuilt.dossier), live_dossier, "same dossiers");
    assert!(rebuilt.history == live_history, "same scopes, ring and activity");
    assert_eq!(
        (rebuilt.store.snapshot(), rebuilt.origin, rebuilt.rolled_forward),
        (live_policy.clone(), PolicyOrigin::Snapshot, 0)
    );

    // Without a snapshot, or with an old one, the journal rolls the policy forward.
    let fresh = rebuild(&mut source, None, Mode::Ask);
    assert_eq!((fresh.store.snapshot(), fresh.origin), (live_policy.clone(), PolicyOrigin::Fresh));
    assert!(fresh.rolled_forward > 0);
    let old = rebuild(&mut source, lab.persisted.first().cloned(), Mode::Ask);
    assert_eq!(old.store.snapshot(), live_policy);
    let mut broken = live_policy.clone();
    broken.schema = 99;
    let refused = rebuild(&mut source, Some(broken), Mode::Ask);
    assert_eq!((refused.store.snapshot(), refused.origin), (live_policy.clone(), PolicyOrigin::SnapshotRefused));

    // The service dies without ServiceStop and starts again an hour later.
    let last_utc_ms = lab.records().last().map(|r| r.at.utc_ms).expect("records");
    let restart = Timestamp::new(lab.now.utc_ms + 3_600_000, 1_000 * MS);
    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def0);
    let mut next = Lab::boot(journal, cfg, None, restart);
    assert_eq!(next.report.policy_origin, PolicyOrigin::Fresh);
    assert_eq!(next.core.policy().snapshot(), live_policy, "the policy survives a lost snapshot");
    assert!(next.start_effects.iter().any(|e| matches!(e, Effect::PersistPolicy { .. })));
    assert_eq!(next.last_blocked(), Some(&vec![user_block(&tool, 1)]), "the block list is restored");
    let start = next.records().into_iter().find(|r| r.generation == 0x0abc_def0).expect("the new run's first record");
    assert_eq!(
        start.body,
        RecordBody::ServiceStart {
            version: "0.1.0".into(),
            previous_run_closed_cleanly: false,
            gap_from_utc_ms: Some(last_utc_ms),
            reason: Some(reason::SERVICE_UNCLEAN_STOP.to_string()),
        }
    );
    assert_eq!(next.core.dossier().get(&tool.app.key).map(|d| d.identity()), Some(&tool.app));

    // The time the service did not run is unavailable for every source.
    let admin = ClientId(9);
    next.admin(admin, 1);
    let last_minute = last_utc_ms - last_utc_ms.rem_euclid(60_000);
    let (from, coverage, _) = next.activity(admin, last_minute, restart.utc_ms + 60_000);
    for source in SourceId::ALL {
        assert!(
            coverage.iter().any(|span| span.source == source
                && span.state == SourceState::Unavailable
                && span.from_utc_ms <= from.max(last_utc_ms)
                && span.to_utc_ms >= restart.utc_ms),
            "{source:?}: {coverage:?}"
        );
    }

    // Events of both runs are served, newest first.
    let (records, _) = next.get_events(admin, None, 50);
    let journal = next.records();
    let newest: Vec<u64> = journal.iter().rev().take(records.len()).map(|r| r.seq).collect();
    assert_eq!(records.iter().map(|r| r.seq).collect::<Vec<_>>(), newest);

    // A clean stop is recorded as such at the next start.
    let fx = next.input(Input::Shutdown { reason: StopReason::Requested });
    assert!(matches!(fx.last(), Some(Effect::Stop)));
    let journal = next.journal.clone();
    let cfg = config(&journal, Mode::Ask, 77);
    let third = Lab::boot(journal, cfg, next.persisted.last().cloned(), Timestamp::new(restart.utc_ms + 60_000, MS));
    let start = third.records().into_iter().find(|r| r.generation == 77).expect("start");
    assert!(matches!(
        start.body,
        RecordBody::ServiceStart { previous_run_closed_cleanly: true, gap_from_utc_ms: None, reason: None, .. }
    ));
    assert_eq!(third.report.policy_origin, PolicyOrigin::Snapshot);
}

/// The coverage spans of `source`, as `(from, to, state)`.
fn spans_of(coverage: &[CoverageSpan], source: SourceId) -> Vec<(i64, i64, SourceState)> {
    coverage.iter().filter(|s| s.source == source).map(|s| (s.from_utc_ms, s.to_utc_ms, s.state)).collect()
}

#[test]
fn s13b_a_restart_rebuilds_the_coverage_of_the_last_day_from_the_journal() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.run(30);
    let kbd = SourceId::Win32kKeyboard;
    lab.sensor(kbd, SensorSignal::Failed { reason: reason::ETW_SESSION_STOPPED.into() });
    lab.run(40);
    lab.sensor(kbd, SensorSignal::Subscribed);
    lab.run(50);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    // Whole minutes, so that the reply covers exactly the window.
    let end = lab.now.utc_ms;
    assert_eq!(end, T0 + 120_000);
    let window = (T0 - 120_000, end);
    let (_, live, _) = lab.activity(admin, window.0, window.1);
    // The keyboard outage is a span; the clipboard sensor worked after its start.
    assert!(spans_of(&live, kbd).iter().any(|&(_, to, state)| state == SourceState::Unavailable && to > T0 + 60_000));
    assert!(spans_of(&live, SourceId::Win32kClipboard).iter().all(|&(_, to, _)| to <= T0 + 1_000), "{live:?}");
    lab.input(Input::Shutdown { reason: StopReason::Requested });

    // Ten minutes later the service starts again.
    let restart = Timestamp::new(end + 600_000, 5_000 * MS);
    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def1);
    let mut next = Lab::boot(journal.clone(), cfg, lab.persisted.last().cloned(), restart);
    assert_eq!(next.report.coverage.runs, 1, "one earlier run replayed");
    assert!(next.report.coverage.records > 0);
    assert_eq!(next.report.coverage.known_since_utc_ms, T0, "the first run's start is the horizon");
    next.admin(admin, 1);
    let (_, rebuilt, _) = next.activity(admin, window.0, window.1);
    assert_eq!(rebuilt, live, "the earlier run reads as it did live, not as 'not observed'");
    // The time the service was stopped is not observed, with no hole at either end.
    let (_, downtime, _) = next.activity(admin, end - 60_000, restart.utc_ms);
    assert!(spans_of(&downtime, SourceId::Win32kClipboard).contains(&(end, restart.utc_ms, SourceState::Unavailable)));

    // A day and a half later only the last 24 hours are rebuilt: the first run is history unknown.
    let next_end = next.now.utc_ms;
    next.input(Input::Shutdown { reason: StopReason::Requested });
    let late = Timestamp::new(next_end + 36 * 3_600_000, 9_000 * MS);
    let cfg = config(&journal, Mode::Ask, 0x0abc_def2);
    let third = Lab::boot(journal, cfg, next.persisted.last().cloned(), late);
    assert_eq!(third.report.coverage.runs, 2);
    assert_eq!(third.report.coverage.known_since_utc_ms, late.utc_ms - 24 * 3_600_000);
}

#[test]
fn s13c_an_unclean_previous_run_is_named_in_the_start_record() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.run(5);
    let last = lab.records().last().map(|r| r.at.utc_ms).expect("records");
    // No Shutdown: the process died.
    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def3);
    assert!(!cfg.journal.previous_run_closed_cleanly);
    let mut next = Lab::boot(journal.clone(), cfg, None, Timestamp::new(lab.now.utc_ms + 60_000, 2_000 * MS));
    let start = next.records().into_iter().find(|r| r.generation == 0x0abc_def3).expect("start");
    assert!(matches!(
        &start.body,
        RecordBody::ServiceStart { previous_run_closed_cleanly: false, gap_from_utc_ms: Some(gap), reason: Some(why), .. }
            if *gap == last && why == reason::SERVICE_UNCLEAN_STOP
    ));
    // A clean stop: the next start carries no reason.
    next.input(Input::Shutdown { reason: StopReason::Requested });
    let cfg = config(&journal, Mode::Ask, 0x0abc_def4);
    let third = Lab::boot(journal, cfg, None, Timestamp::new(next.now.utc_ms + 60_000, 3_000 * MS));
    let start = third.records().into_iter().find(|r| r.generation == 0x0abc_def4).expect("start");
    assert!(matches!(start.body, RecordBody::ServiceStart { reason: None, previous_run_closed_cleanly: true, .. }));
}

#[test]
fn s13d_a_journal_over_the_cap_is_pruned_by_whole_old_segments_and_verifies_from_the_first_kept_record() {
    let mut lab = Lab::standard(Mode::Ask);
    let pruned = |lab: &Lab| lab.records().into_iter().filter(|r| matches!(r.body, RecordBody::JournalPruned { .. }));
    // Retention runs at the first tick; under the cap it removes and journals nothing.
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 1);
    assert_eq!(pruned(&lab).count(), 0);

    // From now on every record counts as a sixteenth of the cap, eight records to a segment.
    let record_bytes = MAX_JOURNAL_BYTES / 16;
    {
        let mut store = lab.journal.lock();
        store.virtual_record_bytes = record_bytes;
        store.segment_records = 8;
    }
    let editor = editor();
    lab.start_process(&editor);
    for sequence in 0..40 {
        lab.observe(SourceId::Win32kClipboard, read(&editor, sequence));
    }
    // Not again within the hour.
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 1);
    assert_eq!(lab.records().first().map(|r| r.seq), Some(1));

    // An hour after the last run: a checkpoint, then retention.
    lab.advance(i64::try_from(PRUNE_INTERVAL_MS).expect("fits") - 1_000);
    lab.tick();
    assert_eq!(lab.journal.lock().prune_calls, 2);
    let records = lab.records();
    let record = pruned(&lab).next().expect("the prune is journaled");
    assert_eq!(records.last(), Some(&record), "journaled right after the removal");
    let RecordBody::JournalPruned { from_seq, to_seq, segments, bytes, first_kept_seq, first_kept_hash } = record.body
    else {
        unreachable!()
    };
    // Whole segments, oldest first, down to the cap and no further.
    let first = records.first().expect("records are kept");
    assert_eq!((from_seq, to_seq + 1), (1, first.seq));
    assert_eq!(to_seq % 8, 0, "whole segments");
    assert_eq!((segments, bytes), (to_seq / 8, to_seq * record_bytes));
    let kept = record.seq - first.seq;
    assert!(kept * record_bytes <= MAX_JOURNAL_BYTES, "under the cap after the removal");
    assert!((kept + 8) * record_bytes > MAX_JOURNAL_BYTES, "one segment fewer would still be over it");
    assert!(records.iter().any(|r| matches!(r.body, RecordBody::Checkpoint { .. })), "the newest checkpoint is kept");

    // The record names the first kept record, and the chain verifies from it to the head.
    assert_eq!((first_kept_seq, first_kept_hash.as_deref()), (Some(first.seq), Some(first.hash.as_str())));
    // The activity chart's journal start follows retention.
    let kept_start = r13_model::JournalStart { seq: first.seq, utc_ms: first.at.utc_ms };
    assert_eq!(lab.core.history().journal_start(), Some(kept_start));
    r13_journal::chain::verify_self(first).expect("the first kept record is intact");
    for pair in records.windows(2) {
        if let [prev, next] = pair {
            verify_link(Some(prev), next).expect("the chain holds from the first kept record");
        }
    }
    let trusted = ChainPoint { seq: first.seq, hash: first.hash.clone() };
    let second = records.get(1).expect("more than one record is kept");
    r13_journal::chain::verify_after(&trusted, second).expect("the record after the first kept one follows it");

    // A restart replays what was kept without an error.
    let mut source = lab.journal.clone();
    let rebuilt = rebuild(&mut source, lab.persisted.last().cloned(), Mode::Ask);
    assert_eq!((rebuilt.error, rebuilt.replayed), (None, records.len() as u64));
    assert_eq!(rebuilt.history.journal_start(), Some(kept_start), "the same start on replay");
}

#[test]
fn s13e_retention_runs_sooner_after_many_records_and_a_stopped_run_is_journaled() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 1);
    {
        let mut store = lab.journal.lock();
        store.virtual_record_bytes = MAX_JOURNAL_BYTES / 16;
        store.segment_records = 8;
        store.prune_stops_after = Some(1);
    }
    // Network attempts without a process or an image: no flood budget, a record each.
    let attempt = ObservationKind::NetworkAttempt {
        process: None,
        image: None,
        direction: Some(NetDirection::Outbound),
        protocol: Some(17),
        remote_address: Some("203.0.113.9".to_string()),
        remote_port: Some(53),
        local_port: Some(50_001),
        blocked: true,
        existing_connection: false,
    };
    let before = lab.records().len();
    let burst = usize::try_from(PRUNE_EVERY_RECORDS).expect("fits") - 1;
    for _ in 0..burst {
        lab.observe(SourceId::Wfp, attempt.clone());
    }
    assert!(lab.records().len() - before >= burst, "a record per attempt");
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 1, "one record short of the count");
    // Within the hour: the tick after one more record runs retention.
    lab.observe(SourceId::Wfp, attempt);
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 2);
    let record = lab.records().into_iter().rev().find(|r| matches!(r.body, RecordBody::JournalPruned { .. }));
    let Some(RecordBody::JournalPruned { from_seq, to_seq, segments, .. }) = record.map(|r| r.body) else {
        panic!("a run that stopped after a removal journals what it removed");
    };
    assert_eq!((from_seq, to_seq, segments), (1, 8, 1));
    let stats = lab.core.stats();
    assert_eq!((stats.journal_prunes, stats.prune_errors), (1, 1), "the stop is counted");
    // Not again at the next tick.
    lab.run(1);
    assert_eq!(lab.journal.lock().prune_calls, 2);
}

// ---------------------------------------------------------------------------
// Scenario 14

/// Deterministic generator for the fuzzer.
struct Fuzz(u64);

impl Fuzz {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n.max(1) as u64)).expect("fits")
    }
}

fn valid_messages() -> Vec<ClientMessage> {
    let hostile_subject = SubjectMatch {
        app: AppKey(String::new()),
        sha256: Some("zz".into()),
        signer: Some("\n".into()),
        service: Some("x".repeat(5000)),
    };
    vec![
        ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: "c".into() },
        ClientMessage::Hello { protocol: u32::MAX, challenge: "\u{0}\u{1f}".into() },
        ClientMessage::GetStatus { request: 1, challenge: "s".into() },
        ClientMessage::GetStatus { request: u64::MAX, challenge: "\u{202e}\u{fffd}".into() },
        ClientMessage::GetEvents { request: 2, before_seq: None, limit: 50, filter: EventFilter::default() },
        ClientMessage::GetEvents {
            request: u64::MAX,
            before_seq: Some(0),
            limit: u32::MAX,
            filter: EventFilter {
                capability: Some(Capability::Screen),
                app: Some(AppKey("x".repeat(100_000))),
                min_level: Some(RiskLevel::Suspicious),
                ..Default::default()
            },
        },
        ClientMessage::GetEvents { request: 3, before_seq: Some(u64::MAX), limit: 0, filter: EventFilter::default() },
        ClientMessage::GetActivity {
            request: 4,
            from_utc_ms: i64::MIN,
            to_utc_ms: i64::MAX,
            bucket_ms: 60_000,
            category: None,
        },
        ClientMessage::GetActivity {
            request: 5,
            from_utc_ms: i64::MAX,
            to_utc_ms: i64::MIN,
            bucket_ms: 0,
            category: None,
        },
        ClientMessage::GetActivity {
            request: 6,
            from_utc_ms: T0 + 1,
            to_utc_ms: T0,
            bucket_ms: u32::MAX,
            category: None,
        },
        ClientMessage::GetActivity { request: 7, from_utc_ms: T0, to_utc_ms: T0 + 1, bucket_ms: 1000, category: None },
        ClientMessage::GetActivity {
            request: 8,
            from_utc_ms: i64::MIN,
            to_utc_ms: i64::MIN + 1,
            bucket_ms: 60_000,
            category: None,
        },
        ClientMessage::GetApps { request: 9 },
        ClientMessage::GetRules { request: 10, after: None, limit: 100 },
        ClientMessage::GetSessions { request: 11 },
        ClientMessage::Decide {
            request: 12,
            command: DecisionCommand {
                seq: u64::MAX,
                nonce: "\u{0}".repeat(300),
                policy_version: 0,
                subject: hostile_subject,
                capability: Capability::Screen,
                decision: Decision::Allow,
                term: Term::Until { utc_ms: i64::MIN },
            },
        },
        ClientMessage::RevokeRule { request: 13, rule: RuleId(u64::MAX), policy_version: u64::MAX },
        ClientMessage::RevokeRule { request: 14, rule: RuleId(0), policy_version: 0 },
    ]
}

fn raw_corpus() -> Vec<Vec<u8>> {
    let mut corpus: Vec<Vec<u8>> = [
        "",
        " ",
        "{",
        "null",
        "[]",
        "[1,2]",
        "{}",
        "\"hello\"",
        "{\"type\":\"hello\"}",
        "{\"type\":\"hello\",\"protocol\":1,\"challenge\":\"x\",\"extra\":1}",
        "{\"type\":\"hello\",\"protocol\":1,\"challenge\":\"x\",\"protocol\":2}",
        "{\"type\":\"get_status\",\"request\":-1,\"challenge\":\"x\"}",
        "{\"type\":\"get_status\",\"request\":1e400,\"challenge\":\"x\"}",
        "{\"type\":\"get_status\",\"request\":18446744073709551616,\"challenge\":\"x\"}",
        "{\"type\":\"get_status\",\"request\":1,\"challenge\":\"\\ud800\"}",
        "{\"type\":\"get_status\",\"request\":1,\"challenge\":[\"x\"]}",
        "{\"type\":\"get_events\",\"request\":1,\"before_seq\":null,\"limit\":10,\"filter\":{\"capability\":\"nope\",\"app\":null,\"min_level\":null}}",
        "{\"type\":\"run_command\",\"cmd\":\"calc\"}",
        "{\"type\":\"get_apps\",\"request\":1} {\"type\":\"get_apps\",\"request\":2}",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    corpus.push(vec![0xff, 0xfe, 0xfd]);
    corpus.push("{\"a\":".repeat(10_000).into_bytes());
    corpus.push("[".repeat(100_000).into_bytes());
    corpus.push(vec![b'a'; MAX_FRAME_BYTES + 1]);
    corpus
}

#[test]
fn s14_no_client_message_can_panic_the_core() {
    let mut lab = Lab::standard(Mode::Strict);
    let editor = editor();
    lab.start_process(&editor);
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let sandboxed = ClientId(3);
    let fresh = ClientId(4);
    let admin = ClientId(9);
    lab.connect(sandboxed, token(1, false, INTEGRITY_LOW, true));
    lab.hello(sandboxed);
    lab.connect(fresh, token(1, false, INTEGRITY_MEDIUM, false));
    lab.admin(admin, 1);
    let clients = [C1, C2, sandboxed, fresh, admin];

    let mut bodies = raw_corpus();
    bodies.extend(valid_messages().iter().map(|m| serde_json::to_vec(m).expect("encodes")));
    for body in &bodies {
        for client in clients {
            lab.advance(70);
            lab.input(Input::ClientMessage { client, body: body.clone() });
        }
    }
    let mut fuzz = Fuzz(0x9e37_79b9_7f4a_7c15);
    let seeds: Vec<Vec<u8>> = bodies.iter().filter(|b| b.len() < 4096 && !b.is_empty()).cloned().collect();
    for _ in 0..3000 {
        let mut body = seeds[fuzz.below(seeds.len())].clone();
        for _ in 0..=fuzz.below(4) {
            let at = fuzz.below(body.len());
            match fuzz.below(4) {
                0 => body[at] ^= 1 << fuzz.below(8),
                1 => body.truncate(at),
                2 => body.insert(at, (fuzz.next() & 0xff) as u8),
                _ => {
                    let end = (at + fuzz.below(16)).min(body.len());
                    let slice = body[at..end].to_vec();
                    body.splice(at..at, slice);
                }
            }
            if body.is_empty() {
                break;
            }
        }
        let client = clients[fuzz.below(clients.len())];
        lab.advance(70);
        lab.input(Input::ClientMessage { client, body });
    }
    assert!(lab.core.stats().bad_frames > 0);
    let fx = lab.send(C1, &ClientMessage::GetStatus { request: 1, challenge: "still here".into() });
    assert!(matches!(messages(&fx, C1).first(), Some(ServerMessage::Status { .. })), "{fx:?}");
}

// ---------------------------------------------------------------------------
// Boundaries and other behaviour

#[test]
fn generation_must_be_in_range_and_is_never_zero() {
    let journal = Journal::default();
    for generation in [0, MAX_SAFE_JSON_INT + 1] {
        let started = Core::start(
            config(&journal, Mode::Ask, generation),
            None,
            Box::new(journal.clone()),
            Box::new(journal.clone()),
            Box::new(Rng(1)),
            Timestamp::new(T0, MS),
        );
        assert_eq!(started.err(), Some(StartError::InvalidGeneration { generation }));
    }
    assert!(journal.records().is_empty(), "a refused start writes nothing");
    let lab = Lab::boot(journal.clone(), config(&journal, Mode::Ask, MAX_SAFE_JSON_INT), None, Timestamp::new(T0, MS));
    assert_eq!(lab.core.generation(), MAX_SAFE_JSON_INT);
    assert_eq!(draw_generation(&mut Zeros), 1);
    let mut rng = Rng(5);
    for _ in 0..1000 {
        assert!((1..=MAX_SAFE_JSON_INT).contains(&draw_generation(&mut rng)));
    }
}

#[test]
fn heartbeats_go_to_greeted_clients_every_tick_with_increasing_beats() {
    let mut lab = Lab::standard(Mode::Ask);
    let waiting = ClientId(7);
    lab.connect(waiting, token(1, false, INTEGRITY_MEDIUM, false));
    let fx = lab.run(3);
    for client in [C1, C2] {
        let beats: Vec<u64> = messages(&fx, client).iter().filter_map(|m| heartbeat_of(m).map(|h| h.beat)).collect();
        assert_eq!(beats.len(), 3);
    }
    assert!(messages(&fx, waiting).is_empty(), "no heartbeat before Welcome");
    let heartbeat = last_heartbeat(&fx, C1);
    assert_eq!(heartbeat.journal_seq, lab.records().last().map(|r| r.seq).expect("records"));
    assert_eq!(heartbeat.policy_version, lab.version());
    assert_eq!(heartbeat.mode, Mode::Ask);
    assert_eq!(heartbeat.sources.len(), SourceId::ALL.len());
    for (capability, expected) in [
        (Capability::Net, Enforcement::PreventBefore),
        (Capability::ClipRead, Enforcement::RestrictAfter),
        (Capability::ClipWrite, Enforcement::RestrictAfter),
        (Capability::KbdHook, Enforcement::RestrictAfter),
        (Capability::Remote, Enforcement::Observe),
        (Capability::Screen, Enforcement::None),
        (Capability::Camera, Enforcement::None),
        (Capability::Microphone, Enforcement::None),
        (Capability::Autorun, Enforcement::None),
    ] {
        assert_eq!(enforcement(&heartbeat, capability), expected, "{capability:?}");
    }
    lab.sensor(SourceId::Wfp, SensorSignal::Stopped { reason: reason::STOPPED.into() });
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(enforcement(&heartbeat, Capability::Net), Enforcement::None);
    assert_eq!(
        enforcement(&heartbeat, Capability::ClipRead),
        Enforcement::Warn,
        "without the network lever only a warning"
    );
}

#[test]
fn without_network_restriction_no_restriction_is_offered() {
    let mut lab = Lab::new(Mode::Ask);
    lab.subscribe(&[SourceId::Win32kClipboard, SourceId::KernelProcess]);
    lab.client(C1, 1);
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    assert_eq!(prompt.offers, after_offers(Capability::ClipRead, Enforcement::None, false, &boot()));
    assert!(prompt.offers.iter().all(|o| o.decision == Decision::Allow));
    // The restriction the build would offer is listed as withheld, with the
    // filtering platform's own reason: it was never subscribed.
    let withheld = WithheldOffer {
        capability: Capability::Net,
        decision: Decision::Deny,
        reason: reason::NOT_SUBSCRIBED.to_string(),
    };
    assert_eq!(prompt.withheld, vec![withheld]);
}

#[test]
fn a_failed_filtering_platform_withholds_the_restriction_with_its_reason() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.sensor(SourceId::Wfp, SensorSignal::Failed { reason: reason::WFP_ENGINE_UNAVAILABLE.into() });
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    assert!(prompt.offers.iter().all(|o| o.capability != Capability::Net));
    let reasons: Vec<_> =
        prompt.withheld.iter().map(|w| (w.capability, w.decision, w.reason.as_str())).collect::<Vec<_>>();
    assert_eq!(reasons, vec![(Capability::Net, Decision::Deny, reason::WFP_ENGINE_UNAVAILABLE)]);

    // Once the platform works again nothing is withheld.
    lab.sensor(SourceId::Wfp, SensorSignal::Subscribed);
    let browser = browser();
    lab.start_process(&browser);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&browser, 2));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    assert!(prompt.offers.iter().any(|o| o.capability == Capability::Net));
    assert!(prompt.withheld.is_empty());
}

#[test]
fn rate_limit_allows_exactly_the_burst_and_refills() {
    let mut lab = Lab::standard(Mode::Ask);
    let client = ClientId(8);
    lab.connect(client, token(1, false, INTEGRITY_MEDIUM, false));
    lab.hello(client);
    let status = ClientMessage::GetStatus { request: 1, challenge: "s".into() };
    for _ in 0..63 {
        assert!(matches!(messages(&lab.send(client, &status), client).first(), Some(ServerMessage::Status { .. })));
    }
    assert_eq!(error(&lab.send(client, &status), client), Some(IpcErrorCode::RateLimited));
    lab.advance(62);
    assert_eq!(error(&lab.send(client, &status), client), Some(IpcErrorCode::RateLimited), "62 ms is not a token");
    lab.advance(1);
    assert!(matches!(messages(&lab.send(client, &status), client).first(), Some(ServerMessage::Status { .. })));
    assert_eq!(lab.core.stats().rate_limited, 2);
}

#[test]
fn the_client_table_is_capped() {
    let mut lab = Lab::standard(Mode::Ask);
    for id in 100..(100 + MAX_CLIENTS as u64 - 2) {
        assert!(lab.connect(ClientId(id), token(1, false, INTEGRITY_MEDIUM, false)).is_empty());
    }
    assert_eq!(lab.core.gauges().clients, MAX_CLIENTS);
    let fx = lab.connect(ClientId(999), token(1, false, INTEGRITY_MEDIUM, false));
    assert!(matches!(fx.as_slice(), [Effect::Disconnect { reason: DisconnectReason::TooManyClients, .. }]));
    assert_eq!(lab.core.gauges().clients, MAX_CLIENTS);
    lab.input(Input::ClientGone { client: ClientId(100) });
    assert!(lab.connect(ClientId(1000), token(1, false, INTEGRITY_MEDIUM, false)).is_empty());
}

#[test]
fn a_prompt_expires_exactly_at_its_ttl() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    let ttl = i64::try_from(PROMPT_TTL_MS).expect("small");
    assert_eq!(prompt.expires_utc_ms, lab.now.utc_ms + ttl);
    lab.advance(ttl - 1);
    assert!(closed(&lab.tick(), C1).is_empty());
    lab.advance(1);
    assert_eq!(closed(&lab.tick(), C1), vec![(prompt.seq, PromptClosedReason::Expired)]);
    let fx = lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    assert_eq!(result(&fx, C1).1, Some(IpcErrorCode::Replay));
}

#[test]
fn an_answer_after_the_expiry_but_before_the_sweep_is_expired() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&editor, 1)), C1).pop().expect("prompt");
    lab.advance(i64::try_from(PROMPT_TTL_MS).expect("small"));
    let fx = lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    assert_eq!(result(&fx, C1).1, Some(IpcErrorCode::Expired));
    assert_eq!(closed(&fx, C1), vec![(prompt.seq, PromptClosedReason::Expired)]);
}

#[test]
fn checkpoints_are_written_at_the_interval() {
    let mut lab = Lab::standard(Mode::Ask);
    let interval = i64::try_from(CHECKPOINT_INTERVAL_MS).expect("small");
    let count = |lab: &Lab| lab.records().iter().filter(|r| matches!(r.body, RecordBody::Checkpoint { .. })).count();
    lab.advance(interval - 1);
    lab.tick();
    assert_eq!(count(&lab), 0);
    lab.advance(1);
    let fx = lab.tick();
    assert_eq!(count(&lab), 1);
    assert!(events(&fx, C1).iter().any(|r| matches!(r.body, RecordBody::Checkpoint { .. })), "a system record");
    lab.advance(interval - 1);
    lab.tick();
    assert_eq!(count(&lab), 1);
}

#[test]
fn short_start_up_gaps_are_not_journaled_longer_ones_are() {
    for (delay, journaled) in [(START_GAP_IGNORE_MS - 1, false), (START_GAP_IGNORE_MS, true)] {
        let mut lab = Lab::new(Mode::Ask);
        lab.advance(delay);
        lab.sensor(SourceId::Wts, SensorSignal::Subscribed);
        let gap = lab
            .records()
            .iter()
            .any(|r| matches!(kind_of(r), Some(ObservationKind::CoverageGap { source: SourceId::Wts, .. })));
        assert_eq!(gap, journaled, "delay {delay}");
    }
}

#[test]
fn self_tests_run_after_subscription_and_canaries_are_not_user_events() {
    let journal = Journal::default();
    let mut cfg = config(&journal, Mode::Ask, 99);
    cfg.selftest_sources = vec![SourceId::Win32kClipboard];
    let mut lab = Lab::boot(journal, cfg, None, Timestamp::new(T0, MS));
    lab.subscribe(&SENSORS);
    lab.client(C1, 1);
    let (source, test) = *lab.selftests.first().expect("a test right after subscription");
    assert_eq!(source, SourceId::Win32kClipboard);
    let canary = pkey(4100, T0);
    let report = SensorSignal::SelfTest { test, canaries: vec![canary], report: SelfTestReport::Performed };
    lab.sensor(source, report);
    lab.advance(1_500);
    let call = ClipboardCall::Read { caller: canary, owner: None, sequence: 1, at: filetime(lab.now.utc_ms) };
    let fx = lab.sensor(source, SensorSignal::ClipboardCall(call));
    let passed = lab.records().into_iter().find_map(|r| match kind_of(&r) {
        Some(ObservationKind::SelfTest { source, passed }) => Some((*source, *passed)),
        _ => None,
    });
    assert_eq!(passed, Some((SourceId::Win32kClipboard, true)));
    assert!(events(&fx, C1).iter().any(|r| matches!(kind_of(r), Some(ObservationKind::SelfTest { .. }))));
    lab.run(6);
    assert!(lab.records().iter().all(|r| !matches!(kind_of(r), Some(ObservationKind::ClipboardRead { .. }))));
    assert_eq!(lab.core.stats().canary_observations, 1);

    // The next test is due after the interval; without delivery it fails.
    lab.run(60);
    let (_, next) = *lab.selftests.last().expect("a second test");
    assert!(next > test);
    lab.sensor(source, SensorSignal::SelfTest { test: next, canaries: vec![], report: SelfTestReport::Performed });
    lab.run(6);
    let failed =
        lab.records().into_iter().any(|r| matches!(kind_of(&r), Some(ObservationKind::SelfTest { passed: false, .. })));
    assert!(failed, "no delivery within the deadline fails the test");
}

#[test]
fn a_process_started_by_the_service_is_a_canary() {
    let mut lab = Lab::standard(Mode::Ask);
    let canary = pkey(4200, T0);
    let records = lab.records().len();
    lab.observe(
        SourceId::KernelProcess,
        ObservationKind::ProcessStarted {
            process: canary,
            parent: Some(pkey(4000, T0 - 3_600_000)),
            creator: Some(pkey(4000, T0 - 3_600_000)),
            image: r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".into(),
            session: 0,
        },
    );
    lab.observe(
        SourceId::Win32kClipboard,
        ObservationKind::ClipboardRead { caller: canary, owner: None, sequence: 1, calls: 1 },
    );
    assert_eq!(lab.records().len(), records);
    assert_eq!(lab.core.stats().canary_observations, 2);
}

#[test]
fn a_declared_service_parent_cannot_hide_another_programs_detections() {
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = clipper();
    let service = pkey(4000, T0 - 3_600_000);
    lab.observe(
        SourceId::KernelProcess,
        ObservationKind::ProcessStarted {
            process: hostile.key,
            parent: Some(service),
            creator: Some(editor().key),
            image: hostile.image.clone(),
            session: hostile.session,
        },
    );
    lab.resolve(IdentityQuery::Process(hostile.key), Some(hostile.resolution()));
    let fx = lab.observe(SourceId::Win32kClipboard, read(&hostile, 1));
    assert_eq!(prompts(&fx, C1).len(), 1);
    assert_eq!(lab.core.stats().canary_observations, 0);
    assert_eq!(reads_of(&lab.records(), &hostile).len(), 1);
}

#[test]
fn a_passed_canary_does_not_clear_an_unknown_event_schema() {
    let journal = Journal::default();
    let mut cfg = config(&journal, Mode::Ask, 99);
    cfg.selftest_sources = vec![SourceId::Win32kKeyboard];
    let mut lab = Lab::boot(journal, cfg, None, Timestamp::new(T0, MS));
    lab.subscribe(&SENSORS);
    lab.client(C1, 1);
    let source = SourceId::Win32kKeyboard;
    lab.sensor(source, SensorSignal::Integrity { ok: false, reason: reason::ETW_SCHEMA_MISMATCH.into() });
    let (_, test) = *lab.selftests.last().expect("keyboard test");
    lab.sensor(
        source,
        SensorSignal::SelfTest { test, canaries: vec![], report: SelfTestReport::Verified { passed: true } },
    );
    let heartbeat = last_heartbeat(&lab.run(80), C1);
    assert_eq!(
        source_line(&heartbeat, source),
        (SourceState::IntegrityUnverified, reason::ETW_SCHEMA_MISMATCH.into(), 0)
    );
    assert_eq!(enforcement(&heartbeat, Capability::KbdRaw), Enforcement::None);
    lab.sensor(source, SensorSignal::Stopped { reason: reason::ETW_SESSION_STOPPED.into() });
    lab.sensor(source, SensorSignal::Integrity { ok: true, reason: String::new() });
    lab.sensor(source, SensorSignal::Subscribed);
    let (_, test) = *lab.selftests.last().expect("new subscription test");
    lab.sensor(
        source,
        SensorSignal::SelfTest { test, canaries: vec![], report: SelfTestReport::Verified { passed: true } },
    );
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(source_line(&heartbeat, source), (SourceState::Working, reason::OK.into(), 0));
    assert_eq!(enforcement(&heartbeat, Capability::KbdRaw), Enforcement::RestrictAfter);
}

#[test]
fn shutdown_withdraws_prompts_journals_the_stop_and_ignores_later_input() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&editor, 1)), C1).pop().expect("prompt");
    let unknown = clipper();
    lab.started(&unknown);
    let fx = lab.input(Input::Shutdown { reason: StopReason::Requested });
    assert_eq!(closed(&fx, C1), vec![(prompt.seq, PromptClosedReason::Withdrawn)]);
    assert!(matches!(fx.last(), Some(Effect::Stop)));
    assert!(fx.iter().any(|e| matches!(e, Effect::PersistPolicy { .. })));
    let records = lab.records();
    assert!(
        records.iter().any(
            |r| matches!(kind_of(r), Some(ObservationKind::ProcessStarted { process, .. }) if *process == unknown.key)
        ),
        "held observations are journaled"
    );
    assert_eq!(
        records.last().map(|r| &r.body),
        Some(&RecordBody::ServiceStop { reason: reason::SERVICE_STOP_REQUESTED.into() })
    );
    assert!(lab.core.is_stopped());
    assert!(lab.tick().is_empty());
    assert!(lab.observe(SourceId::Win32kClipboard, read(&editor, 2)).is_empty());
}

#[test]
fn a_failing_journal_is_reported_and_recovers() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    lab.journal.lock().fail_appends = true;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    lab.observe(SourceId::Win32kClipboard, read(&editor, 2));
    assert_eq!(lab.core.stats().lost_records, 2);
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    let journal = heartbeat.sources.iter().find(|s| s.source == SourceId::Journal).expect("listed");
    assert_eq!(journal.state, SourceState::Unavailable);
    lab.journal.lock().fail_appends = false;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 3));
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    let journal = heartbeat.sources.iter().find(|s| s.source == SourceId::Journal).expect("listed");
    assert_eq!(journal.state, SourceState::Working);
}

#[test]
fn a_background_journal_failure_is_visible_while_no_new_observations_arrive() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.journal.lock().fail_appends = true;
    lab.input(Input::Sensor {
        source: SourceId::Journal,
        signal: SensorSignal::Failed { reason: reason::JOURNAL_IO.into() },
    });
    let heartbeat = last_heartbeat(&lab.tick(), C1);
    let journal = heartbeat.sources.iter().find(|source| source.source == SourceId::Journal).expect("listed");
    assert_eq!(journal.state, SourceState::Unavailable);
    assert_eq!(journal.reason, reason::JOURNAL_IO);
    assert_eq!(lab.core.stats().lost_records, 1, "only the health transition attempted a write");
}

#[test]
fn known_journal_failure_refuses_policy_changes_without_spending_the_prompt_nonce() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    let tool = tool();
    lab.start_process(&editor);
    lab.start_process(&tool);
    let first = prompts(&lab.observe(SourceId::Win32kClipboard, read(&editor, 1)), C1).pop().expect("first prompt");
    let rule = result(&lab.decide(C1, &first, &first.offers[0], lab.version()), C1).0.expect("stored rule");
    let second = prompts(&lab.observe(SourceId::Win32kClipboard, read(&tool, 2)), C1).pop().expect("second prompt");
    let version = lab.version();
    lab.journal.lock().fail_appends = true;
    lab.input(Input::Sensor {
        source: SourceId::Journal,
        signal: SensorSignal::Failed { reason: reason::JOURNAL_IO.into() },
    });
    assert_eq!(
        result(&lab.decide(C1, &second, &second.offers[0], version), C1),
        (None, Some(IpcErrorCode::Unavailable))
    );
    let revoke = ClientMessage::RevokeRule { request: 3, rule, policy_version: version };
    assert_eq!(result(&lab.send(C1, &revoke), C1), (None, Some(IpcErrorCode::Unavailable)));
    assert_eq!(lab.version(), version);
    assert!(lab.core.policy().rule(rule).is_some(), "storage failure cannot silently remove the old rule");
    lab.journal.lock().fail_appends = false;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 3));
    assert_eq!(
        result(&lab.decide(C1, &second, &second.offers[0], lab.version()), C1).1,
        None,
        "the original nonce survives the refusal"
    );
}

#[test]
fn policy_persistence_effect_reports_when_the_first_policy_write_failed() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&tool, 1)), C1).pop().expect("prompt");
    lab.journal.lock().fail_appends = true;
    let fx = lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    assert!(
        fx.iter().any(|effect| matches!(effect, Effect::PersistPolicy { journaled: false, .. })),
        "the runtime must not treat a missing policy record as a durable fallback"
    );
    assert!(lab.core.stats().lost_records > 0);
}

#[test]
fn revoke_errors_and_success() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&tool, 1)), C1).pop().expect("prompt");
    let restrict = prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("offer");
    let (deny, _) = result(&lab.decide(C1, &prompt, &restrict, lab.version()), C1);
    let deny = deny.expect("rule");
    let revoke = |rule: RuleId, policy_version: u64| ClientMessage::RevokeRule { request: 3, rule, policy_version };

    let fx = lab.send(C1, &revoke(RuleId(999), lab.version()));
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::UnknownReference)));
    let fx = lab.send(C1, &revoke(deny, lab.version() - 1));
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::StalePolicy)));
    let fx = lab.send(C2, &revoke(deny, lab.version()));
    assert_eq!(result(&fx, C2), (None, Some(IpcErrorCode::ElevationRequired)), "another user's restriction");
    let fx = lab.send(C1, &revoke(deny, lab.version()));
    assert_eq!(result(&fx, C1), (Some(deny), None), "the reply names the revoked rule");
    assert_eq!(lab.last_blocked(), Some(&Vec::new()));
    assert!(lab.records().iter().any(
        |r| matches!(&r.body, RecordBody::Policy { change: PolicyChange::RuleRevoked { id, .. } } if *id == deny)
    ));
}

#[test]
fn strict_mode_needs_elevation_to_remove_a_restriction() {
    let mut lab = Lab::standard(Mode::Strict);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let tool = tool();
    lab.start_process(&tool);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&tool, 1)), C1).pop().expect("prompt");
    let restrict = prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("offer");
    let (deny, _) = result(&lab.decide(C1, &prompt, &restrict, lab.version()), C1);
    let deny = deny.expect("rule");
    let revoke = ClientMessage::RevokeRule { request: 3, rule: deny, policy_version: lab.version() };
    assert_eq!(result(&lab.send(C1, &revoke), C1), (None, Some(IpcErrorCode::ElevationRequired)));
    assert_eq!(result(&lab.send(admin, &revoke), admin), (Some(deny), None));
}

#[test]
fn get_events_pages_newest_first_through_ring_and_journal_with_visibility() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let total_sessions = EVENT_RING_RECORDS + 300;
    for index in 0..total_sessions {
        let session = u32::try_from(index % 3).expect("small") + 1;
        let state = if index % 2 == 0 { SessionState::Active } else { SessionState::Idle };
        lab.observe(
            SourceId::Wts,
            ObservationKind::SessionChanged {
                session,
                state,
                remote: false,
                client_address: None,
                seen_at_start: false,
                user_changed: false,
                client_name_changed: false,
            },
        );
    }
    let journal = lab.records();
    assert!(journal.len() > EVENT_RING_RECORDS, "the ring no longer holds everything");

    // The administrator pages through every record.
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let (records, more) = lab.get_events(admin, before, 500);
        assert!(records.len() <= 500);
        seen.extend(records.iter().map(|r| r.seq));
        before = records.last().map(|r| r.seq);
        if !more {
            break;
        }
    }
    let all: Vec<u64> = journal.iter().rev().map(|r| r.seq).collect();
    assert_eq!(seen, all, "every record exactly once, newest first");

    // A session client sees its own session and system records only.
    let (records, more) = lab.get_events(C2, None, 500);
    assert!(more);
    for record in &records {
        match kind_of(record) {
            Some(ObservationKind::SessionChanged { session, .. }) => assert_eq!(*session, 2),
            Some(ObservationKind::SourceStateChanged { .. } | ObservationKind::CoverageGap { .. }) | None => {}
            other => panic!("not visible to session 2: {other:?}"),
        }
    }
    let oldest_page = lab.get_events(C2, Some(10), 500);
    assert!(!oldest_page.1);

    // Limits: exactly `limit` newest records; 0 asks for nothing.
    let (three, more) = lab.get_events(admin, None, 3);
    assert_eq!((three.iter().map(|r| r.seq).collect::<Vec<_>>(), more), (all[..3].to_vec(), true));
    let (none, more) = lab.get_events(admin, None, 0);
    assert!(none.is_empty() && more);

    // A filter that matches nothing pages to the end without a match.
    let filter = EventFilter { capability: Some(Capability::Screen), ..EventFilter::default() };
    let fx = lab.send(admin, &ClientMessage::GetEvents { request: 1, before_seq: None, limit: 500, filter });
    assert!(
        matches!(messages(&fx, admin).first(), Some(ServerMessage::Events { records, more: false, .. }) if records.is_empty())
    );

    // A failing journal is reported when nothing could be served.
    lab.journal.lock().fail_pages = true;
    let fx = lab.send(
        admin,
        &ClientMessage::GetEvents { request: 2, before_seq: Some(5), limit: 10, filter: EventFilter::default() },
    );
    assert_eq!(error(&fx, admin), Some(IpcErrorCode::Internal));
    assert_eq!(lab.core.stats().source_errors, 1);
}

#[test]
fn get_events_stays_within_one_frame() {
    let mut lab = Lab::standard(Mode::Ask);
    for index in 0..8 {
        let address = format!("{index}-{}", "a".repeat(200_000));
        lab.observe(
            SourceId::Wts,
            ObservationKind::SessionChanged {
                session: 1,
                state: SessionState::Active,
                remote: true,
                client_address: Some(address),
                seen_at_start: false,
                user_changed: false,
                client_name_changed: false,
            },
        );
    }
    let (records, more) = lab.get_events(C1, None, 500);
    assert!(more, "the byte budget cut the page");
    assert!(records.len() < 8 && !records.is_empty());
}

#[test]
fn apps_rules_and_sessions_follow_visibility() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 3);
    let editor = editor();
    let other = browser().in_session(2002, 2);
    lab.start_process(&editor);
    lab.start_process(&other);
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    lab.observe(SourceId::Win32kClipboard, read(&other, 2));
    let session = |id: u32| SessionInfo {
        session: id,
        state: SessionState::Active,
        remote: false,
        station: "Console".into(),
        user: None,
        client_name: None,
        client_address: None,
    };
    let fx = lab.input(Input::Sessions { sessions: vec![session(1), session(2)] });
    assert!(
        events(&fx, C1).iter().all(|r| matches!(kind_of(r), Some(ObservationKind::SessionChanged { session: 1, .. })))
    );
    assert!(
        lab.input(Input::Sessions { sessions: vec![session(1), session(2)] }).iter().all(
            |e| !matches!(e, Effect::Send { message, .. } if matches!(message.as_ref(), ServerMessage::Event { .. }))
        ),
        "an unchanged snapshot journals nothing"
    );

    let apps = |lab: &mut Lab, client: ClientId| -> (Vec<AppKey>, u32) {
        let fx = lab.send(client, &ClientMessage::GetApps { request: 1 });
        match messages(&fx, client).pop() {
            Some(ServerMessage::Apps { apps, total, .. }) => (apps.into_iter().map(|a| a.app.key).collect(), total),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(apps(&mut lab, C1), (vec![editor.app.key.clone()], 1));
    assert_eq!(apps(&mut lab, C2), (vec![other.app.key.clone()], 1));
    let (all, total) = apps(&mut lab, admin);
    assert_eq!((all.len(), total), (2, 2), "total is what the viewer may know");
    assert_eq!(usize::try_from(total).ok(), Some(lab.core.dossier().len()));

    let sessions = |lab: &mut Lab, client: ClientId| -> Vec<u32> {
        let fx = lab.send(client, &ClientMessage::GetSessions { request: 1 });
        match messages(&fx, client).pop() {
            Some(ServerMessage::Sessions { sessions, .. }) => sessions.into_iter().map(|s| s.session).collect(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(sessions(&mut lab, C1), vec![1]);
    assert_eq!(sessions(&mut lab, admin), vec![1, 2]);

    let fx = lab.send(C2, &ClientMessage::GetRules { request: 1, after: None, limit: 100 });
    assert!(matches!(messages(&fx, C2).pop(), Some(ServerMessage::Rules { mode: Mode::Ask, .. })));
}

/// The reply to one `GetActivity` from `client`: `Ok((from, buckets))` or
/// the error code.
fn activity_reply(
    lab: &mut Lab,
    client: ClientId,
    from: i64,
    to: i64,
    bucket: u32,
) -> Result<(i64, usize), IpcErrorCode> {
    let message =
        ClientMessage::GetActivity { request: 4, from_utc_ms: from, to_utc_ms: to, bucket_ms: bucket, category: None };
    let fx = lab.send(client, &message);
    match messages(&fx, client).pop() {
        Some(ServerMessage::Activity { from_utc_ms, buckets, .. }) => Ok((from_utc_ms, buckets.len())),
        Some(ServerMessage::Error { error, request }) => {
            assert_eq!(request, Some(4), "the refusal names the request");
            Err(error.code)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn activity_requests_are_validated_and_clipped_by_whole_buckets() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let invalid = Err(IpcErrorCode::InvalidRequest);
    let minute = 60_000i64;

    // Every refusal of the parameters is InvalidRequest.
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + minute, 1_000), invalid, "below one minute");
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + minute, 0), invalid, "zero width");
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + 3 * minute, 90_000), invalid, "not whole minutes");
    assert_eq!(activity_reply(&mut lab, C1, T0 + 59_999, T0 + 2 * minute, 60_000), invalid, "start not on a minute");
    assert_eq!(activity_reply(&mut lab, C1, T0 + minute, T0 + minute, 60_000), invalid, "empty range");
    assert_eq!(activity_reply(&mut lab, C1, T0 + minute, T0, 60_000), invalid, "reversed range");
    let cap = i64::from(MAX_ACTIVITY_BUCKETS);
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + (cap + 1) * minute, 60_000), invalid, "too many buckets");
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + cap * minute, 60_000).map(|(_, n)| n), Ok(1_440), "at the cap");

    // A valid range is answered as asked; `to` need not be on a minute.
    assert_eq!(activity_reply(&mut lab, C1, T0, T0 + 2 * minute - 1, 60_000), Ok((T0, 2)));

    // A range that starts before the retained history is clipped by whole
    // buckets: 10 minutes before the first record, 3-minute buckets, so the
    // answer starts 4 buckets later, 2 minutes after the first record's minute.
    let from = T0 - 10 * minute;
    assert_eq!(activity_reply(&mut lab, C1, from, T0 + 9 * minute, 180_000), Ok((T0 + 2 * minute, 3)));
    // A range wholly before the retained history gets no buckets.
    assert_eq!(activity_reply(&mut lab, C1, from, T0 - minute, 60_000), Ok((T0, 0)));
    // An administrator's index is the whole service's; the same rule holds.
    let admin = ClientId(9);
    lab.admin(admin, 3);
    assert_eq!(activity_reply(&mut lab, admin, from, T0 + 2 * minute, 60_000), Ok((T0, 2)));
    // A session that has no record yet answers zero buckets over the range.
    let other = ClientId(10);
    lab.client(other, 7);
    assert_eq!(activity_reply(&mut lab, other, T0, T0 + 3 * minute, 60_000), Ok((T0, 3)));
}

#[test]
fn a_restricted_record_is_shown_to_administrators_only() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 3);
    // A weak key that nothing can attribute.
    let fx = lab.observe(
        SourceId::Win32kKeyboard,
        ObservationKind::KeyStatePolling {
            process: ProcessKey::weak(777),
            background_calls: 50,
            ms_since_last_key: Some(10),
        },
    );
    assert!(lab.resolves.contains(&IdentityQuery::Process(ProcessKey::weak(777))));
    assert!(events(&fx, C1).is_empty());
    let fx = lab.resolve(IdentityQuery::Process(ProcessKey::weak(777)), None);
    assert_eq!(events(&fx, admin).len(), 1);
    assert!(events(&fx, C1).is_empty() && events(&fx, C2).is_empty());
    assert!(prompts(&fx, admin).is_empty(), "a weak key never prompts");
}

// ---------------------------------------------------------------------------
// Model v3: network attempts waiting for their process

/// Restricts `program`'s network from a clipboard prompt; returns the rule.
fn restrict(lab: &mut Lab, program: &Program, sequence: u32) -> RuleId {
    lab.start_process(program);
    let fx = lab.observe(SourceId::Win32kClipboard, read(program, sequence));
    let prompt = prompts(&fx, C1).pop().expect("a prompt");
    let offer = prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("restrict offer");
    let (rule, code) = result(&lab.decide(C1, &prompt, &offer, lab.version()), C1);
    assert_eq!(code, None);
    rule.expect("the rule")
}

fn drops_of(records: &[JournalRecord]) -> Vec<JournalRecord> {
    records.iter().filter(|r| matches!(kind_of(r), Some(ObservationKind::NetworkAttempt { .. }))).cloned().collect()
}

fn attempt_process(record: &JournalRecord) -> Option<ProcessKey> {
    match kind_of(record) {
        Some(ObservationKind::NetworkAttempt { process, .. }) => *process,
        _ => None,
    }
}

fn drop_of_image(image: &str) -> ObservationKind {
    ObservationKind::NetworkAttempt {
        process: None,
        image: Some(image.to_string()),
        direction: Some(NetDirection::Outbound),
        protocol: Some(6),
        remote_address: Some("203.0.113.7".to_string()),
        remote_port: Some(443),
        local_port: Some(50_000),
        blocked: true,
        existing_connection: false,
    }
}

#[test]
fn a_drop_that_arrives_before_its_process_waits_and_is_attributed() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    restrict(&mut lab, &tool, 1);
    // That instance ends; a new one starts, and its ProcessStarted comes late.
    lab.observe(SourceId::KernelProcess, ObservationKind::ProcessExited { process: tool.key, exit_code: Some(0) });
    lab.advance(1_000);
    let again = tool.clone().in_session(3003, 1);
    let records = lab.records().len();
    let fx = lab.observe(SourceId::Wfp, blocked_drop(&again));
    assert_eq!(lab.records().len(), records, "the drop waits for its process");
    assert!(prompts(&fx, C1).is_empty());
    assert_eq!(lab.core.gauges().awaiting_process, 1);

    lab.advance(800);
    lab.started(&again);
    assert_eq!(lab.core.gauges().awaiting_process, 0, "the new instance settles it");
    assert_eq!(lab.core.stats().reattributed, 1);
    assert!(drops_of(&lab.records()).is_empty(), "now it waits for the instance's identity");
    let fx = lab.resolve(IdentityQuery::Process(again.key), Some(again.resolution()));
    let drop = drops_of(&lab.records()).pop().expect("journaled");
    assert_eq!(attempt_process(&drop), Some(again.key), "attributed to the one instance");
    assert_eq!(session_of(&drop), Some(1));
    assert_eq!(app_of(&drop).map(|a| &a.key), Some(&tool.app.key));
    let verdict = verdict_of(&drop).expect("a verdict");
    assert_eq!((verdict.decision, verdict.enforcement), (Decision::Deny, Enforcement::PreventBefore));
    let prompt = prompts(&fx, C1).pop().expect("a Before prompt in the program's session");
    assert_eq!((prompt.timing, prompt.seq), (PromptTiming::Before, drop.seq));
    assert!(prompt.withheld.is_empty(), "nothing is withheld from a Before prompt");
    assert!(prompts(&fx, C2).is_empty());
    assert!(events(&fx, C1).iter().any(|r| r.seq == drop.seq), "visible in its session");
}

#[test]
fn a_drop_whose_process_never_appears_is_journaled_without_one_at_the_deadline() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 3);
    let tool = tool();
    let image = tool.image.to_lowercase();
    lab.observe(SourceId::Wfp, blocked_drop(&tool));
    assert_eq!(lab.core.gauges().awaiting_process, 1);
    assert!(lab.resolves.contains(&IdentityQuery::Image(image.clone())));

    // The image's identity fills the cache; the drop keeps waiting for its process.
    lab.advance(500);
    let resolution =
        Resolution { process: None, session: None, user_sid: None, visible_window: None, ..tool.resolution() };
    lab.resolve(IdentityQuery::Image(image), Some(resolution));
    assert_eq!(lab.core.gauges().awaiting_process, 1);
    assert!(drops_of(&lab.records()).is_empty());

    let wait = i64::try_from(IDENTITY_WAIT_MS).expect("small");
    lab.advance(wait - 500 - 1);
    lab.tick();
    assert!(drops_of(&lab.records()).is_empty(), "one millisecond before the deadline it still waits");
    lab.advance(1);
    let fx = lab.tick();
    let drop = drops_of(&lab.records()).pop().expect("journaled at the deadline");
    assert_eq!((attempt_process(&drop), session_of(&drop)), (None, None));
    assert_eq!(app_of(&drop).map(|a| &a.key), Some(&tool.app.key), "with the image's identity");
    assert_eq!(lab.core.stats().reattributed, 0);
    assert_eq!(lab.core.gauges().awaiting_process, 0);
    assert!(events(&fx, admin).iter().any(|r| r.seq == drop.seq), "restricted: administrators see it");
    assert!(events(&fx, C1).iter().all(|r| r.seq != drop.seq));
}

#[test]
fn a_drop_with_two_instances_of_its_image_is_not_attributed_and_does_not_wait() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    let twin = tool.clone().in_session(3004, 1);
    lab.start_process(&tool);
    lab.start_process(&twin);
    lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let gauges = lab.core.gauges();
    assert_eq!((gauges.awaiting_process, gauges.pending), (0, 1), "it waits for the image's identity only");
    let image = tool.image.to_lowercase();
    let resolution = Resolution { process: None, session: None, ..tool.resolution() };
    lab.resolve(IdentityQuery::Image(image), Some(resolution));
    let drop = drops_of(&lab.records()).pop().expect("journaled on the answer");
    assert_eq!((attempt_process(&drop), session_of(&drop)), (None, None), "two instances: not attributed");
    assert_eq!(lab.core.stats().reattributed, 0);
}

#[test]
fn drops_waiting_for_their_process_are_capped_and_the_oldest_is_released() {
    let mut lab = Lab::standard(Mode::Ask);
    let image = |n: usize| format!(r"\device\harddiskvolume3\tools\p{n}.exe");
    for n in 0..MAX_AWAITING_PROCESS {
        lab.observe(SourceId::Wfp, drop_of_image(&image(n)));
    }
    assert_eq!(lab.core.gauges().awaiting_process, MAX_AWAITING_PROCESS);
    assert!(drops_of(&lab.records()).is_empty());
    let forced = lab.core.gauges().forced_releases;

    lab.observe(SourceId::Wfp, drop_of_image(&image(MAX_AWAITING_PROCESS)));
    assert_eq!(lab.core.gauges().awaiting_process, MAX_AWAITING_PROCESS, "still at the cap");
    assert_eq!(lab.core.gauges().forced_releases, forced + 1);
    let released = drops_of(&lab.records());
    assert_eq!(released.len(), 1, "exactly one was pushed out");
    assert!(
        matches!(kind_of(&released[0]), Some(ObservationKind::NetworkAttempt { image: Some(i), process: None, .. }) if *i == image(0))
    );
}

// ---------------------------------------------------------------------------
// Lost events

fn loss_gap(lab: &Lab, of: SourceId) -> Option<(i64, i64, Option<u64>, String)> {
    lab.records().into_iter().find_map(|r| match kind_of(&r) {
        Some(ObservationKind::CoverageGap { source, from_utc_ms, to_utc_ms, lost_events, reason: why })
            if *source == of && lost_events.is_some() =>
        {
            Some((*from_utc_ms, *to_utc_ms, *lost_events, why.clone()))
        }
        _ => None,
    })
}

#[test]
fn lost_events_make_the_source_partial_and_journal_a_partial_gap_since_the_previous_check() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.advance(5_000);
    lab.sensor(SourceId::Win32kClipboard, SensorSignal::EventsLost { total: 0 });
    let records = lab.records().len();
    lab.advance(500);
    lab.sensor(SourceId::Win32kClipboard, SensorSignal::EventsLost { total: 0 });
    assert_eq!(lab.records().len(), records, "a check without growth journals nothing");
    let previous_check = lab.now.utc_ms;
    lab.advance(500);
    let fx = lab.sensor(SourceId::Win32kClipboard, SensorSignal::EventsLost { total: 7 });
    let detected = lab.now.utc_ms;
    let gap = loss_gap(&lab, SourceId::Win32kClipboard).expect("a loss gap");
    assert_eq!(gap, (previous_check, detected, Some(7), reason::ETW_EVENTS_LOST.to_string()));
    assert!(
        events(&fx, C2).iter().any(|r| matches!(kind_of(r), Some(ObservationKind::CoverageGap { .. }))),
        "a system record"
    );

    let heartbeat = last_heartbeat(&lab.run(1), C1);
    let clipboard = heartbeat.sources.iter().find(|s| s.source == SourceId::Win32kClipboard).expect("listed");
    assert_eq!(
        (clipboard.state, clipboard.reason.as_str(), clipboard.lost_events),
        (SourceState::Partial, reason::ETW_EVENTS_LOST, 7)
    );
    assert_eq!(enforcement(&heartbeat, Capability::ClipRead), Enforcement::RestrictAfter, "partial still delivers");
    let (_, coverage, _) = lab.activity(C1, T0, lab.now.utc_ms + 60_000);
    assert!(
        coverage.iter().any(|span| span.source == SourceId::Win32kClipboard
            && span.state == SourceState::Partial
            && span.from_utc_ms <= previous_check
            && span.to_utc_ms >= detected),
        "the loss interval is partial, not unavailable: {coverage:?}"
    );

    // A source that is not ETW uses `events_lost`.
    lab.sensor(SourceId::Wfp, SensorSignal::EventsLost { total: 0 });
    let checked = lab.now.utc_ms;
    lab.advance(500);
    lab.sensor(SourceId::Wfp, SensorSignal::EventsLost { total: 3 });
    assert_eq!(
        loss_gap(&lab, SourceId::Wfp),
        Some((checked, lab.now.utc_ms, Some(3), reason::EVENTS_LOST.to_string()))
    );
}

// ---------------------------------------------------------------------------
// Model v3: prompts after Welcome, failed appends, paging, scopes, sessions

#[test]
fn open_prompts_are_sent_again_right_after_welcome_to_clients_that_may_see_them() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    let prompt = prompts(&lab.observe(SourceId::Win32kClipboard, read(&editor, 1)), C1).pop().expect("prompt");

    let late = ClientId(11);
    lab.connect(late, token(1, false, INTEGRITY_MEDIUM, false));
    let fx = lab.hello(late);
    assert!(matches!(messages(&fx, late).first(), Some(ServerMessage::Welcome { .. })), "Welcome comes first");
    let again = prompts(&fx, late);
    assert_eq!(again.len(), 1);
    assert_eq!((again[0].seq, &again[0].subject, again[0].timing), (prompt.seq, &prompt.subject, prompt.timing));

    let stranger = ClientId(12);
    lab.connect(stranger, token(2, false, INTEGRITY_MEDIUM, false));
    assert!(prompts(&lab.hello(stranger), stranger).is_empty(), "another session's prompt is not sent");

    let fx = lab.decide(late, &again[0], &again[0].offers[0], lab.version());
    assert_eq!(result(&fx, late).1, None, "the re-sent prompt can be answered");
    assert_eq!(closed(&fx, C1), vec![(prompt.seq, PromptClosedReason::Answered)]);
}

#[test]
fn a_failed_append_changes_nothing_in_memory_and_the_dossier_follows_the_journal() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let replayed = |lab: &Lab| {
        let mut source = lab.journal.clone();
        format!("{:?}", rebuild(&mut source, None, Mode::Ask).dossier)
    };
    assert_eq!(format!("{:?}", lab.core.dossier()), replayed(&lab));
    let history = lab.core.history().clone();

    lab.journal.lock().fail_appends = true;
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 2));
    assert!(events(&fx, C1).is_empty() && prompts(&fx, C1).is_empty(), "nothing is pushed");
    lab.observe(SourceId::Win32kClipboard, read(&editor, 3));
    let stats = lab.core.stats();
    assert_eq!((stats.lost_records, stats.dossier_rebuilds), (2, 1), "rebuilt once, at the first failure");
    assert_eq!(format!("{:?}", lab.core.dossier()), replayed(&lab), "the dossier holds stored records only");
    assert!(lab.core.history() == &history, "ring, activity counts and directory are unchanged");
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    let journal = heartbeat.sources.iter().find(|s| s.source == SourceId::Journal).expect("listed");
    assert_eq!((journal.state, journal.reason.as_str()), (SourceState::Unavailable, reason::JOURNAL_IO));

    lab.journal.lock().fail_appends = false;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 4));
    assert_eq!(reads_of(&lab.records(), &editor).len(), 2);
    assert_eq!(format!("{:?}", lab.core.dossier()), replayed(&lab), "a stored record is applied as a replay does");
    assert_eq!(lab.core.stats().dossier_rebuilds, 1);
}

/// A valid policy snapshot with rules 1..=`count`. `wide` rules use every
/// text field at its maximum size (about 2.3 KB of JSON each).
fn snapshot_with_rules(count: u64, wide: bool) -> PolicySnapshot {
    let mut snapshot = PolicyStore::new(Mode::Ask).snapshot();
    let pad = |n: usize| "x".repeat(n);
    snapshot.rules = (1..=count)
        .map(|id| Rule {
            id: RuleId(id),
            subject: SubjectMatch {
                app: AppKey(if wide {
                    format!(r"c:\tools\{id:05}-{}", pad(1000))
                } else {
                    format!(r"c:\tools\p{id}.exe")
                }),
                sha256: Some("ab".repeat(32)),
                signer: wide.then(|| pad(256)),
                service: wide.then(|| pad(256)),
            },
            capability: Capability::ClipRead,
            decision: Decision::Allow,
            term: Term::Forever,
            created_utc_ms: T0 - 1_000,
            // Wide rules: an administrator of another account made them for
            // every user, so every client sees them.
            created_by: Actor { sid: if wide { pad(256) } else { sid(1) }, session: 1, elevated: wide },
            origin_seq: None,
            note: wide.then(|| pad(256)),
            scope: if wide { RuleScope::Machine } else { RuleScope::User },
        })
        .collect();
    snapshot.next_id = count + 1;
    // A snapshot's version never lags its next rule id.
    snapshot.version = count + 1;
    snapshot
}

fn lab_with_rules(snapshot: PolicySnapshot) -> Lab {
    let journal = Journal::default();
    let cfg = config(&journal, Mode::Ask, 0x55);
    let mut lab = Lab::boot(journal, cfg, Some(snapshot), Timestamp::new(T0, MS));
    assert_eq!(lab.report.policy_origin, PolicyOrigin::Snapshot, "the snapshot is valid");
    lab.client(C1, 1);
    lab
}

fn rules_page(
    lab: &mut Lab,
    client: ClientId,
    after: Option<RuleId>,
    limit: u32,
) -> Result<(Vec<RuleId>, bool), IpcErrorCode> {
    let fx = lab.send(client, &ClientMessage::GetRules { request: 6, after, limit });
    match messages(&fx, client).pop() {
        Some(ServerMessage::Rules { rules, more, .. }) => Ok((rules.into_iter().map(|r| r.id).collect(), more)),
        Some(ServerMessage::Error { error, .. }) => Err(error.code),
        other => panic!("{other:?}"),
    }
}

fn rule_ids(range: std::ops::RangeInclusive<u64>) -> Vec<RuleId> {
    range.map(RuleId).collect()
}

#[test]
fn rules_are_paged_by_id_after_the_cursor_within_the_limit() {
    let mut lab = lab_with_rules(snapshot_with_rules(5, false));
    assert_eq!(rules_page(&mut lab, C1, None, 2), Ok((rule_ids(1..=2), true)));
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(2)), 2), Ok((rule_ids(3..=4), true)));
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(4)), 2), Ok((rule_ids(5..=5), false)));
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(5)), 2), Ok((Vec::new(), false)));
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(3)), 100), Ok((rule_ids(4..=5), false)), "after is exclusive");
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(0)), 5), Ok((rule_ids(1..=5), false)));
    assert_eq!(rules_page(&mut lab, C1, None, 0), Err(IpcErrorCode::InvalidRequest), "limit 0");
    assert_eq!(lab.core.stats().rules_truncated, 0);
}

#[test]
fn a_rules_page_holds_at_most_the_protocol_cap() {
    let max = u64::from(MAX_RULES_PER_REPLY);
    let mut lab = lab_with_rules(snapshot_with_rules(max + 1, false));
    assert_eq!(rules_page(&mut lab, C1, None, u32::MAX), Ok((rule_ids(1..=max), true)));
    assert_eq!(rules_page(&mut lab, C1, Some(RuleId(max)), u32::MAX), Ok((rule_ids(max + 1..=max + 1), false)));
    assert_eq!(lab.core.stats().rules_truncated, 0, "the cap is not a frame-budget cut");
}

#[test]
fn the_frame_budget_cuts_a_rules_page_and_paging_reaches_every_rule() {
    let max = u64::from(MAX_RULES_PER_REPLY);
    let mut lab = lab_with_rules(snapshot_with_rules(max, true));
    let (first, more) = rules_page(&mut lab, C1, None, MAX_RULES_PER_REPLY).expect("a page");
    assert!(more && !first.is_empty() && first.len() < 500, "cut at {}", first.len());
    assert_eq!(lab.core.stats().rules_truncated, 1);
    // The reply carries the rules as the client sees them: the creator of
    // another account as `another_user`.
    let encoded: usize = lab
        .core
        .policy()
        .rules()
        .iter()
        .take(first.len() + 1)
        .map(|rule| Rule { created_by: rule.created_by.as_seen_by(&sid(1)), ..rule.clone() })
        .map(|rule| serde_json::to_string(&rule).expect("encodes").len() + 1)
        .sum();
    assert!(encoded - 1 > MAX_LIST_REPLY_BYTES, "one more rule would not have fitted");
    let mut seen = first;
    let mut pages = 1;
    loop {
        let (page, more) = rules_page(&mut lab, C1, seen.last().copied(), MAX_RULES_PER_REPLY).expect("a page");
        seen.extend(page);
        pages += 1;
        if !more {
            break;
        }
    }
    assert_eq!(seen, rule_ids(1..=max), "every rule exactly once, ascending");
    assert_eq!(pages, 2);
}

#[test]
fn a_pruned_journal_replays_every_record_with_the_scope_it_had_live() {
    let mut lab = Lab::standard(Mode::Ask);
    busy_run(&mut lab);
    let records = lab.records();
    let live: BTreeMap<u64, Scope> = lab.core.history().ring().iter().map(|e| (e.record.seq, e.scope)).collect();
    // Retention removed everything up to the last process record: the
    // directory a replay builds knows none of the processes.
    let cut = records
        .iter()
        .rposition(|r| matches!(kind_of(r), Some(ObservationKind::ProcessStarted { .. })))
        .expect("process records")
        + 1;
    let mut pruned = History::new();
    let mut compared = 0;
    let mut sessions = BTreeSet::new();
    for record in records.get(cut..).expect("a suffix") {
        let scope = pruned.on_record(record);
        assert_eq!(scope, History::scope_of(record));
        if let Some(live) = live.get(&record.seq) {
            assert_eq!(scope, *live, "record {}: {:?}", record.seq, record.body);
            compared += 1;
        }
        if let Scope::Session(session) = scope {
            sessions.insert(session);
        }
    }
    assert!(compared > 10, "compared {compared}");
    assert!(sessions.contains(&1) && sessions.contains(&2), "records keep their sessions: {sessions:?}");
}

#[test]
fn a_session_missing_from_the_next_snapshot_is_journaled_as_ended() {
    let mut lab = Lab::standard(Mode::Ask);
    let info = |id: u32| SessionInfo {
        session: id,
        state: SessionState::Active,
        remote: id == 2,
        station: format!("Station#{id}"),
        user: None,
        client_name: None,
        client_address: (id == 2).then(|| "198.51.100.9".to_string()),
    };
    lab.input(Input::Sessions { sessions: vec![info(1), info(2)] });
    let fx = lab.input(Input::Sessions { sessions: vec![info(1)] });
    let changes: Vec<_> = events(&fx, C2)
        .into_iter()
        .filter_map(|r| match &r.body {
            RecordBody::Observation {
                observation:
                    Observation {
                        evidence,
                        kind: ObservationKind::SessionChanged { session, state, remote, client_address, .. },
                        ..
                    },
                ..
            } => Some((*session, *state, *remote, client_address.clone(), *evidence)),
            _ => None,
        })
        .collect();
    assert_eq!(
        changes,
        vec![(2, SessionState::Ended, true, Some("198.51.100.9".to_string()), Evidence::Derived)],
        "an end is inferred from two snapshots"
    );
    assert!(events(&fx, C1).is_empty(), "session 2's record is not shown to session 1");
    let fx = lab.input(Input::Sessions { sessions: vec![info(1)] });
    assert!(events(&fx, C2).is_empty(), "ended once");
}

#[test]
fn a_failed_wts_snapshot_and_recovery_preserve_sessions_without_a_false_end() {
    let mut lab = Lab::standard(Mode::Ask);
    let remote = SessionInfo {
        session: 2,
        state: SessionState::Active,
        remote: true,
        station: "RDP-Tcp#0".to_string(),
        user: None,
        client_name: None,
        client_address: Some("198.51.100.9".to_string()),
    };
    lab.input(Input::Sessions { sessions: vec![remote.clone()] });

    // The poller rejects an incomplete snapshot and the supervisor reports
    // failure, without publishing a shortened Input::Sessions.
    let failed = lab.input(Input::Sensor {
        source: SourceId::Wts,
        signal: SensorSignal::Failed { reason: reason::WTS_OS_ERROR.to_string() },
    });
    assert!(session_changes(&events(&failed, C2)).is_empty());
    let subscribed = lab.input(Input::Sensor { source: SourceId::Wts, signal: SensorSignal::Subscribed });
    assert!(session_changes(&events(&subscribed, C2)).is_empty());
    let recovered = lab.input(Input::Sessions { sessions: vec![remote] });
    assert!(session_changes(&events(&recovered, C2)).is_empty(), "the previous session map survives the retry");

    // A later complete empty snapshot still supplies real evidence of end.
    let ended = lab.input(Input::Sessions { sessions: Vec::new() });
    assert_eq!(session_changes(&events(&ended, C2)), [(2, SessionState::Ended, Evidence::Derived, [false; 3])]);
}

/// The `SessionChanged` records of `records`: session, state, evidence and
/// the flags (seen at start, user changed, client name changed).
fn session_changes(records: &[JournalRecord]) -> Vec<(u32, SessionState, Evidence, [bool; 3])> {
    records
        .iter()
        .filter_map(|r| match &r.body {
            RecordBody::Observation {
                observation:
                    Observation {
                        evidence,
                        kind:
                            ObservationKind::SessionChanged {
                                session,
                                state,
                                seen_at_start,
                                user_changed,
                                client_name_changed,
                                ..
                            },
                        ..
                    },
                ..
            } => Some((*session, *state, *evidence, [*seen_at_start, *user_changed, *client_name_changed])),
            _ => None,
        })
        .collect()
}

#[test]
fn the_first_snapshot_is_seen_at_start_and_name_changes_are_journaled_without_names() {
    let mut lab = Lab::standard(Mode::Ask);
    let info = |id: u32, user: Option<&str>, client: Option<&str>| SessionInfo {
        session: id,
        state: SessionState::Active,
        remote: id == 2,
        station: format!("Station#{id}"),
        user: user.map(str::to_string),
        client_name: client.map(str::to_string),
        client_address: (id == 2).then(|| "198.51.100.9".to_string()),
    };
    let before = lab.records().len();
    lab.input(Input::Sessions { sessions: vec![info(0, None, None), info(1, Some("alice"), None)] });
    let first = session_changes(&lab.records()[before..]);
    assert_eq!(
        first,
        vec![
            (0, SessionState::Active, Evidence::Observed, [true, false, false]),
            (1, SessionState::Active, Evidence::Observed, [true, false, false]),
        ],
        "sessions that existed when the service started are not new logons"
    );

    // A session that appears later is new; one whose user or client changes is journaled.
    let before = lab.records().len();
    lab.input(Input::Sessions {
        sessions: vec![info(0, None, None), info(1, Some("bob"), None), info(2, Some("carol"), Some("HOST-A"))],
    });
    let second = session_changes(&lab.records()[before..]);
    assert_eq!(
        second,
        vec![
            (1, SessionState::Active, Evidence::Observed, [false, true, false]),
            (2, SessionState::Active, Evidence::Observed, [false, false, false]),
        ]
    );
    let before = lab.records().len();
    lab.input(Input::Sessions {
        sessions: vec![info(0, None, None), info(1, Some("bob"), None), info(2, Some("carol"), Some("HOST-B"))],
    });
    assert_eq!(
        session_changes(&lab.records()[before..]),
        vec![(2, SessionState::Active, Evidence::Observed, [false, false, true])]
    );
    // Nothing changed: nothing journaled.
    let before = lab.records().len();
    lab.input(Input::Sessions {
        sessions: vec![info(0, None, None), info(1, Some("bob"), None), info(2, Some("carol"), Some("HOST-B"))],
    });
    assert!(session_changes(&lab.records()[before..]).is_empty());
    // Names are never journaled.
    let text = serde_json::to_string(&lab.records()).expect("encodes");
    for name in ["alice", "bob", "carol", "HOST-A", "HOST-B"] {
        assert!(!text.contains(name), "{name} journaled");
    }
}

#[test]
fn an_empty_session_snapshot_does_not_make_a_later_remote_logon_a_startup_session() {
    for initially_empty in [true, false] {
        let mut lab = Lab::standard(Mode::Ask);
        let session = |id| SessionInfo {
            session: id,
            state: SessionState::Active,
            remote: true,
            station: "RDP-Tcp#1".into(),
            user: None,
            client_name: None,
            client_address: Some("198.51.100.9".into()),
        };
        if !initially_empty {
            lab.input(Input::Sessions { sessions: vec![session(1)] });
        }
        lab.input(Input::Sessions { sessions: Vec::new() });
        let before = lab.records().len();
        lab.input(Input::Sessions { sessions: vec![session(2)] });
        assert_eq!(
            session_changes(&lab.records()[before..]),
            vec![(2, SessionState::Active, Evidence::Observed, [false, false, false])],
            "a successful empty snapshot is a baseline too; initially_empty={initially_empty}"
        );
    }
}

// ---------------------------------------------------------------------------
// Model v4: inbound drops of other filters, port scans, minute summaries

const LAN_GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 1));
const LAN_SCANNER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 7, 9));

/// An address of the documentation range `203.0.113.0/24` (scope internet).
fn internet(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, n))
}

/// A TCP drop from source port 40 000, a port no rule treats specially.
fn inbound(lab: &Lab, remote: IpAddr, port: u16, filter: InboundFilter) -> InboundDrop {
    InboundDrop { at: lab.now, remote, remote_port: Some(40_000), protocol: Some(6), local_port: Some(port), filter }
}

/// A drop with the given protocol and ports, by the port-scanning prevention filter.
fn inbound_from_port(lab: &Lab, remote: IpAddr, protocol: u8, remote_port: u16, local_port: u16) -> InboundDrop {
    InboundDrop {
        at: lab.now,
        remote,
        remote_port: Some(remote_port),
        protocol: Some(protocol),
        local_port: Some(local_port),
        filter: InboundFilter::PortScanPrevention,
    }
}

fn drops(lab: &mut Lab, drops: Vec<InboundDrop>) -> Vec<Effect> {
    lab.sensor(SourceId::WfpInbound, SensorSignal::InboundDrops { drops })
}

fn risk_of(record: &JournalRecord) -> Option<RiskLevel> {
    match &record.body {
        RecordBody::Observation { risk, .. } => risk.as_ref().map(|risk| risk.level),
        _ => None,
    }
}

fn scans(records: &[JournalRecord]) -> Vec<(NetScope, String)> {
    records
        .iter()
        .filter_map(|r| match kind_of(r) {
            Some(ObservationKind::PortScan { scope, remote_address, .. }) => Some((*scope, remote_address.clone())),
            _ => None,
        })
        .collect()
}

/// `(from_utc_ms, drops, remotes, lan, internet, scan prevention, firewall, suppressed)` of every summary.
type SummaryRow = (i64, u32, u32, u32, u32, u32, u32, u32);

fn summaries(records: &[JournalRecord]) -> Vec<SummaryRow> {
    records
        .iter()
        .filter_map(|r| match kind_of(r) {
            Some(ObservationKind::InboundSummary {
                from_utc_ms,
                to_utc_ms,
                drops,
                remotes,
                lan_drops,
                internet_drops,
                scan_prevention_drops,
                firewall_drops,
                suppressed_alerts,
                reply_shaped_drops,
            }) => {
                assert_eq!(*to_utc_ms, *from_utc_ms + 60_000, "a whole minute");
                assert!(reply_shaped_drops <= drops, "a subset of the drops");
                Some((
                    *from_utc_ms,
                    *drops,
                    *remotes,
                    *lan_drops,
                    *internet_drops,
                    *scan_prevention_drops,
                    *firewall_drops,
                    *suppressed_alerts,
                ))
            }
            _ => None,
        })
        .collect()
}

/// `(from_utc_ms, drops, reply_shaped_drops)` of every summary.
fn reply_shaped_rows(records: &[JournalRecord]) -> Vec<(i64, u32, u32)> {
    records
        .iter()
        .filter_map(|r| match kind_of(r) {
            Some(ObservationKind::InboundSummary { from_utc_ms, drops, reply_shaped_drops, .. }) => {
                Some((*from_utc_ms, *drops, *reply_shaped_drops))
            }
            _ => None,
        })
        .collect()
}

fn wfp_inbound(heartbeat: &Heartbeat) -> (SourceState, String) {
    let source = heartbeat.sources.iter().find(|s| s.source == SourceId::WfpInbound).expect("listed");
    (source.state, source.reason.clone())
}

#[test]
fn a_lan_scan_is_a_suspicious_system_record_without_a_prompt_and_the_gateway_is_not_a_scanner() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    lab.input(Input::Gateways { addresses: vec![LAN_GATEWAY] });
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;

    let batch: Vec<InboundDrop> = [22, 135, 139, 445]
        .into_iter()
        .flat_map(|port| {
            [
                inbound(&lab, LAN_GATEWAY, port, InboundFilter::OtherFilter),
                inbound(&lab, LAN_SCANNER, port, InboundFilter::PortScanPrevention),
            ]
        })
        .collect();
    let fx = drops(&mut lab, batch);

    let journaled = scans(&lab.records());
    assert_eq!(journaled, vec![(NetScope::Lan, LAN_SCANNER.to_string())], "the gateway is allowlisted");
    let record = lab.records().into_iter().find(|r| matches!(kind_of(r), Some(ObservationKind::PortScan { .. })));
    let record = record.expect("a port scan record");
    assert_eq!(risk_of(&record), Some(RiskLevel::Suspicious));
    assert_eq!((session_of(&record), verdict_of(&record), app_of(&record)), (None, None, None));
    match &record.body {
        RecordBody::Observation { observation, .. } => {
            assert_eq!((observation.source, observation.evidence), (SourceId::WfpInbound, Evidence::Derived));
        }
        other => panic!("not an observation: {other:?}"),
    }
    for client in [C1, C2] {
        assert!(prompts(&fx, client).is_empty(), "nothing to decide about a remote");
        assert_eq!(scans(&events(&fx, client)).len(), 1, "every session sees the system record");
    }
    assert_eq!(lab.core.inbound_stats().lan_scans, 1);

    // The minute is summarised by the tick after its end and the grace.
    lab.advance(minute + 60_000 + SUMMARY_GRACE_MS - 1 - lab.now.utc_ms);
    lab.tick();
    assert!(summaries(&lab.records()).is_empty(), "not before the grace");
    lab.advance(1);
    let fx = lab.tick();
    assert_eq!(summaries(&lab.records()), vec![(minute, 8, 2, 8, 0, 4, 4, 0)]);
    assert_eq!(summaries(&events(&fx, C1)).len(), 1);
    let summary = lab.records().into_iter().last().expect("the summary");
    assert_eq!(risk_of(&summary), Some(RiskLevel::Info));
    lab.run(120);
    assert_eq!(summaries(&lab.records()).len(), 1, "a minute without drops has no record");

    // A late drop of the summarised minute is not counted.
    let mut late = inbound(&lab, LAN_SCANNER, 3389, InboundFilter::OtherFilter);
    late.at = Timestamp::new(minute + 30_000, late.at.mono_ns);
    drops(&mut lab, vec![late]);
    assert_eq!(lab.core.inbound_stats().late_drops, 1);
    lab.input(Input::Shutdown { reason: StopReason::Requested });
    assert_eq!(summaries(&lab.records()).len(), 1, "nothing open at shutdown");
}

#[test]
fn internet_scans_beyond_sixty_an_hour_are_counted_in_the_summary_and_do_not_touch_the_lan_cap() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    // 31 remotes sweep 15 ports: two alerts each (the sequential test at the
    // fourth refused port, the sweep at the fifteenth), 62 in all.
    let batch: Vec<InboundDrop> = (1..=31)
        .flat_map(|n| (1..=15).map(move |port| (n, port)))
        .map(|(n, port)| inbound(&lab, internet(n), 1000 + port, InboundFilter::PortScanPrevention))
        .collect();
    drops(&mut lab, batch);
    let journaled = scans(&lab.records());
    assert_eq!(journaled.len(), INTERNET_SCANS_PER_HOUR);
    assert!(journaled.iter().all(|(scope, _)| *scope == NetScope::Internet));
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.internet_scans, stats.suppressed, stats.suppressed_late), (60, 2, 0));
    let record = lab.records().into_iter().rfind(|r| matches!(kind_of(r), Some(ObservationKind::PortScan { .. })));
    assert_eq!(risk_of(&record.expect("a scan")), Some(RiskLevel::Info), "internet scans are history only");

    // The local network has its own cap, untouched by the internet's.
    let batch: Vec<InboundDrop> =
        (1..=4).map(|port| inbound(&lab, LAN_SCANNER, port, InboundFilter::OtherFilter)).collect();
    drops(&mut lab, batch);
    assert_eq!(scans(&lab.records()).iter().filter(|(scope, _)| *scope == NetScope::Lan).count(), 1);

    lab.run(66);
    assert_eq!(summaries(&lab.records()), vec![(minute, 469, 32, 4, 465, 465, 4, 2)]);

    // Tokens come back one hour after they were spent.
    lab.advance(3_600_000);
    let batch: Vec<InboundDrop> =
        (1..=4).map(|port| inbound(&lab, internet(77), port, InboundFilter::OtherFilter)).collect();
    drops(&mut lab, batch);
    assert_eq!(scans(&lab.records()).len(), 62, "60 internet + 1 lan + 1 after the hour");
}

#[test]
fn the_keywords_decide_between_working_and_partial_and_a_failure_is_unavailable() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: 0x0000_0003 });
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(wfp_inbound(&heartbeat), (SourceState::Partial, reason::WFP_SCAN_EVENTS_OFF.to_string()));
    assert_eq!(lab.core.net_event_keywords(), Some(0x0000_0003));

    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: 0x0000_0023 });
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(wfp_inbound(&heartbeat).0, SourceState::Working);

    lab.sensor(SourceId::WfpInbound, SensorSignal::Failed { reason: reason::WFP_ENGINE_UNAVAILABLE.to_string() });
    let heartbeat = last_heartbeat(&lab.run(1), C1);
    assert_eq!(wfp_inbound(&heartbeat), (SourceState::Unavailable, reason::WFP_ENGINE_UNAVAILABLE.to_string()));
}

// ---------------------------------------------------------------------------
// Model v4b: reply-shaped inbound drops

#[test]
fn late_replies_of_one_internet_server_to_many_ephemeral_ports_are_no_port_scan() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    // One resolver and server: DNS answers (UDP from 53), TCP segments from
    // 443, STUN answers from 3478 and 19302, to 120 distinct ephemeral ports
    // in one minute; without the rule this is a sweep and a scanner twice over.
    let sources = [(17, 53), (6, 443), (17, 3478), (17, 19302), (6, 5349), (17, 123)];
    let batch: Vec<InboundDrop> = (0..120u16)
        .map(|n| {
            let (protocol, port) = sources[usize::from(n) % sources.len()];
            inbound_from_port(&lab, internet(53), protocol, port, 49_152 + n * 100)
        })
        .collect();
    let fx = drops(&mut lab, batch);
    assert!(scans(&lab.records()).is_empty(), "no PortScan record");
    for client in [C1, C2] {
        assert!(scans(&events(&fx, client)).is_empty());
    }
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.drops, stats.reply_shaped, stats.internet_scans, stats.suppressed), (120, 120, 0, 0));

    lab.run(66);
    assert_eq!(summaries(&lab.records()), vec![(minute, 120, 1, 0, 120, 120, 0, 0)], "every drop still counted");
    assert_eq!(reply_shaped_rows(&lab.records()), vec![(minute, 120, 120)]);
    let stored =
        lab.records().into_iter().rfind(|r| matches!(kind_of(r), Some(ObservationKind::InboundSummary { .. })));
    let json = serde_json::to_string(&stored.expect("a summary")).unwrap();
    assert!(json.contains(r#""suppressed_alerts":0,"reply_shaped_drops":120}"#), "the last field: {json}");
}

#[test]
fn probes_of_low_ports_are_a_port_scan_whatever_the_source_port() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    // `--source-port 53` against ports below the dynamic range: fed as usual.
    let batch: Vec<InboundDrop> = [22u16, 135, 139, 445, 3389, 5985, 8080, 49_151]
        .into_iter()
        .map(|port| inbound_from_port(&lab, internet(66), 6, 53, port))
        .collect();
    drops(&mut lab, batch);
    assert_eq!(scans(&lab.records()), vec![(NetScope::Internet, internet(66).to_string())]);
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.reply_shaped, stats.internet_scans), (0, 1));

    // The same remote from port 53 to dynamic ports only: the price of the
    // rule, counted but never fed.
    lab.advance(1_000);
    let batch: Vec<InboundDrop> =
        (0..40u16).map(|n| inbound_from_port(&lab, internet(67), 6, 53, 49_152 + n)).collect();
    drops(&mut lab, batch);
    assert_eq!(scans(&lab.records()).len(), 1, "a source-port-53 scan of the dynamic range is not reported");
    lab.run(66);
    assert_eq!(reply_shaped_rows(&lab.records()), vec![(minute, 48, 40)]);
    // An all-zero count is not written: the record of a minute without
    // reply-shaped drops is stored as before model v4b.
    let mut quiet = Lab::standard(Mode::Ask);
    quiet.subscribe(&[SourceId::WfpInbound]);
    let probe = inbound(&quiet, internet(9), 445, InboundFilter::OtherFilter);
    drops(&mut quiet, vec![probe]);
    quiet.run(66);
    let stored =
        quiet.records().into_iter().rfind(|r| matches!(kind_of(r), Some(ObservationKind::InboundSummary { .. })));
    let json = serde_json::to_string(&stored.expect("a summary")).unwrap();
    assert!(!json.contains("reply_shaped"), "{json}");
    assert!(json.contains(r#""suppressed_alerts":0}"#), "{json}");
}

#[test]
fn mixed_traffic_counts_replies_and_reports_the_probes() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    let resolver = internet(1);
    let prober = internet(2);
    let mut batch = Vec::new();
    for n in 0..10u16 {
        // Late answers of the resolver to ephemeral ports ...
        batch.push(inbound_from_port(&lab, resolver, 17, 53, 50_000 + n));
        // ... the prober's probes of low ports from a high source port ...
        batch.push(inbound_from_port(&lab, prober, 6, 40_000 + n, 1_000 + n));
        // ... and look-alikes that are fed: a high source port to an
        // ephemeral port, and a well-known source port to a registered port.
        batch.push(inbound_from_port(&lab, internet(3), 6, 8_080, 50_100 + n));
        batch.push(inbound_from_port(&lab, internet(4), 17, 123, 20_000 + n));
    }
    // A drop without a remote port is fed (port 0 is never reply-shaped).
    let mut unreported = inbound_from_port(&lab, internet(5), 17, 53, 50_200);
    unreported.remote_port = None;
    batch.push(unreported);
    drops(&mut lab, batch);

    let mut reported: Vec<String> = scans(&lab.records()).into_iter().map(|(_, remote)| remote).collect();
    reported.sort();
    reported.dedup();
    assert_eq!(reported, vec![prober.to_string(), internet(3).to_string(), internet(4).to_string()]);
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.drops, stats.reply_shaped, stats.incomplete), (41, 10, 0));
    lab.run(66);
    assert_eq!(summaries(&lab.records()), vec![(minute, 41, 5, 0, 41, 41, 0, 0)]);
    assert_eq!(reply_shaped_rows(&lab.records()), vec![(minute, 41, 10)]);
}

// ---------------------------------------------------------------------------
// Model v4: `ctl scan-events`

fn control_actor() -> Actor {
    Actor { sid: sid(1), session: 1, elevated: true }
}

fn setting_request(control: u64, action: ScanEventsAction) -> SettingRequest {
    SettingRequest { control: ControlId(control), actor: control_actor(), action }
}

fn setting_changes(records: &[JournalRecord]) -> Vec<(String, String, String, Actor)> {
    records
        .iter()
        .filter_map(|r| match &r.body {
            RecordBody::SystemSettingChanged { setting, before, after, by } => {
                Some((setting.clone(), before.clone(), after.clone(), by.clone()))
            }
            _ => None,
        })
        .collect()
}

/// Runs one request through its three steps with the given facts and, when
/// the core asks for it, the given outcome of the plan. Returns the plan
/// carried out (if any) and the reply.
fn scan_events(
    lab: &mut Lab,
    request: SettingRequest,
    facts: SettingFacts,
    applied: SettingApplied,
) -> (Option<SettingPlan>, ScanEventsReply) {
    let replies = lab.control_replies.len();
    lab.input(Input::ScanEvents { request: request.clone() });
    assert_eq!(lab.setting_reads.last(), Some(&request), "step 1 asks for the facts");
    let applies = lab.setting_applies.len();
    lab.input(Input::SettingRead { request: request.clone(), facts: facts.clone() });
    let plan = if lab.setting_applies.len() > applies {
        let (asked, echoed, plan) = lab.setting_applies.last().cloned().expect("an apply");
        assert_eq!((&asked, &echoed), (&request, &facts));
        lab.input(Input::SettingApplied { request: request.clone(), facts, plan, applied });
        Some(plan)
    } else {
        None
    };
    assert_eq!(lab.control_replies.len(), replies + 1, "exactly one reply");
    let (control, reply) = lab.control_replies.last().cloned().expect("a reply");
    assert_eq!(control, request.control);
    (plan, reply)
}

#[test]
fn enable_then_disable_journal_both_changes_by_the_requesting_administrator() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let other_bits = 0x0000_0003;

    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Status),
        SettingFacts { keywords: Ok(other_bits), saved_original: Ok(None) },
        SettingApplied::default(),
    );
    assert_eq!(plan, None);
    assert_eq!(
        (reply.result.clone(), reply.keywords, reply.saved_original),
        (Ok(ScanEventsOutcome::Status), Some(3), None)
    );
    let health = reply.wfp_inbound.expect("health");
    assert_eq!((health.state, health.reason.as_str()), (SourceState::Partial, reason::WFP_SCAN_EVENTS_OFF));

    let on = other_bits | PORT_SCAN_BIT;
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(2, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(other_bits), saved_original: Ok(None) },
        SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Done { before: other_bits, after: on }),
            unsaved: None,
            removed: None,
        },
    );
    assert_eq!(
        plan,
        Some(SettingPlan { save_original: Some(other_bits), set_port_scan_bit: Some(true), remove_saved: false })
    );
    assert_eq!(reply.result, Ok(ScanEventsOutcome::Enabled));
    assert_eq!(
        (reply.change, reply.keywords, reply.saved_original),
        (Some((other_bits, on)), Some(on), Some(other_bits))
    );
    let changes = setting_changes(&lab.records());
    let expected =
        ("wfp.net_event_keywords".to_string(), "0x00000003".to_string(), "0x00000023".to_string(), control_actor());
    assert_eq!(changes, vec![expected]);
    let seq = lab.records().iter().rfind(|r| matches!(r.body, RecordBody::SystemSettingChanged { .. })).map(|r| r.seq);
    assert_eq!(reply.journal_seq, seq);
    assert_eq!(reply.wfp_inbound.expect("health").state, SourceState::Working);
    assert_eq!(lab.core.net_event_keywords(), Some(on));

    // Enabling again changes nothing and journals nothing.
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(3, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(other_bits)) },
        SettingApplied::default(),
    );
    assert_eq!((plan, reply.result), (None, Ok(ScanEventsOutcome::AlreadyOn)));
    assert_eq!(setting_changes(&lab.records()).len(), 1);

    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(4, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(other_bits)) },
        SettingApplied {
            saved: None,
            write: Some(WriteOutcome::Done { before: on, after: other_bits }),
            unsaved: None,
            removed: Some(Ok(())),
        },
    );
    assert_eq!(plan, Some(SettingPlan { save_original: None, set_port_scan_bit: Some(false), remove_saved: true }));
    assert_eq!(
        (reply.result, reply.change, reply.saved_original),
        (Ok(ScanEventsOutcome::Disabled), Some((on, other_bits)), None)
    );
    let changes = setting_changes(&lab.records());
    assert_eq!(changes.len(), 2);
    assert_eq!(
        (changes[1].1.as_str(), changes[1].2.as_str(), &changes[1].3),
        ("0x00000023", "0x00000003", &control_actor())
    );
    let health = reply.wfp_inbound.expect("health");
    assert_eq!((health.state, health.reason.as_str()), (SourceState::Partial, reason::WFP_SCAN_EVENTS_OFF));
}

#[test]
fn disable_without_the_saved_original_is_refused_and_journals_nothing() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(PORT_SCAN_BIT), saved_original: Ok(None) },
        SettingApplied::default(),
    );
    assert_eq!(plan, None, "nothing is carried out");
    assert_eq!(reply.result, Err(SettingError::NoSavedOriginal));
    assert_eq!(reply.keywords, Some(PORT_SCAN_BIT));
    assert!(setting_changes(&lab.records()).is_empty());

    // An unreadable saved file refuses enable and disable alike.
    for (control, action) in [(2, ScanEventsAction::Enable), (3, ScanEventsAction::Disable)] {
        let (plan, reply) = scan_events(
            &mut lab,
            setting_request(control, action),
            SettingFacts { keywords: Ok(0), saved_original: Err("not json".to_string()) },
            SettingApplied::default(),
        );
        assert_eq!(plan, None);
        assert_eq!(reply.result, Err(SettingError::SavedUnreadable { detail: "not json".to_string() }));
        assert_eq!(reply.saved_problem.as_deref(), Some("not json"));
    }
    assert!(setting_changes(&lab.records()).is_empty());
}

#[test]
fn a_change_the_journal_refuses_is_answered_as_not_journaled_and_a_mismatch_is_not_journaled() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    lab.journal.lock().fail_appends = true;
    let (_, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(0), saved_original: Ok(None) },
        SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Done { before: 0, after: PORT_SCAN_BIT }),
            unsaved: None,
            removed: None,
        },
    );
    assert_eq!(
        (reply.result, reply.change, reply.journal_seq),
        (Err(SettingError::NotJournaled), Some((0, 0x20)), None)
    );
    lab.journal.lock().fail_appends = false;

    let (_, reply) = scan_events(
        &mut lab,
        setting_request(2, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(PORT_SCAN_BIT), saved_original: Ok(Some(0)) },
        SettingApplied {
            write: Some(WriteOutcome::Mismatch { expected: 0, found: 0x60 }),
            ..SettingApplied::default()
        },
    );
    assert_eq!(reply.result, Err(SettingError::ReadBackMismatch { expected: 0, found: 0x60 }));
    assert_eq!((reply.keywords, reply.saved_original, reply.change), (Some(0x60), Some(0), None));
    assert!(setting_changes(&lab.records()).is_empty());
}

fn enabled_by_radar13(before: u32) -> SettingApplied {
    SettingApplied {
        saved: Some(SaveOutcome::Written),
        write: Some(WriteOutcome::Done { before, after: before | PORT_SCAN_BIT }),
        ..SettingApplied::default()
    }
}

#[test]
fn a_planted_saved_original_does_not_let_disable_clear_a_bit_radar13_did_not_set() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let on = 0x03 | PORT_SCAN_BIT;

    // Someone else set the bit and wrote a saved original into the data directory.
    assert_eq!(lab.core.bit_provenance(), BitProvenance::Unknown);
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(0x03)) },
        SettingApplied::default(),
    );
    assert_eq!(plan, None, "nothing is carried out");
    assert_eq!(reply.result, Err(SettingError::NotSetByRadar13));
    assert_eq!(reply.result.as_ref().map_err(SettingError::code), Err("not_set_by_radar13"));
    assert_eq!((reply.keywords, reply.saved_original), (Some(on), Some(0x03)));
    assert!(setting_changes(&lab.records()).is_empty());

    // RADAR-13 sets the bit; someone else clears it and sets it again.
    let (_, reply) = scan_events(
        &mut lab,
        setting_request(2, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(0x03), saved_original: Ok(None) },
        enabled_by_radar13(0x03),
    );
    assert_eq!(reply.result, Ok(ScanEventsOutcome::Enabled));
    assert_eq!(lab.core.bit_provenance(), BitProvenance::SetByRadar13);
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: 0x03 });
    assert_eq!(lab.core.bit_provenance(), BitProvenance::Unknown, "the bit RADAR-13 set is gone");
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: on });
    assert_eq!(lab.core.bit_provenance(), BitProvenance::Unknown, "a bit seen later is someone else's");
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(3, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(0x03)) },
        SettingApplied::default(),
    );
    assert_eq!((plan, reply.result), (None, Err(SettingError::NotSetByRadar13)));
    assert_eq!(setting_changes(&lab.records()).len(), 1, "only the enable");

    // A saved original with the bit is not RADAR-13's either.
    let (plan, reply) = scan_events(
        &mut lab,
        setting_request(4, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(on)) },
        SettingApplied::default(),
    );
    assert_eq!(plan, None);
    assert_eq!(reply.result.as_ref().map_err(SettingError::code), Err("saved_unreadable"));
}

#[test]
fn the_journal_tells_a_restarted_service_whether_radar13_set_the_bit() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let (_, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(0), saved_original: Ok(None) },
        enabled_by_radar13(0),
    );
    assert_eq!(reply.result, Ok(ScanEventsOutcome::Enabled));
    lab.input(Input::Shutdown { reason: StopReason::Requested });

    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def1);
    let mut next = Lab::boot(journal, cfg, None, Timestamp::new(lab.now.utc_ms + 60_000, MS));
    assert_eq!(next.core.bit_provenance(), BitProvenance::SetByRadar13, "from the journaled change");
    next.subscribe(&[SourceId::WfpInbound]);
    let (plan, reply) = scan_events(
        &mut next,
        setting_request(1, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(PORT_SCAN_BIT), saved_original: Ok(Some(0)) },
        SettingApplied {
            write: Some(WriteOutcome::Done { before: PORT_SCAN_BIT, after: 0 }),
            removed: Some(Ok(())),
            ..SettingApplied::default()
        },
    );
    assert_eq!(plan.and_then(|plan| plan.set_port_scan_bit), Some(false));
    assert_eq!(reply.result, Ok(ScanEventsOutcome::Disabled));
    next.input(Input::Shutdown { reason: StopReason::Requested });

    // The newest change cleared the bit: a third run knows of no claim.
    let journal = next.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def2);
    let third = Lab::boot(journal.clone(), cfg, None, Timestamp::new(next.now.utc_ms + 60_000, MS));
    assert_eq!(third.core.bit_provenance(), BitProvenance::Unknown);

    // A replay that stops before the end proves nothing about the bit now.
    let records = journal.records();
    let set = records.iter().position(|r| matches!(r.body, RecordBody::SystemSettingChanged { .. }));
    let through_set = records[..=set.expect("the enable")].to_vec();
    let mut whole = Truncated { records: through_set.clone(), fail: false };
    assert_eq!(rebuild(&mut whole, None, Mode::Ask).provenance, BitProvenance::SetByRadar13);
    let mut cut = Truncated { records: through_set, fail: true };
    assert_eq!(rebuild(&mut cut, None, Mode::Ask).provenance, BitProvenance::Unknown);
}

/// A journal whose replay visits `records` and then fails when `fail`.
struct Truncated {
    records: Vec<JournalRecord>,
    fail: bool,
}

impl RecordSource for Truncated {
    fn page(
        &mut self,
        _: Option<u64>,
        _: PageLimit,
        _: &mut dyn FnMut(&JournalRecord) -> bool,
    ) -> Result<Page, StoreError> {
        Err(StoreError { code: reason::JOURNAL_IO.to_string() })
    }

    fn replay(&mut self, visit: &mut dyn FnMut(&JournalRecord)) -> Result<(), StoreError> {
        for record in &self.records {
            visit(record);
        }
        if self.fail { Err(StoreError { code: reason::JOURNAL_IO.to_string() }) } else { Ok(()) }
    }
}

#[test]
fn an_unconfirmed_write_is_journaled_once_a_later_read_confirms_it() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let on = 0x03 | PORT_SCAN_BIT;
    let code = reason::WFP_ENGINE_UNAVAILABLE.to_string();
    let (_, reply) = scan_events(
        &mut lab,
        setting_request(1, ScanEventsAction::Enable),
        SettingFacts { keywords: Ok(0x03), saved_original: Ok(None) },
        SettingApplied {
            saved: Some(SaveOutcome::Written),
            write: Some(WriteOutcome::Unconfirmed { before: 0x03, written: on, code: code.clone() }),
            ..SettingApplied::default()
        },
    );
    assert_eq!(reply.result, Err(SettingError::ReadBackFailed { written: on, code: code.clone() }));
    assert_eq!((reply.change, reply.journal_seq, reply.keywords), (None, None, None));
    assert_eq!(reply.saved_original, Some(0x03));
    assert!(setting_changes(&lab.records()).is_empty(), "no record states a value nobody read back");
    assert_eq!(lab.core.bit_provenance(), BitProvenance::Unknown, "not yet confirmed");

    // The sensor's next check reads the value written: the change is journaled now, once.
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: on });
    let expected =
        ("wfp.net_event_keywords".to_string(), "0x00000003".to_string(), "0x00000023".to_string(), control_actor());
    assert_eq!(setting_changes(&lab.records()), vec![expected]);
    assert_eq!(lab.core.bit_provenance(), BitProvenance::SetByRadar13);
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: on });
    assert_eq!(setting_changes(&lab.records()).len(), 1, "journaled once");

    // An accepted clear ends the claim at once; a read of another value then
    // drops the pending change without a record.
    let (_, reply) = scan_events(
        &mut lab,
        setting_request(2, ScanEventsAction::Disable),
        SettingFacts { keywords: Ok(on), saved_original: Ok(Some(0x03)) },
        SettingApplied {
            write: Some(WriteOutcome::Unconfirmed { before: on, written: 0x03, code: code.clone() }),
            ..SettingApplied::default()
        },
    );
    assert_eq!(reply.result, Err(SettingError::ReadBackFailed { written: 0x03, code }));
    assert_eq!(lab.core.bit_provenance(), BitProvenance::Unknown);
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: on });
    assert_eq!(setting_changes(&lab.records()).len(), 1, "not confirmed: no record");
    lab.sensor(SourceId::WfpInbound, SensorSignal::NetEventKeywords { keywords: 0x03 });
    assert_eq!(setting_changes(&lab.records()).len(), 1, "the pending change was dropped");
}

#[test]
fn a_minute_summarised_at_shutdown_is_not_summarised_again_after_a_quick_restart() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    let first = inbound(&lab, internet(9), 80, InboundFilter::OtherFilter);
    drops(&mut lab, vec![first]);
    lab.input(Input::Shutdown { reason: StopReason::Requested });
    let froms = |records: &[JournalRecord]| summaries(records).iter().map(|row| row.0).collect::<Vec<_>>();
    assert_eq!(froms(&lab.records()), vec![minute]);

    // Two seconds later, within the same minute.
    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def3);
    let mut next = Lab::boot(journal, cfg, None, Timestamp::new(lab.now.utc_ms + 2_000, MS));
    assert_eq!(next.now.utc_ms.div_euclid(60_000) * 60_000, minute);
    next.subscribe(&[SourceId::WfpInbound]);
    let rest = inbound(&next, internet(9), 81, InboundFilter::OtherFilter);
    drops(&mut next, vec![rest]);
    assert_eq!(next.core.inbound_stats().late_drops, 1, "the rest of the summarised minute");
    next.run(70);
    let later = inbound(&next, internet(9), 82, InboundFilter::OtherFilter);
    drops(&mut next, vec![later]);
    next.input(Input::Shutdown { reason: StopReason::Requested });
    assert_eq!(froms(&next.records()), vec![minute, minute + 60_000], "one record per minute");
}

#[test]
fn the_replay_remembers_at_most_a_day_of_summarised_minutes() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let first = inbound(&lab, internet(9), 80, InboundFilter::OtherFilter);
    drops(&mut lab, vec![first]);
    lab.input(Input::Shutdown { reason: StopReason::Requested });
    let template =
        lab.records().into_iter().find(|r| matches!(kind_of(r), Some(ObservationKind::InboundSummary { .. })));
    let template = template.expect("a summary");
    let minutes = MAX_CLOSED_MINUTES as i64 + 10;
    let records: Vec<JournalRecord> = (0..minutes)
        .map(|m| {
            let mut record = template.clone();
            record.seq = m.unsigned_abs() + 1;
            if let RecordBody::Observation { observation, .. } = &mut record.body
                && let ObservationKind::InboundSummary { from_utc_ms, to_utc_ms, .. } = &mut observation.kind
            {
                *from_utc_ms = T0 + m * 60_000;
                *to_utc_ms = *from_utc_ms + 60_000;
            }
            record
        })
        .collect();
    let rebuilt = rebuild(&mut Truncated { records, fail: false }, None, Mode::Ask);
    assert_eq!(rebuilt.summarised_minutes.len(), MAX_CLOSED_MINUTES);
    assert_eq!(rebuilt.summarised_minutes.first(), Some(&(T0 + 10 * 60_000)), "the ten oldest are forgotten");
    assert_eq!(rebuilt.summarised_minutes.last(), Some(&(T0 + (minutes - 1) * 60_000)));
}

#[test]
fn a_port_scan_the_journal_refused_is_raised_again_by_the_next_refused_port() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    lab.journal.lock().fail_appends = true;
    let batch: Vec<InboundDrop> =
        (1..=4).map(|port| inbound(&lab, internet(5), 2000 + port, InboundFilter::PortScanPrevention)).collect();
    drops(&mut lab, batch);
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.internet_scans, stats.scans_lost), (1, 1), "handed to the journal, refused");
    lab.journal.lock().fail_appends = false;
    assert!(scans(&lab.records()).is_empty());

    lab.advance(1_000);
    let next_port = inbound(&lab, internet(5), 2005, InboundFilter::PortScanPrevention);
    drops(&mut lab, vec![next_port]);
    assert_eq!(scans(&lab.records()), vec![(NetScope::Internet, internet(5).to_string())], "not silenced");
    assert_eq!(lab.core.inbound_stats().scans_lost, 1);
}

#[test]
fn lan_scans_from_rotating_addresses_stop_at_their_own_cap() {
    let mut lab = Lab::standard(Mode::Ask);
    lab.subscribe(&[SourceId::WfpInbound]);
    let minute = lab.now.utc_ms.div_euclid(60_000) * 60_000;
    // 61 addresses of one unique-local /64, 15 refused ports each: 122 alerts.
    let rotating = |n: u16| IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 7, 0, 0, 0, n));
    let batch: Vec<InboundDrop> = (1..=61u16)
        .flat_map(|n| (1..=15u16).map(move |port| (n, port)))
        .map(|(n, port)| inbound(&lab, rotating(n), 1000 + port, InboundFilter::OtherFilter))
        .collect();
    drops(&mut lab, batch);
    let journaled = scans(&lab.records());
    assert_eq!(journaled.len(), LAN_SCANS_PER_HOUR);
    assert!(journaled.iter().all(|(scope, _)| *scope == NetScope::Lan));
    let stats = lab.core.inbound_stats();
    assert_eq!((stats.lan_scans, stats.internet_scans, stats.suppressed), (120, 0, 2));
    lab.run(66);
    let rows = summaries(&lab.records());
    assert_eq!((rows[0].0, rows[0].7), (minute, 2), "the excess is in the minute's summary");
}

// ---------------------------------------------------------------------------
// Model v5: keyboard attribution, prompts that are not asked, repeated hooks

const WH_CALLWNDPROC: i32 = 4;
const UIA_MODULE: &str = r"C:\Windows\System32\UIAutomationCore.dll";

/// A `SetWindowsHookEx` call as event 1002 reports it: by PID only.
fn hook(pid: u32, hook_type: i32, module: Option<&str>) -> ObservationKind {
    ObservationKind::WindowsHook {
        process: ProcessKey::weak(pid),
        hook_type,
        module: module.map(str::to_string),
        succeeded: true,
        repeats: None,
    }
}

/// A user-interface automation client: an unsigned program in the user's
/// profile, as the one of the live run.
fn reader() -> Program {
    let app = identity(r"C:\Users\u\AppData\Local\Reader\reader.exe", PathClass::UserProfile, None, 0x55);
    program(1005, r"\Device\HarddiskVolume3\Users\u\AppData\Local\Reader\reader.exe", app, true)
}

/// The window host of the scenarios' own installation.
fn window_host() -> Program {
    let app = identity(r"C:\Program Files\RADAR-13\radar13.exe", PathClass::ProgramFiles, None, 0x66);
    program(1006, r"\Device\HarddiskVolume3\Program Files\RADAR-13\radar13.exe", app, true)
}

/// The `WindowsHook` records of `records`: subject, hook type, repeats, risk level.
fn hook_records(
    records: &[JournalRecord],
) -> Vec<(ProcessKey, i32, Option<r13_model::HookRepeats>, Option<RiskLevel>)> {
    records
        .iter()
        .filter_map(|r| match kind_of(r) {
            Some(ObservationKind::WindowsHook { process, hook_type, repeats, .. }) => {
                Some((*process, *hook_type, *repeats, risk_of(r)))
            }
            _ => None,
        })
        .collect()
}

/// The newest record whose observation is about `subject`'s kind `pick`.
fn last_where(lab: &Lab, pick: impl Fn(&ObservationKind) -> bool) -> JournalRecord {
    lab.records().into_iter().rev().find(|r| kind_of(r).is_some_and(&pick)).expect("a matching record")
}

fn not_asked(record: &JournalRecord) -> Option<String> {
    verdict_of(record).and_then(|verdict| verdict.not_asked)
}

/// Records of level `attention` or above among `records`.
fn alarming(records: &[JournalRecord]) -> usize {
    records.iter().filter(|r| risk_of(r).is_some_and(|level| level >= RiskLevel::Attention)).count()
}

#[test]
fn the_live_run_of_ui_automation_hooks_is_one_info_record_and_one_summary() {
    // The live run: a UI Automation client hooked every thread of one window,
    // again and again: 287 `WH_CALLWNDPROC` calls in one minute, each of them
    // an `attention` record before the change.
    let mut lab = Lab::standard(Mode::Ask);
    let reader = reader();
    lab.start_process(&reader);
    let before = lab.records().len();
    let first_call = lab.now.utc_ms;
    let mut prompted = 0;
    for n in 0..287 {
        if n > 0 {
            lab.advance(209);
            if n % 5 == 0 {
                prompted += prompts(&lab.tick(), C1).len();
            }
        }
        let fx = lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, WH_CALLWNDPROC, Some(UIA_MODULE)));
        prompted += prompts(&fx, C1).len();
    }
    let last_call = lab.now.utc_ms;
    assert_eq!(last_call - first_call, 286 * 209, "within one minute");
    let during = hook_records(&lab.records()[before..]);
    assert_eq!(during, vec![(reader.key, WH_CALLWNDPROC, None, Some(RiskLevel::Info))], "the first call only");
    assert_eq!(lab.core.gauges().hook_groups, 1);

    // Ten minutes without a call close the group at a tick: one summary.
    prompted += prompts(&lab.run(601), C1).len();
    let after = &lab.records()[before..];
    let hooks = hook_records(after);
    let repeats = r13_model::HookRepeats { calls: 286, first_utc_ms: first_call + 209, last_utc_ms: last_call };
    assert_eq!(
        hooks,
        vec![
            (reader.key, WH_CALLWNDPROC, None, Some(RiskLevel::Info)),
            (reader.key, WH_CALLWNDPROC, Some(repeats), Some(RiskLevel::Info)),
        ]
    );
    assert_eq!(prompted, 0, "a hook that cannot see keystrokes is never asked about");
    assert_eq!(alarming(after), 0, "no attention record");
    let summary = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { repeats: Some(_), .. }));
    assert_eq!(summary.at.utc_ms, first_call + 286 * 209 + 601_000, "journaled when it closed");
    assert!(
        matches!(&summary.body, RecordBody::Observation { observation, verdict: None, app: Some(app), session: Some(1), .. }
        if observation.at.utc_ms == last_call && app.path == reader.app.path)
    );
    assert_eq!(lab.core.gauges().hook_groups, 0);

    // The next call after the group closed is a new lead.
    lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, WH_CALLWNDPROC, Some(UIA_MODULE)));
    assert_eq!(hook_records(&lab.records()[before..]).len(), 3);
}

#[test]
fn the_live_run_with_a_keyboard_hook_type_keeps_a_record_per_call() {
    // The same calls with a type that can see keystrokes take the path every
    // hook took before the change: a record per call, none folded, each of
    // level `attention`, until the flood limit drops the rest (64 at once,
    // then 2 a second: 183 of 287 in this minute).
    let mut lab = Lab::standard(Mode::Ask);
    let reader = reader();
    lab.start_process(&reader);
    let before = lab.records().len();
    for n in 0..287 {
        if n > 0 {
            lab.advance(209);
        }
        lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, r13_model::hook::WH_KEYBOARD, Some(UIA_MODULE)));
    }
    lab.run(601);
    let after = &lab.records()[before..];
    let hooks = hook_records(after);
    assert_eq!(hooks.len(), 183);
    assert!(hooks.iter().all(|(process, _, repeats, level)| *process == reader.key
        && repeats.is_none()
        && *level == Some(RiskLevel::Attention)));
    assert_eq!(alarming(after), 183);
    assert_eq!(loss_gap(&lab, SourceId::Win32kKeyboard).and_then(|gap| gap.2), Some(287 - 183), "the rest is a gap");
}

#[test]
fn open_hook_groups_are_summarised_when_the_service_stops() {
    let mut lab = Lab::standard(Mode::Ask);
    let reader = reader();
    lab.start_process(&reader);
    for hook_type in [WH_CALLWNDPROC, 12, WH_CALLWNDPROC, 12, WH_CALLWNDPROC] {
        lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, hook_type, Some(UIA_MODULE)));
        lab.advance(50);
    }
    lab.input(Input::Shutdown { reason: StopReason::Requested });
    let records = lab.records();
    let hooks: Vec<_> =
        hook_records(&records).into_iter().map(|(_, kind, repeats, _)| (kind, repeats.map(|r| r.calls))).collect();
    assert_eq!(hooks, vec![(WH_CALLWNDPROC, None), (12, None), (WH_CALLWNDPROC, Some(2)), (12, Some(1))]);
    let stop = records.iter().position(|r| matches!(r.body, RecordBody::ServiceStop { .. })).expect("stopped");
    assert_eq!(stop, records.len() - 1, "the summaries come before the stop");
}

#[test]
fn keyboard_hooks_are_never_folded_and_prompt_when_the_instance_is_proven() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let before = lab.records().len();
    let mut prompts_seen = Vec::new();
    for hook_type in [r13_model::hook::WH_KEYBOARD_LL, r13_model::hook::WH_KEYBOARD_LL, r13_model::hook::WH_GETMESSAGE]
    {
        let fx = lab.observe(SourceId::Win32kKeyboard, hook(tool.key.pid, hook_type, None));
        prompts_seen.extend(prompts(&fx, C1));
        lab.advance(100);
    }
    let hooks = hook_records(&lab.records()[before..]);
    assert_eq!(hooks.len(), 3, "a record per keyboard hook: {hooks:?}");
    assert!(hooks.iter().all(|(process, _, repeats, _)| *process == tool.key && repeats.is_none()));
    assert_eq!(prompts_seen.len(), 1, "one incident: {prompts_seen:?}");
    assert_eq!(prompts_seen[0].capability, Capability::KbdHook);
    assert_eq!(lab.core.gauges().hook_groups, 0);
}

#[test]
fn a_hook_found_by_the_table_after_a_process_sensor_loss_is_not_asked_about() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    lab.advance(1_000);
    lab.sensor(SourceId::KernelProcess, SensorSignal::EventsLost { total: 0 });
    lab.advance(500);
    lab.sensor(SourceId::KernelProcess, SensorSignal::EventsLost { total: 3 });
    lab.advance(500);
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(tool.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    assert!(prompts(&fx, C1).is_empty(), "an instance the process sensor cannot prove is not asked about");
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(tool.key), "it is still attributed");
    assert_eq!(not_asked(&record).as_deref(), Some(reason::PROMPT_ATTRIBUTION_INEXACT));
    assert_eq!(app_of(&record).map(|app| app.path.as_str()), Some(tool.app.path.as_str()));

    // Long after the loss: an instance the sensor reported since is proven.
    lab.run(90);
    let browser = browser();
    lab.start_process(&browser);
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(browser.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    assert_eq!(prompts(&fx, C1).len(), 1, "reported after the loss, nothing lost since");
    // The one reported before the loss stays unproven.
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(tool.key.pid, r13_model::hook::WH_KEYBOARD, None));
    assert!(prompts(&fx, C1).is_empty());

    // An instance the runtime names (alive, created before the event) needs no table.
    let editor = editor();
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(editor.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    assert!(prompts(&fx, C1).is_empty(), "waits for its identity");
    let fx = lab.resolve(IdentityQuery::Process(ProcessKey::weak(editor.key.pid)), Some(editor.resolution()));
    assert_eq!(prompts(&fx, C1).len(), 1);
    let record =
        last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { process, .. } if *process == editor.key));
    assert_eq!(not_asked(&record), None);

    // An answer without a user SID may come from the runtime's book of exited
    // instances: as good as the table, and this instance was never reported.
    let gone = clipper();
    lab.observe(SourceId::Win32kKeyboard, hook(gone.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    let book = Resolution { user_sid: None, visible_window: None, ..gone.resolution() };
    let fx = lab.resolve(IdentityQuery::Process(ProcessKey::weak(gone.key.pid)), Some(book));
    assert!(prompts(&fx, C1).is_empty());
    let record =
        last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { process, .. } if *process == gone.key));
    assert_eq!(not_asked(&record).as_deref(), Some(reason::PROMPT_ATTRIBUTION_INEXACT), "attributed, not asked");
}

#[test]
fn key_state_polling_is_attributed_when_the_polling_happened() {
    let mut lab = Lab::standard(Mode::Ask);
    let poller = clipper();
    lab.start_process(&poller);
    lab.advance(1_000);
    // The previous key event; the poller polls, then exits; the next key
    // event comes 9 s after the previous one and reports the polling.
    lab.advance(2_000);
    lab.observe(SourceId::KernelProcess, ObservationKind::ProcessExited { process: poller.key, exit_code: Some(0) });
    lab.advance(7_000);
    let polling = |ms: Option<u32>| ObservationKind::KeyStatePolling {
        process: ProcessKey::weak(poller.key.pid),
        background_calls: 40,
        ms_since_last_key: ms,
    };
    let fx = lab.observe(SourceId::Win32kKeyboard, polling(Some(9_000)));
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(poller.key), "the poller that exited");
    assert_eq!(app_of(&record).map(|app| app.path.as_str()), Some(poller.app.path.as_str()));
    assert_eq!(prompts(&fx, C1).len(), 1, "proven by the process sensor");
    assert_eq!(prompts(&fx, C1)[0].capability, Capability::KbdPoll);

    // Without the interval only the delivery time counts: the poller is gone then.
    lab.advance(1_000);
    lab.observe(SourceId::Win32kKeyboard, polling(None));
    lab.resolve(IdentityQuery::Process(ProcessKey::weak(poller.key.pid)), None);
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(ProcessKey::weak(poller.key.pid)));

    // The PID changed hands inside the interval (the poller exited at
    // T0 + 3 s, the next holder was created at T0 + 10.5 s): either instance
    // may have polled.
    let next = Program { key: pkey(poller.key.pid, lab.now.utc_ms - 500), ..tool() };
    lab.started(&next);
    lab.advance(1_000);
    lab.observe(SourceId::Win32kKeyboard, polling(Some(10_000)));
    lab.resolve(IdentityQuery::Process(ProcessKey::weak(poller.key.pid)), Some(next.resolution()));
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(
        kind_of(&record).and_then(ObservationKind::subject),
        Some(ProcessKey::weak(poller.key.pid)),
        "neither the table nor the runtime names one of two holders"
    );

    // An interval in which only the next holder had the PID (from T0 + 7 s):
    // the table, complete since then, names it although it was created inside.
    let fx = lab.observe(SourceId::Win32kKeyboard, polling(Some(5_000)));
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(next.key));
    assert_eq!(not_asked(&record), None);
    assert_eq!(prompts(&fx, C1).len(), 1, "the only holder, proven by the process sensor");
}

#[test]
fn a_raw_input_registration_for_another_device_is_information_only() {
    use r13_model::raw_input::{RIDEV_INPUTSINK, RIDEV_REMOVE};
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let raw = |usage: u16, flags: u32| ObservationKind::RawInputRegistration {
        process: tool.key,
        usage_page: 1,
        usage,
        flags,
        windows: 1,
        visible_windows: 0,
        succeeded: true,
    };
    let before = lab.records().len();
    for (usage, flags) in [(5, RIDEV_INPUTSINK), (2, RIDEV_INPUTSINK), (6, RIDEV_REMOVE)] {
        let fx = lab.observe(SourceId::Win32kKeyboard, raw(usage, flags));
        assert!(prompts(&fx, C1).is_empty(), "usage {usage} flags {flags:#x}");
        lab.advance(100);
    }
    let added = &lab.records()[before..];
    let registrations: Vec<_> = added
        .iter()
        .filter(|r| matches!(kind_of(r), Some(ObservationKind::RawInputRegistration { .. })))
        .map(|r| (risk_of(r), verdict_of(r)))
        .collect();
    assert_eq!(registrations, vec![(Some(RiskLevel::Info), None); 3], "no capability, no verdict");
    let fx = lab.observe(SourceId::Win32kKeyboard, raw(6, RIDEV_INPUTSINK));
    let asked = prompts(&fx, C1);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].capability, Capability::KbdRaw);
}

#[test]
fn own_components_and_own_data_are_journaled_without_a_prompt() {
    let mut lab = Lab::standard(Mode::Ask);
    let host = window_host();
    lab.start_process(&host);
    let own_read = ObservationKind::ClipboardRead { caller: host.key, owner: Some(host.key), sequence: 1, calls: 1 };
    let fx = lab.observe(SourceId::Win32kClipboard, own_read);
    assert!(prompts(&fx, C1).is_empty());
    let record = reads_of(&lab.records(), &host).pop().expect("journaled");
    assert_eq!(not_asked(&record).as_deref(), Some(reason::PROMPT_OWN_COMPONENT));

    // The same file name elsewhere is not a component.
    let lookalike = Program {
        key: pkey(1007, T0 - 60_000),
        image: r"\Device\HarddiskVolume3\Users\u\Downloads\radar13.exe".to_string(),
        app: identity(r"C:\Users\u\Downloads\radar13.exe", PathClass::UserProfile, None, 0x67),
        ..window_host()
    };
    lab.start_process(&lookalike);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&lookalike, 2));
    assert_eq!(prompts(&fx, C1).len(), 1, "matched by its exact path, never by its name");

    // A read of the reader's own data.
    let tool = tool();
    lab.start_process(&tool);
    let own = ObservationKind::ClipboardRead { caller: tool.key, owner: Some(tool.key), sequence: 3, calls: 1 };
    let fx = lab.observe(SourceId::Win32kClipboard, own);
    assert!(prompts(&fx, C1).is_empty());
    let record = reads_of(&lab.records(), &tool).pop().expect("journaled");
    assert_eq!(not_asked(&record).as_deref(), Some(reason::PROMPT_OWN_DATA));
    // Data another program owns is asked about.
    let editor = editor();
    lab.start_process(&editor);
    let other = ObservationKind::ClipboardRead { caller: tool.key, owner: Some(editor.key), sequence: 4, calls: 1 };
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Win32kClipboard, other);
    assert_eq!(prompts(&fx, C1).len(), 1);
}

#[test]
fn an_instance_of_an_own_image_is_asked_about_keyboard_use_and_reads_of_other_data() {
    // A program starts its own instance of the window host (a user may run
    // any file of the installation directory) and runs its code in it: the
    // image is RADAR-13's, the process is not.
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = clipper();
    lab.start_process(&hostile);
    lab.advance(1_000);
    let host = Program { key: pkey(1006, lab.now.utc_ms), ..window_host() };
    lab.observe(
        SourceId::KernelProcess,
        ObservationKind::ProcessStarted {
            process: host.key,
            parent: Some(hostile.key),
            creator: Some(hostile.key),
            image: host.image.clone(),
            session: 1,
        },
    );
    lab.resolve(IdentityQuery::Process(host.key), Some(host.resolution()));
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(host.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    let asked = prompts(&fx, C1);
    assert_eq!(asked.len(), 1, "a keyboard hook is asked about whatever the image");
    assert_eq!(asked[0].capability, Capability::KbdHook);
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
    assert_eq!(not_asked(&record), None);

    let editor = editor();
    lab.start_process(&editor);
    lab.advance(1_000);
    let mut asked = 0;
    for (sequence, owner) in [(9, Some(editor.key)), (10, None)] {
        let read = ObservationKind::ClipboardRead { caller: host.key, owner, sequence, calls: 1 };
        asked += prompts(&lab.observe(SourceId::Win32kClipboard, read), C1).len();
        let record = reads_of(&lab.records(), &host).pop().expect("journaled");
        assert_eq!(not_asked(&record), None, "a read of data the reader does not own (owner {owner:?})");
        lab.advance(1_000);
    }
    assert_eq!(asked, 1, "one incident of clipboard reads");
}

#[test]
fn reads_of_own_clipboard_data_do_not_spend_the_budget_of_a_keyboard_hook() {
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = clipper();
    lab.start_process(&hostile);
    lab.advance(1_000);
    let mut asked = 0;
    // The program reads its own data back, more often than one budget holds.
    for sequence in 1..=200u32 {
        let own = ObservationKind::ClipboardRead { caller: hostile.key, owner: Some(hostile.key), sequence, calls: 1 };
        asked += prompts(&lab.observe(SourceId::Win32kClipboard, own), C1).len();
    }
    assert_eq!(asked, 0, "reads of its own data are never asked about");
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(hostile.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    assert_eq!(prompts(&fx, C1).len(), 1, "the keyboard hook has a budget of its own");
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(hostile.key));
}

/// `children` trivial child processes of `parent`, each started and exited
/// at once: two process records per child.
fn spawn_storm(lab: &mut Lab, parent: &Program, children: u32, first_pid: u32) {
    for n in 0..children {
        let key = pkey(first_pid + n, lab.now.utc_ms);
        lab.observe(
            SourceId::KernelProcess,
            ObservationKind::ProcessStarted {
                process: key,
                parent: Some(parent.key),
                creator: Some(parent.key),
                image: r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".to_string(),
                session: parent.session,
            },
        );
        lab.observe(SourceId::KernelProcess, ObservationKind::ProcessExited { process: key, exit_code: Some(0) });
    }
}

#[test]
fn a_storm_of_process_records_withholds_no_prompt() {
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = tool();
    lab.start_process(&hostile);
    lab.advance(1_000);
    // 260 process records at once: more than the process-record budget.
    spawn_storm(&mut lab, &hostile, 130, 20_000);
    assert!(lab.core.gauges().flood_dropped > 0, "the limiter dropped records of the storm");
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(hostile.key.pid, r13_model::hook::WH_KEYBOARD_LL, None));
    assert_eq!(prompts(&fx, C1).len(), 1, "the process table took in every dropped record: it is complete");
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
    assert_eq!(not_asked(&record), None);

    // Ten minutes later, key polling (attributed through the table) is asked about too.
    lab.run(600);
    let fx = lab.observe(
        SourceId::Win32kKeyboard,
        ObservationKind::KeyStatePolling {
            process: ProcessKey::weak(hostile.key.pid),
            background_calls: 40,
            ms_since_last_key: Some(2_000),
        },
    );
    assert_eq!(prompts(&fx, C1).len(), 1);
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(not_asked(&record), None);

    // Three hundred starts within a millisecond, then two quiet minutes: a
    // program that ran before them is still proven.
    let second = browser();
    lab.start_process(&second);
    lab.advance(1_000);
    for n in 0..300u32 {
        let key = pkey(40_000 + n * 4, lab.now.utc_ms - 1);
        lab.observe(
            SourceId::KernelProcess,
            ObservationKind::ProcessStarted {
                process: key,
                parent: None,
                creator: None,
                image: r"\Device\HarddiskVolume3\Windows\System32\cmd.exe".to_string(),
                session: 1,
            },
        );
    }
    lab.run(120);
    let fx = lab.observe(SourceId::Win32kKeyboard, hook(second.key.pid, r13_model::hook::WH_KEYBOARD, None));
    assert_eq!(prompts(&fx, C1).len(), 1, "found by the table, proven by the sensor's own state");
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(second.key));
    assert_eq!(not_asked(&record), None);
}

#[test]
fn a_polling_interval_longer_than_the_retention_never_names_the_pids_next_owner() {
    let mut lab = Lab::standard(Mode::Ask);
    let poller = clipper();
    lab.start_process(&poller);
    // The poller polls, then exits at T0 + 10 s.
    lab.advance(10_000);
    lab.observe(SourceId::KernelProcess, ObservationKind::ProcessExited { process: poller.key, exit_code: Some(0) });
    // 30 s later another program gets the same PID.
    lab.run(30);
    let innocent = Program { key: pkey(poller.key.pid, lab.now.utc_ms), ..editor() };
    lab.start_process(&innocent);
    // 200 s later a key event reports the polling: 240 s since the previous one.
    lab.run(200);
    let mut fx = lab.observe(
        SourceId::Win32kKeyboard,
        ObservationKind::KeyStatePolling {
            process: ProcessKey::weak(poller.key.pid),
            background_calls: 500_000,
            ms_since_last_key: Some(240_000),
        },
    );
    // The runtime names the live holder of the PID: created inside the interval.
    fx.extend(lab.resolve(IdentityQuery::Process(ProcessKey::weak(poller.key.pid)), Some(innocent.resolution())));
    let record = last_where(&lab, |kind| matches!(kind, ObservationKind::KeyStatePolling { .. }));
    let subject = kind_of(&record).and_then(ObservationKind::subject);
    assert_eq!(subject, Some(ProcessKey::weak(poller.key.pid)), "neither instance is named");
    assert!(app_of(&record).is_none());
    assert!(prompts(&fx, C1).is_empty());
}

#[test]
fn a_poller_created_inside_its_interval_is_named_when_it_was_the_only_holder_of_the_pid() {
    let mut lab = Lab::standard(Mode::Ask);
    let template = clipper();
    let (mut weak, mut asked) = (0, 0);
    // Key events every 200 ms. Each poller (a PID of its own) starts 50 ms
    // after a key event, polls through the next one and exits 50 ms after it.
    lab.advance(50);
    for i in 0..10u32 {
        let poller = Program { key: pkey(30_000 + i, lab.now.utc_ms), ..template.clone() };
        let mut fx = lab.start_process(&poller);
        lab.advance(150);
        let report = ObservationKind::KeyStatePolling {
            process: ProcessKey::weak(poller.key.pid),
            background_calls: 40,
            ms_since_last_key: Some(200),
        };
        fx.extend(lab.observe(SourceId::Win32kKeyboard, report));
        asked += prompts(&fx, C1).len();
        let record = last_where(&lab, |k| matches!(k, ObservationKind::KeyStatePolling { .. }));
        if kind_of(&record).and_then(ObservationKind::subject) != Some(poller.key) {
            weak += 1;
        }
        lab.advance(50);
        lab.observe(
            SourceId::KernelProcess,
            ObservationKind::ProcessExited { process: poller.key, exit_code: Some(0) },
        );
    }
    assert_eq!(weak, 0, "every report names its poller");
    assert_eq!(asked, 1, "one incident of the program");

    // After the process sensor lost events, the same chain is no longer proven.
    lab.sensor(SourceId::KernelProcess, SensorSignal::EventsLost { total: 0 });
    lab.advance(100);
    lab.sensor(SourceId::KernelProcess, SensorSignal::EventsLost { total: 5 });
    let poller = Program { key: pkey(31_000, lab.now.utc_ms), ..template };
    lab.start_process(&poller);
    lab.advance(150);
    let report = ObservationKind::KeyStatePolling {
        process: ProcessKey::weak(poller.key.pid),
        background_calls: 40,
        ms_since_last_key: Some(200),
    };
    lab.observe(SourceId::Win32kKeyboard, report);
    lab.resolve(IdentityQuery::Process(ProcessKey::weak(poller.key.pid)), Some(poller.resolution()));
    let record = last_where(&lab, |k| matches!(k, ObservationKind::KeyStatePolling { .. }));
    assert_eq!(kind_of(&record).and_then(ObservationKind::subject), Some(ProcessKey::weak(poller.key.pid)));
}

#[test]
fn a_message_filtering_hook_from_a_module_outside_windows_is_a_keyboard_hook() {
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = clipper();
    lab.start_process(&hostile);
    let module = r"C:\Users\u\AppData\Local\Temp\k.dll";
    let mut asked = Vec::new();
    for hook_type in [r13_model::hook::WH_CBT, r13_model::hook::WH_SYSMSGFILTER, -1, r13_model::hook::WH_DEBUG] {
        let fx = lab.observe(SourceId::Win32kKeyboard, hook(hostile.key.pid, hook_type, Some(module)));
        asked.extend(prompts(&fx, C1));
        let record = last_where(&lab, |kind| matches!(kind, ObservationKind::WindowsHook { .. }));
        assert!(risk_of(&record).is_some_and(|level| level > RiskLevel::Info), "type {hook_type}");
        lab.advance(100);
    }
    assert_eq!(asked.len(), 1, "one incident: {asked:?}");
    assert_eq!(asked[0].capability, Capability::KbdHook);
    // Never folded: each call is a record of its own (within the flood budget).
    let before = lab.records().len();
    for _ in 0..10 {
        lab.observe(SourceId::Win32kKeyboard, hook(hostile.key.pid, r13_model::hook::WH_CBT, Some(module)));
    }
    assert_eq!(lab.records().len(), before + 10);
    assert_eq!(lab.core.gauges().hook_groups, 0);

    // The same types from a module of Windows, or without one: information, folded.
    let reader = reader();
    lab.start_process(&reader);
    let before = lab.records().len();
    for _ in 0..5 {
        lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, r13_model::hook::WH_CBT, Some(UIA_MODULE)));
        lab.observe(SourceId::Win32kKeyboard, hook(reader.key.pid, r13_model::hook::WH_MSGFILTER, None));
    }
    let hooks = hook_records(&lab.records()[before..]);
    assert_eq!(hooks.len(), 2, "the first call of each, the rest folded: {hooks:?}");
    assert!(hooks.iter().all(|(_, _, _, level)| *level == Some(RiskLevel::Info)));
}

#[test]
fn acts_without_a_capability_are_limited_and_leave_the_keyboard_its_own_budget() {
    use r13_model::raw_input::{RIDEV_INPUTSINK, RIDEV_REMOVE};
    let mut lab = Lab::standard(Mode::Ask);
    let hostile = tool();
    lab.start_process(&hostile);
    let raw = |usage: u16, flags: u32| ObservationKind::RawInputRegistration {
        process: hostile.key,
        usage_page: 1,
        usage,
        flags,
        windows: 1,
        visible_windows: 0,
        succeeded: true,
    };
    let count = |lab: &Lab, usage: u16, flags: u32| {
        lab.records()
            .iter()
            .filter(|r| {
                matches!(kind_of(r), Some(ObservationKind::RawInputRegistration { usage: u, flags: f, .. })
                    if *u == usage && *f == flags)
            })
            .count() as u64
    };
    for _ in 0..3_000 {
        lab.observe(SourceId::Win32kKeyboard, raw(2, RIDEV_INPUTSINK));
    }
    for _ in 0..3_000 {
        lab.observe(SourceId::Win32kKeyboard, raw(6, RIDEV_REMOVE));
    }
    let journaled = count(&lab, 2, RIDEV_INPUTSINK) + count(&lab, 6, RIDEV_REMOVE);
    assert_eq!(journaled, FLOOD_BURST, "one budget for the acts without a capability");
    assert_eq!(count(&lab, 2, RIDEV_INPUTSINK), FLOOD_BURST);
    // A keyboard registration of the same process in the same burst is still asked about.
    let fx = lab.observe(SourceId::Win32kKeyboard, raw(6, RIDEV_INPUTSINK));
    let asked = prompts(&fx, C1);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].capability, Capability::KbdRaw);
    // The dropped acts are a gap of the source, as any other drop.
    lab.run(70);
    assert_eq!(loss_gap(&lab, SourceId::Win32kKeyboard).and_then(|gap| gap.2), Some(6_000 - FLOOD_BURST));
}

#[test]
fn a_replaced_file_whose_start_the_limiter_dropped_still_loses_its_pinned_exception() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    lab.decide(C1, &prompt, &restrict_offer(&prompt), lab.version());
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let before = prompts(&fx, C1).pop().expect("a Before prompt");
    let (exception, code) = result(&lab.decide(C1, &before, &before.offers[3], lab.version()), C1);
    assert_eq!(code, None);
    let exception = exception.expect("an exception pinned to the content");
    assert_eq!(lab.last_blocked(), Some(&Vec::new()));

    // The file is replaced; a launcher spends the process-record budget,
    // then the replaced program starts: its record is dropped.
    lab.advance(1_000);
    let launcher = clipper();
    lab.start_process(&launcher);
    spawn_storm(&mut lab, &launcher, 130, 40_000);
    let replaced = Program {
        key: pkey(1203, lab.now.utc_ms - 10),
        app: identity(r"C:\Tools\sync.exe", PathClass::Other, None, 0x99),
        ..tool.clone()
    };
    let records = lab.records().len();
    let fx = lab.started(&replaced);
    assert_eq!(lab.records().len(), records, "the start itself is not journaled");
    let query = IdentityQuery::Process(replaced.key);
    assert!(
        fx.iter().any(|e| matches!(e, Effect::ResolveIdentity { query: q } if *q == query)),
        "its identity is asked for all the same"
    );
    lab.resolve(query, Some(replaced.resolution()));
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]), "blocked again at once");
    let change = lab
        .records()
        .into_iter()
        .rev()
        .find(|r| matches!(r.body, RecordBody::NetBlockChanged { .. }))
        .expect("journaled");
    assert!(matches!(
        change.body,
        RecordBody::NetBlockChanged { blocked: true, reason: r13_model::VerdictReason::ContentChanged, rule, .. }
            if rule == exception
    ));

    // A dropped start of another program asks nothing.
    let other = Program { key: pkey(1300, lab.now.utc_ms - 10), ..editor() };
    let fx = lab.started(&other);
    assert!(!fx.iter().any(|e| matches!(e, Effect::ResolveIdentity { .. })), "no pinned exception may be its");
}

#[test]
fn a_journal_outage_reads_the_same_after_a_restart() {
    let mut lab = Lab::standard(Mode::Ask);
    let editor = editor();
    lab.start_process(&editor);
    lab.run(30);
    lab.journal.lock().fail_appends = true;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    lab.run(150);
    lab.journal.lock().fail_appends = false;
    lab.observe(SourceId::Win32kClipboard, read(&editor, 2));
    lab.run(60);
    let end = lab.now.utc_ms;
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let window = (T0 - 120_000, end - (end - T0) % 60_000);
    let (_, live, _) = lab.activity(admin, window.0, window.1);
    let live_journal = spans_of(&live, SourceId::Journal);
    assert!(
        live_journal.iter().any(|&(_, to, state)| state == SourceState::Unavailable && to >= T0 + 180_000),
        "live: the outage is a span: {live_journal:?}"
    );
    lab.input(Input::Shutdown { reason: StopReason::Requested });
    let restart = Timestamp::new(end + 600_000, 5_000 * MS);
    let journal = lab.journal.clone();
    let cfg = config(&journal, Mode::Ask, 0x0abc_def1);
    let mut next = Lab::boot(journal, cfg, lab.persisted.last().cloned(), restart);
    next.admin(admin, 1);
    let (_, rebuilt, _) = next.activity(admin, window.0, window.1);
    assert_eq!(spans_of(&rebuilt, SourceId::Journal), live_journal, "rebuilt from the journal as it was live");
}

// ---------------------------------------------------------------------------
// Whose processes a rule reaches; what replies say about other accounts;
// status, sessions and activity fields of model v5.

/// The scope of the `DecisionResult` sent to `client`.
fn decision_scope(fx: &[Effect], client: ClientId) -> Option<RuleScope> {
    messages(fx, client)
        .into_iter()
        .find_map(|m| match m {
            ServerMessage::DecisionResult { scope, .. } => Some(scope),
            _ => None,
        })
        .expect("a decision result")
}

/// The "restrict this program's network" offer of a prompt.
fn restrict_offer(prompt: &Prompt) -> Offer {
    prompt.offers.iter().find(|o| o.capability == Capability::Net).cloned().expect("a restrict offer")
}

/// A keyboard hook of `program`: an After prompt with another incident key
/// than a clipboard read of the same program.
fn keyboard_hook(program: &Program) -> ObservationKind {
    hook(program.key.pid, r13_model::hook::WH_KEYBOARD_LL, None)
}

#[test]
fn a_restriction_reaches_the_account_that_made_it_and_an_administrators_reaches_everyone() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let tool = tool();
    lab.start_process(&tool);

    // One prompt, two readers: each is told the scope its own answer would have.
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let mine = prompts(&fx, C1).pop().expect("a prompt for the user");
    let theirs = prompts(&fx, admin).pop().expect("a prompt for the administrator");
    assert_eq!((mine.scope, theirs.scope), (Some(RuleScope::User), Some(RuleScope::Machine)));
    assert_eq!(Prompt { scope: None, ..mine.clone() }, Prompt { scope: None, ..theirs });

    // The user restricts the program: for the processes of its own account only.
    let fx = lab.decide(C1, &mine, &restrict_offer(&mine), lab.version());
    let (rule, code) = result(&fx, C1);
    assert_eq!(code, None);
    assert_eq!(decision_scope(&fx, C1), Some(RuleScope::User));
    let stored = lab.core.policy().rule(rule.expect("rule")).cloned().expect("stored");
    assert_eq!((stored.scope, stored.created_by.sid.as_str()), (RuleScope::User, sid(1).as_str()));
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]));

    // The same program run by the account of session 2 is not restricted by it.
    let other = tool.clone().in_session(2003, 2);
    lab.start_process(&other);
    let fx = lab.observe(SourceId::Win32kKeyboard, keyboard_hook(&other));
    let prompt = prompts(&fx, admin).pop().expect("a prompt about the process of account 2");
    assert!(prompts(&fx, C1).is_empty(), "session 2 is not the user's");
    let restrict = restrict_offer(&prompt);

    // An administrator's restriction is for every user, the account's block included.
    let fx = lab.decide(admin, &prompt, &restrict, lab.version());
    assert_eq!(result(&fx, admin).1, None);
    assert_eq!(decision_scope(&fx, admin), Some(RuleScope::Machine));
    assert_eq!(lab.last_blocked(), Some(&vec![machine_block(&tool)]));
}

#[test]
fn a_user_rule_that_a_machine_rule_would_overrule_needs_an_administrator() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let tool = tool();
    lab.start_process(&tool);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, admin).pop().expect("prompt");
    assert_eq!(result(&lab.decide(admin, &prompt, &restrict_offer(&prompt), lab.version()), admin).1, None);
    assert_eq!(lab.last_blocked(), Some(&vec![machine_block(&tool)]));

    // The platform drops a connection; the user would allow the program always.
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let before = prompts(&fx, C1).pop().expect("a Before prompt");
    assert_eq!(before.scope, Some(RuleScope::User));
    let always = before.offers[3].clone();
    assert_eq!((always.decision, &always.term), (Decision::Allow, &Term::Forever));
    let version = lab.version();
    let fx = lab.decide(C1, &before, &always, version);
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::ElevationRequired)), "the machine rule decides first");
    assert_eq!(decision_scope(&fx, C1), None, "a refusal names no scope");
    assert_eq!(lab.version(), version, "nothing was added");
    assert!(closed(&fx, C1).is_empty(), "the prompt stays open");

    // The administrator may: the exception is for every user.
    let fx = lab.decide(admin, &before, &always, lab.version());
    assert_eq!(result(&fx, admin).1, None);
    assert_eq!(decision_scope(&fx, admin), Some(RuleScope::Machine));
    assert_eq!(lab.last_blocked(), Some(&Vec::new()));
}

#[test]
fn a_prompt_about_a_process_of_another_account_needs_an_administrator() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    // A program in session 1 that runs as another account (`runas`).
    let tool = tool();
    lab.started(&tool);
    lab.resolve(IdentityQuery::Process(tool.key), Some(Resolution { user_sid: Some(sid(7)), ..tool.resolution() }));
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("the session's user sees it");
    let fx = lab.decide(C1, &prompt, &prompt.offers[0], lab.version());
    assert_eq!(
        result(&fx, C1),
        (None, Some(IpcErrorCode::ElevationRequired)),
        "a rule for account 1 would not reach it"
    );
    assert!(lab.core.policy().rules().is_empty());
    assert!(closed(&fx, admin).is_empty(), "the prompt stays open");
    let fx = lab.decide(admin, &prompt, &prompt.offers[0], lab.version());
    assert_eq!((result(&fx, admin).1, decision_scope(&fx, admin)), (None, Some(RuleScope::Machine)));
}

#[test]
fn without_elevation_only_the_own_accounts_rules_can_be_removed() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 1));
    let prompt = prompts(&fx, admin).pop().expect("prompt");
    let (machine, _) = result(&lab.decide(admin, &prompt, &prompt.offers[0], lab.version()), admin);
    let machine = machine.expect("an allow rule for every user");
    let tool = tool();
    lab.start_process(&tool);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 2));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    let (own, _) = result(&lab.decide(C1, &prompt, &restrict_offer(&prompt), lab.version()), C1);
    let own = own.expect("a restriction for account 1");
    let revoke = |rule: RuleId, policy_version: u64| ClientMessage::RevokeRule { request: 3, rule, policy_version };

    // Removing an allow rule tightens the policy, but it is everyone's rule.
    let fx = lab.send(C1, &revoke(machine, lab.version()));
    assert_eq!(result(&fx, C1), (None, Some(IpcErrorCode::ElevationRequired)));
    assert_eq!(decision_scope(&fx, C1), None);
    let fx = lab.send(C1, &revoke(own, lab.version()));
    assert_eq!((result(&fx, C1), decision_scope(&fx, C1)), ((Some(own), None), Some(RuleScope::User)));
    let fx = lab.send(admin, &revoke(machine, lab.version()));
    assert_eq!((result(&fx, admin), decision_scope(&fx, admin)), ((Some(machine), None), Some(RuleScope::Machine)));
}

#[test]
fn a_creator_sid_goes_only_to_its_own_account() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    let fx = lab.decide(C1, &prompt, &restrict_offer(&prompt), lab.version());
    let added_by = |records: Vec<JournalRecord>| -> Vec<String> {
        records
            .into_iter()
            .filter_map(|record| match record.body {
                RecordBody::Policy { change: PolicyChange::RuleAdded { rule } } => Some(rule.created_by.sid),
                _ => None,
            })
            .collect()
    };
    let another = || r13_model::ANOTHER_USER.to_string();
    // A rule of the user scope (its subject is a path that may name the
    // account's profile) reaches its own account and administrators only.
    // Pushed events.
    assert_eq!(added_by(events(&fx, C1)), vec![sid(1)]);
    assert_eq!(added_by(events(&fx, C2)), Vec::<String>::new(), "another account does not see it");
    // Event pages.
    assert_eq!(added_by(lab.get_events(C2, None, 100).0), Vec::<String>::new());
    assert_eq!(added_by(lab.get_events(C1, None, 100).0), vec![sid(1)]);
    // An administrator of a third account.
    let admin = ClientId(9);
    lab.admin(admin, 3);
    assert_eq!(added_by(lab.get_events(admin, None, 100).0), vec![another()]);
    // Rules.
    let creators = |lab: &mut Lab, client: ClientId| -> Vec<String> {
        let fx = lab.send(client, &ClientMessage::GetRules { request: 6, after: None, limit: 10 });
        match messages(&fx, client).pop() {
            Some(ServerMessage::Rules { rules, more, .. }) => {
                assert!(!more);
                rules.into_iter().map(|r| r.created_by.sid).collect()
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(creators(&mut lab, C1), vec![sid(1)]);
    assert_eq!(creators(&mut lab, C2), Vec::<String>::new());
    assert_eq!(creators(&mut lab, admin), vec![another()]);

    // A rule of the machine scope reaches everyone, its creator's SID only its own account.
    let editor = editor();
    lab.start_process(&editor);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&editor, 2));
    let prompt = prompts(&fx, admin).pop().expect("an administrator sees the prompt");
    let fx = lab.decide(admin, &prompt, &restrict_offer(&prompt), lab.version());
    assert_eq!(added_by(events(&fx, C2)), vec![another()]);
    assert_eq!(creators(&mut lab, C2), vec![another()]);
    assert_eq!(creators(&mut lab, C1), vec![sid(1), another()]);
    // The journal keeps the SIDs.
    assert_eq!(added_by(lab.records()).first(), Some(&sid(1)));
}

#[test]
fn a_sessions_reply_says_when_the_frame_budget_cut_it() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let session = |id: u32| SessionInfo {
        session: id,
        state: SessionState::Active,
        remote: false,
        station: format!("Station#{id}-{}", "x".repeat(5_000)),
        user: None,
        client_name: None,
        client_address: None,
    };
    lab.input(Input::Sessions { sessions: (1..=256).map(session).collect() });
    let reply = |lab: &mut Lab, client: ClientId| {
        let fx = lab.send(client, &ClientMessage::GetSessions { request: 4 });
        match messages(&fx, client).pop() {
            Some(ServerMessage::Sessions { sessions, more, .. }) => (sessions.len(), more),
            other => panic!("{other:?}"),
        }
    };
    let (sent, more) = reply(&mut lab, admin);
    assert!(more && sent > 0 && sent < 256, "{sent} sessions, more: {more}");
    assert_eq!(reply(&mut lab, C1), (1, false), "the user's own session fits");
}

/// `digest_pending` and `counters` of a `Status` to `client`.
fn status_fields(lab: &mut Lab, client: ClientId) -> (u32, Option<r13_model::ServiceCounters>) {
    let fx = lab.send(client, &ClientMessage::GetStatus { request: 1, challenge: "s".into() });
    match messages(&fx, client).pop() {
        Some(ServerMessage::Status { digest_pending, counters, .. }) => (digest_pending, counters),
        other => panic!("{other:?}"),
    }
}

/// A program in `C:\Tools` of its own, session 1.
fn extra(n: u8) -> Program {
    let app = identity(&format!(r"C:\Tools\extra{n}.exe"), PathClass::Other, None, 0x70 + n);
    program(1100 + u32::from(n), &format!(r"\Device\HarddiskVolume3\Tools\extra{n}.exe"), app, true)
}

#[test]
fn status_counts_the_digest_and_reports_the_refusal_counters() {
    let mut lab = Lab::standard(Mode::Ask);
    let admin = ClientId(9);
    lab.admin(admin, 1);
    let programs: Vec<Program> = (1..=5).map(extra).collect();
    for program in &programs {
        lab.start_process(program);
    }
    let mut shown = 0;
    for (index, program) in programs.iter().enumerate() {
        let sequence = u32::try_from(index).expect("small") + 1;
        shown += prompts(&lab.observe(SourceId::Win32kClipboard, read(program, sequence)), C1).len();
    }
    assert_eq!(shown, 4, "the fifth new incident of the minute goes to the digest");
    assert_eq!(status_fields(&mut lab, C1).0, 1);
    assert_eq!(status_fields(&mut lab, admin).0, 1);
    assert_eq!(status_fields(&mut lab, C2).0, 0, "an incident of session 1 is not counted for session 2");
    assert_eq!(lab.core.gauges().digest, 1);

    // The counters are the core's own.
    let counters = status_fields(&mut lab, C1).1.expect("counters");
    assert_eq!(counters, lab.core.service_counters());
    let stats = lab.core.stats();
    assert_eq!(
        (counters.lost_records, counters.dossier_skipped, counters.prompts_refused),
        (stats.lost_records, stats.dossier_skipped, stats.prompts_refused)
    );
    assert_eq!(counters.processes_refused, lab.core.gauges().processes_refused);

    // A minute later the incident asks again and gets its pop-up: it leaves the digest.
    lab.run(61);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&programs[4], 9));
    assert_eq!(prompts(&fx, C1).len(), 1);
    assert_eq!(status_fields(&mut lab, C1).0, 0);
    assert_eq!(lab.core.gauges().digest, 0);
}

#[test]
fn an_incident_older_than_a_day_is_no_longer_pending() {
    let mut lab = Lab::standard(Mode::Ask);
    let programs: Vec<Program> = (1..=5).map(extra).collect();
    for program in &programs {
        lab.start_process(program);
    }
    for (index, program) in programs.iter().enumerate() {
        lab.observe(SourceId::Win32kClipboard, read(program, u32::try_from(index).expect("small") + 1));
    }
    assert_eq!(status_fields(&mut lab, C1).0, 1);
    lab.advance(24 * 3_600_000);
    assert_eq!(status_fields(&mut lab, C1).0, 1, "exactly a day old still counts");
    lab.advance(1);
    assert_eq!(status_fields(&mut lab, C1).0, 0);
}

/// `journal_start` and `downtime` of an `Activity` reply to `client`.
fn runs_of(
    lab: &mut Lab,
    client: ClientId,
    from_utc_ms: i64,
    to_utc_ms: i64,
) -> (Option<r13_model::JournalStart>, Vec<r13_model::ServiceDowntime>) {
    let from_utc_ms = from_utc_ms - from_utc_ms.rem_euclid(60_000);
    let fx = lab.send(
        client,
        &ClientMessage::GetActivity { request: 5, from_utc_ms, to_utc_ms, bucket_ms: 60_000, category: None },
    );
    match messages(&fx, client).pop() {
        Some(ServerMessage::Activity { journal_start, downtime, .. }) => (journal_start, downtime),
        other => panic!("{other:?}"),
    }
}

#[test]
fn activity_says_where_the_journal_starts_and_why_the_service_was_down() {
    let mut lab = Lab::standard(Mode::Ask);
    let first = lab.records().first().cloned().expect("the first record");
    let start = r13_model::JournalStart { seq: first.seq, utc_ms: first.at.utc_ms };
    lab.run(5);
    let stopped = lab.now.utc_ms;
    lab.input(Input::Shutdown { reason: StopReason::Requested });

    // A clean stop, ten minutes down.
    let journal = lab.journal.clone();
    let restart = Timestamp::new(stopped + 600_000, 5_000 * MS);
    let cfg = config(&journal, Mode::Ask, 0x0abc_de10);
    let mut next = Lab::boot(journal.clone(), cfg, lab.persisted.last().cloned(), restart);
    next.client(C1, 1);
    let clean = r13_model::ServiceDowntime {
        from_utc_ms: stopped,
        to_utc_ms: restart.utc_ms,
        clean: true,
        reason: Some(reason::SERVICE_STOP_REQUESTED.to_string()),
    };
    assert_eq!(runs_of(&mut next, C1, T0, restart.utc_ms + 60_000), (Some(start), vec![clean.clone()]));
    // A range that does not touch the downtime does not list it.
    let after = restart.utc_ms + 60_000;
    assert_eq!(runs_of(&mut next, C1, after, after + 60_000), (Some(start), Vec::new()));

    // The process dies; the next start is an hour later.
    next.run(3);
    let last = next.records().last().map(|r| r.at.utc_ms).expect("records");
    let later = Timestamp::new(next.now.utc_ms + 3_600_000, 9_000 * MS);
    let cfg = config(&journal, Mode::Ask, 0x0abc_de11);
    let mut third = Lab::boot(journal, cfg, None, later);
    third.client(C2, 2);
    let unclean = r13_model::ServiceDowntime {
        from_utc_ms: last,
        to_utc_ms: later.utc_ms,
        clean: false,
        reason: Some(reason::SERVICE_UNCLEAN_STOP.to_string()),
    };
    assert_eq!(runs_of(&mut third, C2, T0, later.utc_ms + 60_000), (Some(start), vec![clean, unclean]));
}

#[test]
fn a_replaced_file_loses_its_pinned_exception_at_the_next_start_and_the_journal_says_why() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    // The user restricts the program, then allows the file it saw always.
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    lab.decide(C1, &prompt, &restrict_offer(&prompt), lab.version());
    lab.advance(1_000);
    let fx = lab.observe(SourceId::Wfp, blocked_drop(&tool));
    let before = prompts(&fx, C1).pop().expect("a Before prompt");
    let (exception, code) = result(&lab.decide(C1, &before, &before.offers[3], lab.version()), C1);
    assert_eq!(code, None);
    let exception = exception.expect("an exception pinned to the content");
    assert_eq!(lab.last_blocked(), Some(&Vec::new()));
    let changes = |lab: &Lab| -> Vec<JournalRecord> {
        lab.records().into_iter().filter(|r| matches!(r.body, RecordBody::NetBlockChanged { .. })).collect()
    };
    let template = tool.clone();
    let instance = |lab: &Lab, pid: u32, app: AppIdentity| Program {
        key: pkey(pid, lab.now.utc_ms - 10),
        app,
        ..template.clone()
    };

    // The file is replaced; a process of the new content starts.
    lab.advance(1_000);
    let replaced = instance(&lab, 1203, identity(r"C:\Tools\sync.exe", PathClass::Other, None, 0x99));
    let fx = lab.start_process(&replaced);
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]), "blocked again at once");
    let change = changes(&lab).pop().expect("journaled");
    assert_eq!(
        change.body,
        RecordBody::NetBlockChanged {
            app: tool.app.key.clone(),
            sha256: replaced.app.sha256.clone(),
            blocked: true,
            reason: r13_model::VerdictReason::ContentChanged,
            rule: exception,
            session: Some(1),
        }
    );
    assert!(events(&fx, C1).iter().any(|r| r.seq == change.seq), "pushed to the session's user");
    assert!(!events(&fx, C2).iter().any(|r| r.seq == change.seq), "not to another session");

    // The original content again: the exception applies again.
    lab.advance(1_000);
    lab.start_process(&instance(&lab, 1204, tool.app.clone()));
    assert_eq!(lab.last_blocked(), Some(&Vec::new()));
    let change = changes(&lab).pop().expect("journaled");
    assert!(matches!(
        &change.body,
        RecordBody::NetBlockChanged { blocked: false, reason: r13_model::VerdictReason::Rule, sha256, .. }
            if *sha256 == tool.app.sha256
    ));

    // The same content once more changes nothing and journals nothing.
    lab.advance(1_000);
    lab.start_process(&instance(&lab, 1205, tool.app.clone()));
    assert_eq!(changes(&lab).len(), 2);

    // A file whose content could not be established: the exception does not apply.
    lab.advance(1_000);
    lab.start_process(&instance(&lab, 1206, AppIdentity { sha256: None, ..tool.app.clone() }));
    assert_eq!(lab.last_blocked(), Some(&vec![user_block(&tool, 1)]));
    assert!(matches!(
        changes(&lab).pop().map(|r| r.body),
        Some(RecordBody::NetBlockChanged {
            blocked: true,
            reason: r13_model::VerdictReason::ContentUnknown,
            sha256: None,
            ..
        })
    ));
}

#[test]
fn a_program_without_a_pinned_exception_is_not_rechecked_at_its_start() {
    let mut lab = Lab::standard(Mode::Ask);
    let tool = tool();
    lab.start_process(&tool);
    let fx = lab.observe(SourceId::Win32kClipboard, read(&tool, 1));
    let prompt = prompts(&fx, C1).pop().expect("prompt");
    lab.decide(C1, &prompt, &restrict_offer(&prompt), lab.version());
    let blocks = lab.blocked.len();
    lab.advance(1_000);
    let replaced = Program {
        key: pkey(1207, lab.now.utc_ms - 10),
        app: identity(r"C:\Tools\sync.exe", PathClass::Other, None, 0x98),
        ..tool.clone()
    };
    lab.start_process(&replaced);
    assert_eq!(lab.blocked.len(), blocks, "no block list was sent");
    assert!(!lab.records().iter().any(|r| matches!(r.body, RecordBody::NetBlockChanged { .. })));
}
