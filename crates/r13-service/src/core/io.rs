//! What goes into the core and what comes out of it: [`Input`], [`Effect`],
//! the three traits through which the core reaches persistence and
//! randomness, and the start configuration.
//!
//! The tables of inputs and effects, with their meaning, are in the crate
//! documentation; this module defines the types.

use std::fmt;
use std::net::IpAddr;

use r13_etw::ClipboardCall;
use r13_journal::{Page, PageLimit, PruneReport, RebuildSummary};
use r13_model::{
    AppIdentity, BootId, JournalRecord, Mode, Observation, ProcessKey, RecordBody, ServerMessage, SessionInfo,
    SourceId, Timestamp, reason, wire::MAX_SAFE_JSON_INT,
};
use r13_policy::PolicySnapshot;
use r13_winsec::TokenInfo;

use super::settings::{ControlId, ScanEventsReply, SettingApplied, SettingFacts, SettingPlan, SettingRequest};

/// Identifier the runtime gives one pipe connection. Never reused while the
/// service runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(pub u64);

/// One input of the core. See the input table in the crate documentation.
#[derive(Clone, Debug)]
pub enum Input {
    /// Latest bounded read-only OS safeguard inspection.
    SecurityStatus {
        /// Safeguard states and inspection time.
        status: r13_model::SecurityStatus,
    },
    /// Current read-only driver inventory from SCM.
    Components { apps: Vec<AppIdentity> },
    /// Something a sensor reported. A WFP network drop arrives here as
    /// `Sensor { source: Wfp, signal: Observation(..) }` with an
    /// `ObservationKind::NetworkAttempt` that names the image only.
    Sensor {
        /// The sensor.
        source: SourceId,
        /// What it reported.
        signal: SensorSignal,
    },
    /// The answer to an [`Effect::ResolveIdentity`]. `None` when the runtime
    /// could not resolve the query (the process is gone, access denied).
    IdentityResolved {
        /// The query exactly as the effect named it.
        query: IdentityQuery,
        /// What the runtime found.
        resolution: Option<Resolution>,
    },
    /// A complete snapshot of the Terminal Services sessions.
    Sessions {
        /// Every session the runtime enumerated.
        sessions: Vec<SessionInfo>,
    },
    /// One second passed.
    Tick,
    /// A pipe client connected and its token was read by the runtime.
    ClientConnected {
        /// The connection.
        client: ClientId,
        /// Facts of the client's token, read by the runtime from the pipe
        /// (never from a message body).
        token: TokenInfo,
    },
    /// One frame body (the bytes after the length prefix) from a client.
    ClientMessage {
        /// The connection.
        client: ClientId,
        /// The frame body, not yet decoded.
        body: Vec<u8>,
    },
    /// The runtime's outbound queue towards a client. Reported whenever it
    /// grows; the core disconnects a client whose queue is too long.
    ClientBacklog {
        /// The connection.
        client: ClientId,
        /// Frames queued and not yet written.
        queued_frames: u32,
        /// Bytes queued and not yet written.
        queued_bytes: u64,
    },
    /// The connection is closed.
    ClientGone {
        /// The connection.
        client: ClientId,
    },
    /// The service is asked to stop.
    Shutdown {
        /// Why; its [`StopReason::code`] is stored in the `ServiceStop` record.
        reason: StopReason,
    },
    /// The complete set of next hops of the default routes (the default
    /// gateways), read by the runtime at start and every 5 minutes. They are
    /// put on the port-scan allowlist (see the `inbound` module).
    Gateways {
        /// Every default gateway, in any order.
        addresses: Vec<IpAddr>,
    },
    /// `ctl scan-events` arrived on the control pipe (step 1 of the
    /// `settings` module).
    ScanEvents {
        /// The request with the client's actor.
        request: SettingRequest,
    },
    /// The answer to [`Effect::ReadSetting`] (step 2).
    SettingRead {
        /// The request, as the effect named it.
        request: SettingRequest,
        /// What the runtime read.
        facts: SettingFacts,
    },
    /// The answer to [`Effect::ApplySetting`] (step 3).
    SettingApplied {
        /// The request, as the effect named it.
        request: SettingRequest,
        /// The facts the plan was made from.
        facts: SettingFacts,
        /// The plan carried out.
        plan: SettingPlan,
        /// What each step did.
        applied: SettingApplied,
    },
}

/// Which kind of filter dropped an inbound packet: the runtime's
/// classification of the drop's filter (`r13_wfp::DropOrigin` without
/// RADAR-13's own, whose drops never come this way).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InboundFilter {
    /// The built-in port-scanning prevention filter of the Windows Firewall.
    PortScanPrevention,
    /// Any other filter that is not RADAR-13's: a firewall rule, the
    /// firewall's default policy, another product, a filter already gone.
    OtherFilter,
}

/// One unicast packet that another machine sent to this computer and that a
/// filter other than RADAR-13's own dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundDrop {
    /// When the engine recorded the drop.
    pub at: Timestamp,
    /// The source address, canonical (an IPv4-mapped IPv6 address as IPv4).
    pub remote: IpAddr,
    /// The remote (source) port; `None`: not reported. Decides, with the
    /// protocol and the local port, whether the drop is reply-shaped and
    /// stays out of port-scan detection (since model v4b; see the `inbound`
    /// module).
    pub remote_port: Option<u16>,
    /// IANA protocol number; `None`: not reported.
    pub protocol: Option<u8>,
    /// The local (destination) port; `None`: not reported.
    pub local_port: Option<u16>,
    /// Which filter dropped it.
    pub filter: InboundFilter,
}

/// Why the service stops: the only values a `ServiceStop` record carries.
/// Each maps to one `r13_model::reason::SERVICE_STOP_*` code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopReason {
    /// Stop asked through the developer control pipe (`ctl shutdown`):
    /// `service.stop_requested`.
    Requested,
    /// Ctrl+C, Ctrl+Break or closing the console window of the developer
    /// console process: `service.stop_console`.
    Console,
    /// The service control manager asked the installed service to stop:
    /// `service.stop_scm` (the runtime's service mode, `runtime::scm`).
    Scm,
    /// Windows is shutting down: `service.stop_system_shutdown`.
    SystemShutdown,
    /// A contained panic or an unrecoverable error ended the run:
    /// `service.stop_fatal`.
    Fatal,
}

impl StopReason {
    /// Every reason, in declaration order.
    pub const ALL: [StopReason; 5] =
        [StopReason::Requested, StopReason::Console, StopReason::Scm, StopReason::SystemShutdown, StopReason::Fatal];

    /// The reason code stored in `RecordBody::ServiceStop`.
    pub const fn code(self) -> &'static str {
        match self {
            StopReason::Requested => reason::SERVICE_STOP_REQUESTED,
            StopReason::Console => reason::SERVICE_STOP_CONSOLE,
            StopReason::Scm => reason::SERVICE_STOP_SCM,
            StopReason::SystemShutdown => reason::SERVICE_STOP_SYSTEM_SHUTDOWN,
            StopReason::Fatal => reason::SERVICE_STOP_FATAL,
        }
    }
}

/// What a sensor reported.
#[derive(Clone, Debug)]
#[expect(clippy::large_enum_variant, reason = "owned observations pass directly through the bounded sensor queue")]
pub enum SensorSignal {
    /// Completed a successful bounded poll; no synthetic journal event.
    Alive,
    /// The source is active but has a documented coverage limitation.
    Partial {
        /// Stable reason code for the limitation; empty clears the flag.
        reason: String,
    },
    /// The sensor was started successfully.
    Subscribed,
    /// A raw clipboard call (Win32k events 459, 460, 463), before folding.
    ClipboardCall(ClipboardCall),
    /// A finished observation.
    Observation(Observation),
    /// The sensor's cumulative "events lost" counter.
    EventsLost {
        /// Total lost since the sensor was started.
        total: u64,
    },
    /// Whether this subscription's output matches the schema the sensor
    /// understands. An unverified subscription keeps delivering the
    /// observations it can decode, while its health stays unverified.
    Integrity {
        /// The output can be verified again.
        ok: bool,
        /// A stable code from `r13_model::reason`.
        reason: String,
    },
    /// The sensor failed.
    Failed {
        /// Reason code from `r13_model::reason`.
        reason: String,
    },
    /// The sensor stopped.
    Stopped {
        /// Reason code from `r13_model::reason`.
        reason: String,
    },
    /// This build has no such sensor.
    NotImplemented,
    /// The runtime ran the canary of a self-test the core asked for with
    /// [`Effect::RunSelfTest`].
    SelfTest {
        /// The test id of the effect.
        test: u64,
        /// The process instances the canary used. Their observations are the
        /// canary's and are never shown as user events.
        canaries: Vec<ProcessKey>,
        /// How the canary went.
        report: SelfTestReport,
    },
    /// Source `WfpInbound`: inbound unicast drops by filters that are not
    /// RADAR-13's own, in the order the engine reported them (at most the
    /// runtime's net-drop queue capacity per batch).
    InboundDrops {
        /// The drops.
        drops: Vec<InboundDrop>,
    },
    /// Source `WfpInbound`: the engine's net-event keywords
    /// (`FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`) as read now.
    NetEventKeywords {
        /// The bit mask.
        keywords: u32,
    },
}

/// How the canary action of a self-test went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfTestReport {
    /// The action was performed; the core now waits for the sensor to report it.
    Performed,
    /// The action could not be performed; the self-test fails at once.
    ActionFailed {
        /// Reason code.
        reason: String,
    },
    /// The runtime checked delivery itself (a source without an event path).
    Verified {
        /// Whether the check passed.
        passed: bool,
    },
}

/// What the runtime is asked to resolve into an application identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdentityQuery {
    /// A process instance. A weak key (creation time 0) asks for the process
    /// that has this id now; the answer is used only if that process was
    /// created before the event (see the crate documentation).
    Process(ProcessKey),
    /// An image path as a sensor reported it (the filtering platform reports
    /// a lower-case NT device path), lower-cased.
    Image(String),
}

/// What the runtime found for an [`IdentityQuery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The exact process instance found (process queries); `None` for image queries.
    pub process: Option<ProcessKey>,
    /// The application identity: path, class, hash and signature as checked.
    pub app: AppIdentity,
    /// Terminal Services session of the process, when known.
    pub session: Option<u32>,
    /// User SID of the process, when known.
    pub user_sid: Option<String>,
    /// Whether the process had a visible top-level window; `None` when unknown.
    pub visible_window: Option<bool>,
    /// Name of the service the process hosts, when it is a service.
    pub service: Option<String>,
    /// Whole days since the image file was created or replaced; `None` when unknown.
    pub file_age_days: Option<u32>,
}

/// One network block of [`Effect::SetNetworkBlocked`]: the processes
/// started from `path`, of every user (`user_sid: None`, a rule of the
/// machine scope) or of the account `user_sid` only (a rule of the user
/// scope). Ordered by path, then the machine-wide block before the blocks
/// for accounts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetBlock {
    /// The program: a lower-case application key.
    pub path: String,
    /// The account the block is limited to: the SID of the rule's creator,
    /// in upper case; `None` for every user.
    pub user_sid: Option<String>,
}

/// Why the core asks the runtime to close a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DisconnectReason {
    /// The client speaks another protocol version.
    UnsupportedProtocol,
    /// The client does not read: its outbound queue passed the limits.
    SlowClient,
    /// Too many clients are connected.
    TooManyClients,
    /// The client had no `Hello` accepted within `HELLO_TIMEOUT_MS` of
    /// connecting (the `clients` module, *Hello deadline*).
    HelloTimeout,
}

/// One effect of the core. See the effect table in the crate documentation.
#[derive(Clone, Debug)]
pub enum Effect {
    /// Send one message to one client.
    Send {
        /// The connection.
        client: ClientId,
        /// The message; the runtime encodes it as one frame.
        message: Box<ServerMessage>,
    },
    /// Close a connection. Nothing more is sent to it.
    Disconnect {
        /// The connection.
        client: ClientId,
        /// Why.
        reason: DisconnectReason,
    },
    /// Resolve an identity; answer with [`Input::IdentityResolved`].
    ResolveIdentity {
        /// What to resolve.
        query: IdentityQuery,
    },
    /// Make the set of network blocks equal to `targets` (sorted, unique):
    /// each one blocks the network of the processes started from a path (a
    /// lower-case application key), for every user or for one account.
    SetNetworkBlocked {
        /// The complete set.
        targets: Vec<NetBlock>,
    },
    /// Run the canary of a self-test; answer with [`SensorSignal::SelfTest`].
    RunSelfTest {
        /// The sensor to test.
        source: SourceId,
        /// Test id to echo.
        test: u64,
    },
    /// Persist the policy snapshot (atomically replace the stored one).
    PersistPolicy {
        /// The complete policy.
        snapshot: Box<PolicySnapshot>,
        /// Every policy change of this update was successfully appended.
        /// On a snapshot-write failure the runtime may confirm this journal
        /// path with a sync before acknowledging a decision.
        journaled: bool,
    },
    /// Read the net-event keywords and the saved original; answer with
    /// [`Input::SettingRead`].
    ReadSetting {
        /// The request to echo.
        request: SettingRequest,
    },
    /// Carry out the plan's steps in order, stopping at the first that
    /// fails; answer with [`Input::SettingApplied`].
    ApplySetting {
        /// The request to echo.
        request: SettingRequest,
        /// The facts to echo.
        facts: SettingFacts,
        /// What to do.
        plan: SettingPlan,
    },
    /// Answer a control request.
    ReplyControl {
        /// The request.
        control: ControlId,
        /// The answer.
        reply: Box<ScanEventsReply>,
    },
    /// The core has stopped: the runtime ends the service.
    Stop,
}

/// Records the journal appended for one [`RecordSink::append`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appended {
    /// The record, exactly as stored.
    pub record: JournalRecord,
    /// A checkpoint record the store appended automatically right after it.
    pub checkpoint: Option<JournalRecord>,
}

/// A failure of the journal, with a reason code from `r13_model::reason`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError {
    /// Reason code, for example `journal.io`.
    pub code: String,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "journal error {}", self.code)
    }
}

impl std::error::Error for StoreError {}

/// Where the core appends records. The runtime implements it with
/// `r13_journal::JournalWriter`; tests use an in-memory fake.
pub trait RecordSink {
    /// Seals and appends one record. On success returns the record and an
    /// automatic checkpoint the store added after it, in that order.
    fn append(&mut self, body: RecordBody, at: Timestamp, policy_version: u64) -> Result<Appended, StoreError>;

    /// Appends a checkpoint record now and returns it (`None` when the store
    /// wrote one but cannot hand it back).
    fn checkpoint(&mut self, at: Timestamp, policy_version: u64) -> Result<Option<JournalRecord>, StoreError>;

    /// Retention: removes whole segments, oldest first, while the stored
    /// journal is larger than `keep_bytes`, never the newest segment and
    /// never the one holding the newest checkpoint
    /// (`r13_journal::JournalWriter::prune`). Appends nothing: the core
    /// journals what the report says was removed. `Ok(None)` means this
    /// store does not prune (the default).
    fn prune(&mut self, keep_bytes: u64) -> Result<Option<PruneReport>, StoreError> {
        let _ = keep_bytes;
        Ok(None)
    }
}

/// Where the core reads older records. The runtime implements it over the
/// journal directory; tests use an in-memory fake.
pub trait RecordSource {
    /// The newest records with `seq < before_seq` (all when `None`) for which
    /// `predicate` holds, newest first, within `limit`: the contract of
    /// `r13_journal::read_page`.
    fn page(
        &mut self,
        before_seq: Option<u64>,
        limit: PageLimit,
        predicate: &mut dyn FnMut(&JournalRecord) -> bool,
    ) -> Result<Page, StoreError>;

    /// Calls `visit` for every retained record, oldest first. The core calls
    /// it at start, and again after an append failed while the dossier had
    /// already taken the observation, to rebuild the dossier from what is
    /// actually stored (crate documentation, *A failed journal append*).
    fn replay(&mut self, visit: &mut dyn FnMut(&JournalRecord)) -> Result<(), StoreError>;
}

/// Cryptographic randomness. The runtime implements it with the system
/// generator; tests use a deterministic fake.
pub trait RandomSource {
    /// Fills `out` with random bytes.
    fn fill(&mut self, out: &mut [u8]);
}

/// How often [`draw_generation`] draws before it gives up on getting a
/// non-zero value. With 53 random bits a zero is a 2^-53 event; sixteen in a
/// row means the source is broken.
pub const GENERATION_DRAWS: usize = 16;

/// Draws a heartbeat generation: 53 random bits, never 0, so it lies in
/// `1..=MAX_SAFE_JSON_INT`. Returns 1 if the source yields zero
/// [`GENERATION_DRAWS`] times in a row (a broken source; the value is then
/// not random, which the runtime should log).
pub fn draw_generation(random: &mut dyn RandomSource) -> u64 {
    for _ in 0..GENERATION_DRAWS {
        let mut bytes = [0u8; 8];
        random.fill(&mut bytes);
        let value = u64::from_le_bytes(bytes) & MAX_SAFE_JSON_INT;
        if value != 0 {
            return value;
        }
    }
    1
}

/// What the runtime learned when it opened the journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalState {
    /// Sequence number of the newest record (0 for an empty journal).
    pub head_seq: u64,
    /// Hash of the newest record (the genesis hash for an empty journal).
    pub head_hash: String,
    /// Wall clock of the newest record; `None` for an empty journal.
    pub last_utc_ms: Option<i64>,
    /// The previous run ended with a `ServiceStop` record.
    pub previous_run_closed_cleanly: bool,
    /// `None` when the chain verified; otherwise the reason code of the break.
    pub integrity_problem: Option<String>,
}

/// Everything the core needs to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartConfig {
    /// Version string stored in `ServiceStart` and sent in `Welcome`.
    pub service_version: String,
    /// The current boot.
    pub boot: BootId,
    /// The generation the journal writer was opened with ([`draw_generation`]).
    pub generation: u64,
    /// The service's own process instance: its observations are canaries.
    pub service_process: ProcessKey,
    /// Image paths of RADAR-13's own components
    /// ([`crate::core::own_component_images`] of the running service's
    /// image): their actions are journaled but never asked about. Empty when
    /// the service's image is not known.
    pub own_images: Vec<String>,
    /// Mode of a policy store that has to be created from nothing.
    pub default_mode: Mode,
    /// The service runs as a developer console process.
    pub dev_mode: bool,
    /// The journal as opened.
    pub journal: JournalState,
    /// Sensors that get periodic self-tests.
    pub selftest_sources: Vec<SourceId>,
    /// Time between the end of one self-test of a sensor and the start of
    /// the next, in milliseconds; 0 selects
    /// [`crate::core::SELFTEST_INTERVAL_MS`]. The health monitor's freshness
    /// window of a self-tested source follows it (interval plus its grace).
    pub selftest_interval_ms: u64,
}

/// Why [`crate::core::Core::start`] refused to start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartError {
    /// The generation is 0 or above `MAX_SAFE_JSON_INT`.
    InvalidGeneration {
        /// The value given.
        generation: u64,
    },
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::InvalidGeneration { generation } => {
                write!(f, "generation {generation} is outside 1..={MAX_SAFE_JSON_INT}")
            }
        }
    }
}

impl std::error::Error for StartError {}

/// How the start went, for the runtime's log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartReport {
    /// Records visited by the replay.
    pub replayed_records: u64,
    /// The replay stopped early with this error (history is then partial).
    pub replay_error: Option<StoreError>,
    /// Policy changes from the journal applied on top of the snapshot.
    pub rolled_forward: u64,
    /// Where the policy came from.
    pub policy_origin: PolicyOrigin,
    /// What the coverage log was rebuilt from (`r13_journal::CoverageReplay`):
    /// earlier runs and coverage records replayed, and from when on the
    /// sources' states are known. All zero runs when the replay failed or
    /// the retained journal holds no earlier start: then only the time since
    /// the last record is known (as "not running").
    pub coverage: RebuildSummary,
}

/// Where the policy store of a start came from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PolicyOrigin {
    /// The snapshot, possibly rolled forward with journal records.
    #[default]
    Snapshot,
    /// No snapshot was given: an empty store in the default mode, rolled
    /// forward with journal records.
    Fresh,
    /// The given snapshot was refused by validation: an empty store in the
    /// default mode, rolled forward with journal records.
    SnapshotRefused,
}
