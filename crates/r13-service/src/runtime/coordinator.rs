//! The coordinator: one thread that owns the core, consumes the bounded
//! input channel and carries out the effects in order; start and stop of
//! the developer console service ([`run_dev`]) and of the installed service
//! ([`run_installed`], called by [`super::scm`]).
//!
//! # The two flavours
//!
//! | | developer console ([`run_dev`]) | installed service ([`run_installed`]) |
//! |---|---|---|
//! | account | the elevated administrator who started it | `LocalSystem` (refused otherwise) |
//! | data directory | `--data-dir` or `%LOCALAPPDATA%\Radar13Dev\data`, created if missing | `%ProgramData%\RADAR-13\data`, never created (`installed::InstalledLayout::check`) |
//! | `anchor.json`, `checkpoint.json` | in the data directory / `journal\` | `%ProgramData%\RADAR-13\anchor` |
//! | output | standard output and error | `%ProgramData%\RADAR-13\logs\service.log` ([`super::output`]) |
//! | journal witness | none | the Event Log, source `RADAR-13`, event 1001, at every checkpoint |
//! | pipes | `--pipe` (default `\\.\pipe\radar13-dev-v1`), developer descriptors | `\\.\pipe\radar13-v1` and its `-control`, installed descriptors ([`super::pipe`]) |
//! | control pipe admits | the same user, elevated | any elevated administrator or `SYSTEM`, any session |
//! | filtering platform | dynamic session (`WfpMode::Dev`, fail-open) | persistent set (`WfpMode::Installed`, fail-closed) |
//! | stop requests | console control handler, `ctl shutdown` | service control manager (stop, shutdown, pre-shutdown), `ctl shutdown` |
//! | `--no-etw`, `--no-wfp`, intervals | options | none: every sensor runs |
//!
//! Everything else (core, sensors, threads, loop, stop order) is the same
//! code.
//!
//! # Start ([`run_dev`])
//!
//! 1. The process token must be elevated; otherwise the service prints why
//!    and exits with [`EXIT_NOT_ELEVATED`] = 2 before touching anything.
//! 2. The data directory is created; ETW sessions left behind by killed
//!    instances are stopped (`etw::cleanup_orphans`); the console control
//!    handler is installed.
//! 3. The input channel ([`INPUT_CAPACITY`] = 16 384 inputs) is created and
//!    the product and control pipes start listening (a client that connects
//!    now waits in the channel until the core runs). A pipe that cannot be
//!    created (its name is taken, say) ends the start with
//!    [`EXIT_START_FAILED`].
//! 4. Boot id, generation (`draw_generation` over the system generator) and
//!    the service's own process key; the journal is opened (its verdict
//!    becomes `JournalState`); the policy snapshot is read (an unusable one
//!    is reported and the core starts from the journal alone).
//! 5. `Core::start`; then the threads: ticker, WTS poller, the three ETW
//!    sensors (unless `--no-etw`), the filtering platform for the sources
//!    `wfp` and `wfp_inbound` and the gateway poller (unless `--no-wfp`;
//!    then both sources are `disabled` on the board), the identity pool and
//!    the canary runner; then the start effects are carried out.
//! 6. The start-up report is printed once every started source has an
//!    outcome (or after [`STARTUP_REPORT_WAIT`] = 8 s), one tick later so
//!    that the core has taken in every `Subscribed` already sent.
//!
//! # Start of the installed service ([`run_installed`])
//!
//! 1. The layout is located (`FOLDERID_ProgramData`). If the logs directory
//!    passes its check, the service log is opened first, so every later
//!    problem is written there.
//! 2. The three directories are checked; any problem ends the start with
//!    [`EXIT_LAYOUT`] = 5. The process token must be `LocalSystem`
//!    (otherwise [`EXIT_START_FAILED`]). A start that fails here is visible
//!    only in the service log (when it could be opened) and as the service's
//!    exit code, which the service control manager writes to the System log.
//! 3. Steps 2 to 5 of the developer start follow, with the installed
//!    choices of the table above; the journal writer gets the Event Log
//!    witness right after it is opened. Each completed step advances the
//!    start checkpoint ([`Lifecycle::progress`]). One difference in step 3:
//!    a pipe that cannot be created does **not** end the start. It is
//!    written to the service log with its holder (`pipe_unavailable`), and
//!    once the other threads run, a retry thread per missing pipe creates
//!    it later (the `pipe` module, *When a name is taken*). Otherwise any
//!    process could keep the service from ever starting, and its journal
//!    from ever opening, by creating a pipe of the installed name first.
//! 4. Once the threads run, the service reports itself running
//!    ([`Lifecycle::running`]); a stop request from then on reports it
//!    stopping ([`Lifecycle::stopping`]) before the core is told.
//!
//! # The loop
//!
//! 1. A stop request (console or control pipe) becomes `Shutdown { reason }`
//!    with the cause's model stop reason (`console::StopCause::stop_reason`:
//!    `service.stop_requested` for `ctl shutdown`, `service.stop_console` for
//!    Ctrl+C, Ctrl+Break and closing the window,
//!    `service.stop_system_shutdown` for `CTRL_SHUTDOWN_EVENT`).
//! 2. The next input is taken from the coordinator's own queue (inputs that
//!    effects produced, e.g. `ClientBacklog`, or an immediate `None` answer
//!    to an identity query the full pool refused), else from the channel
//!    with a wait of at most [`LOOP_WAIT`] = 200 ms.
//! 3. `Core::handle(input, now)`; every effect is carried out in order:
//!    `Send` encodes one frame and queues it on the client's outbound queue
//!    (never a pipe write on this thread; a queue of
//!    [`BACKLOG_REPORT_FRAMES`] = 16 frames or more is reported back as
//!    `ClientBacklog`); `Disconnect` closes the connection; `ResolveIdentity`
//!    goes to the identity pool; `SetNetworkBlocked` replaces the requested
//!    block set of the filtering-platform thread; `RunSelfTest` goes to the
//!    canary runner; `PersistPolicy` replaces the snapshot atomically;
//!    `ReadSetting` and `ApplySetting` are carried out here, on this thread
//!    (`system_settings`: one engine session and one small file, a few
//!    milliseconds), and their answers go to the **front** of the own queue,
//!    so a `ctl scan-events` request runs to its reply before any other
//!    input is taken; `ReplyControl` is printed as a `scan_events` event and
//!    handed to the waiting control connection; `Stop` ends the loop.
//! 4. On `Tick`: the journal's time-based sync rule, the watchdog over the
//!    sensor threads, and the printing of board changes.
//!
//! # Stop
//!
//! Clean: the core journals `ServiceStop` with the request's reason; the
//! journal is closed (final checkpoint) and its anchor written to
//! `anchor.json`; then every thread is stopped and joined: the input channel
//! is dropped first so that no producer can block on it, control
//! connections still waiting for an answer are released
//! (`service_stopping`), ETW consumers and
//! sessions are stopped by their threads, the filtering-platform session is
//! closed (developer console: its filters disappear with it; installed
//! service: the persistent filters stay in force), pipe retry threads end,
//! the pipes stop. As a last guard
//! every session named `RADAR13-<sensor>-<own pid>` is stopped by name. A
//! loop that ends without the core having stopped (the input channel closed;
//! not expected, the runtime holds a sender) feeds `Shutdown` with
//! `service.stop_fatal` first.
//!
//! On a panic of the coordinator (unwinding is on in release builds), in
//! order: `Shutdown` with `service.stop_fatal` is fed to the core and its
//! effects are carried out (both inside `catch_unwind`; a second panic skips
//! the rest of this step), so the core journals `ServiceStop` with that
//! reason; the journal is closed and the anchor exported exactly as for a
//! clean stop; every thread is stopped. The exit code is [`EXIT_PANIC`] = 3.
//! The next start therefore sees a journal that ends with `ServiceStop`
//! (`previous_run_closed_cleanly`); the reason code says the run ended by a
//! fault. What this does not cover: a panic inside the journal writer can
//! leave it failed, and then `ServiceStop` and the closing checkpoint are
//! lost and the next start reports a gap, as for a killed process. A process
//! killed from outside (`taskkill /F`) runs nothing: the filtering-platform
//! session dies with the process (installed service: its persistent filters
//! stay), ETW sessions are stopped by the next start.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r13_journal::store::write_anchor;
use r13_journal::{Config, EventLogWitness, Integrity, JournalWriter, OpenReport};
use r13_model::{IpcError, IpcErrorCode, Mode, ProcessKey, ServerMessage, SourceId, Timestamp, reason};
use r13_wfp::WfpMode;
use r13_winsec::TokenInfo;
use r13_winsec::pipe::serve::ServeHandle;
use serde_json::json;

use super::canary::{self, CanaryRunner};
use super::cli::{RunOptions, control_pipe_name};
use super::console;
use super::emit;
use super::etw::{self, SENSORS};
use super::gateways;
use super::identity::{IdentityPool, ImageBook};
use super::installed::{self, InstalledLayout, judge_dir};
use super::output;
use super::pipe::{
    self, ControlAccess, ControlContext, ControlHub, PipeHub, PipePolicies, Queued, ScanEventsReport, WfpControl,
};
use super::store::{self, DataDir, JournalSink, JournalSource, SharedWriter, SystemRandom, lock_writer};
use super::supervise::{self, Board, BoardState, RunEnd, SensorContext, source_name};
use super::system_settings;
use super::wfp::{self, BlockRequests};
use crate::core::{
    Core, DisconnectReason, Effect, InboundStats, Input, JournalState, SensorSignal, StartConfig, StartReport,
    StopReason, draw_generation,
};

/// Capacity of the input channel.
pub const INPUT_CAPACITY: usize = 16_384;
/// Longest wait of the loop for an input.
pub const LOOP_WAIT: Duration = Duration::from_millis(200);
/// Longest wait for the sensors before the start-up report is printed.
pub const STARTUP_REPORT_WAIT: Duration = Duration::from_secs(8);
/// A client queue of this many frames is reported to the core.
pub const BACKLOG_REPORT_FRAMES: u32 = 16;
/// Longest wait for the pipe handlers at stop.
pub const SERVE_STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Exit code: clean stop.
pub const EXIT_OK: i32 = 0;
/// Exit code: the service could not start.
pub const EXIT_START_FAILED: i32 = 1;
/// Exit code: not elevated.
pub const EXIT_NOT_ELEVATED: i32 = 2;
/// Exit code: the coordinator panicked (threads and sessions were stopped).
pub const EXIT_PANIC: i32 = 3;
/// Exit code: `run --service` was not started by the service control
/// manager ([`super::scm`]).
pub const EXIT_NOT_A_SERVICE: i32 = 4;
/// Exit code: a directory of the installed layout is missing or wrong.
pub const EXIT_LAYOUT: i32 = 5;

/// Which service runs (module documentation, *The two flavours*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flavor {
    /// The developer console process (`run --dev`).
    Dev,
    /// The installed service (`run --service`).
    Installed,
}

impl Flavor {
    /// The filtering-platform object set of the flavour.
    pub const fn wfp_mode(self) -> WfpMode {
        match self {
            Flavor::Dev => WfpMode::Dev,
            Flavor::Installed => WfpMode::Installed,
        }
    }

    /// `dev` or `service`, as printed.
    pub const fn word(self) -> &'static str {
        match self {
            Flavor::Dev => "dev",
            Flavor::Installed => "service",
        }
    }
}

/// What the service control manager learns of a run (no-ops in the
/// developer console). Implementations must return promptly.
pub trait Lifecycle {
    /// A start step completed.
    fn progress(&self);
    /// The service is running and accepts controls.
    fn running(&self);
    /// The service is stopping (called once a stop is requested, and again
    /// before the final steps; repeated calls change nothing).
    fn stopping(&self);
}

/// The developer console's [`Lifecycle`]: nobody to tell.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoLifecycle;

impl Lifecycle for NoLifecycle {
    fn progress(&self) {}
    fn running(&self) {}
    fn stopping(&self) {}
}

/// A supervised sensor thread and how to start it again.
struct SensorThread {
    sources: Vec<SourceId>,
    name: String,
    handle: Option<JoinHandle<()>>,
    runner: Arc<dyn Fn(&SensorContext) -> RunEnd + Send + Sync>,
}

fn sensor_thread_needs_restart(handle: Option<&JoinHandle<()>>) -> bool {
    // None also means a previous replacement could not be spawned. Retry
    // on the next watchdog tick instead of abandoning this sensor forever.
    handle.is_none_or(JoinHandle::is_finished)
}

/// Counters of the runtime, printed at stop.
#[derive(Clone, Copy, Debug, Default)]
struct RuntimeStats {
    inputs: u64,
    effects: u64,
    frames_queued: u64,
    frames_refused: u64,
    encode_errors: u64,
    identity_refused: u64,
    canary_refused: u64,
    persist_errors: u64,
    journal_sync_errors: u64,
    sensor_threads_restarted: u64,
    control_replies_lost: u64,
}

/// One confirmed storage path is enough: snapshots are atomically replaced,
/// while journaled policy records can reconstruct the new policy after restart.
struct PolicyStorage {
    snapshot_error: Option<String>,
    journal_error: Option<String>,
    durable: bool,
}

fn confirm_policy_storage(
    snapshot: Result<(), String>,
    journaled: bool,
    sync_journal: impl FnOnce() -> Result<(), String>,
) -> PolicyStorage {
    let Err(error) = snapshot else {
        return PolicyStorage { snapshot_error: None, journal_error: None, durable: true };
    };
    let journal =
        if journaled { sync_journal() } else { Err("not every policy change reached the journal".to_string()) };
    PolicyStorage { snapshot_error: Some(error), durable: journal.is_ok(), journal_error: journal.err() }
}

/// The rule may exist in memory, so an unconfirmed durable write is an
/// unknown outcome, never a successful acknowledgement or a claimed rollback.
fn confirm_decision_storage(message: &mut ServerMessage, unconfirmed_version: Option<u64>) {
    if let ServerMessage::DecisionResult { policy_version, rule, error, scope, .. } = message
        && error.is_none()
        && unconfirmed_version == Some(*policy_version)
    {
        *rule = None;
        *scope = None;
        *error = Some(IpcError {
            code: IpcErrorCode::Unavailable,
            message: "the policy storage could not confirm durability; the decision outcome is unknown".into(),
        });
    }
}

/// Everything the running service owns.
struct Runtime {
    options: RunOptions,
    flavor: Flavor,
    data: DataDir,
    core: Core,
    rx: Option<Receiver<Input>>,
    tx: SyncSender<Input>,
    stop: Arc<AtomicBool>,
    board: Arc<Board>,
    hub: Arc<PipeHub>,
    controls: Arc<ControlHub>,
    pipes: SharedPipes,
    /// Threads creating pipes the installed service could not create at
    /// start (the `pipe` module, *When a name is taken*).
    pipe_retries: Vec<JoinHandle<()>>,
    writer: SharedWriter,
    blocks: Arc<BlockRequests>,
    identity: Option<IdentityPool>,
    canary: Option<CanaryRunner>,
    sensors: Vec<SensorThread>,
    other_threads: Vec<JoinHandle<()>>,
    queue: VecDeque<Input>,
    started_at: Instant,
    settled_ticks: u32,
    startup_printed: bool,
    stop_reason: Option<StopReason>,
    stats: RuntimeStats,
    start_report: StartReport,
    open_report: OpenReport,
    orphans: etw::Cleanup,
    shut_down: bool,
}

/// The pipes being served; a retry thread adds the ones it creates late.
type SharedPipes = Arc<Mutex<Vec<ServeHandle>>>;

/// Creates and serves one pipe (tried again by a retry thread).
type PipeStart = Box<dyn FnMut() -> Result<ServeHandle, String> + Send>;

fn lock_pipes(pipes: &SharedPipes) -> MutexGuard<'_, Vec<ServeHandle>> {
    pipes.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Stops every pipe being served.
fn stop_pipes(pipes: &SharedPipes) {
    let serving: Vec<ServeHandle> = lock_pipes(pipes).drain(..).collect();
    for mut serving in serving {
        if let Err(error) = serving.stop(SERVE_STOP_TIMEOUT) {
            diag!("radar13-service: pipe stop: {error}");
        }
    }
}

fn now() -> Timestamp {
    r13_winsec::clock::now()
}

fn journal_state(report: &OpenReport, writer: &JournalWriter) -> JournalState {
    JournalState {
        head_seq: writer.head().seq,
        head_hash: writer.head().hash.clone(),
        last_utc_ms: report.last_utc_ms,
        previous_run_closed_cleanly: report.previous_run_closed_cleanly,
        integrity_problem: match &report.integrity {
            Integrity::Verified => None,
            Integrity::Broken { breaks, .. } => {
                Some(breaks.first().map_or(reason::JOURNAL_HASH_MISMATCH, |first| first.kind.code()).to_string())
            }
        },
    }
}

/// Runs the developer console service until it is stopped; returns the exit code.
pub fn run_dev(options: &RunOptions) -> i32 {
    let token = match TokenInfo::current_process() {
        Ok(token) => token,
        Err(error) => {
            diag!("radar13-service: cannot read the process token: {error}");
            return EXIT_START_FAILED;
        }
    };
    if !token.elevated {
        diag!(
            "radar13-service: run --dev must be started from an elevated console (Run as administrator).\n\
             ETW sessions for Win32k and Kernel-Process, filtering-platform filters and net events, and the\n\
             administrator-owned pipe all require an elevated administrator. Nothing was started."
        );
        emit("refused", json!({ "reason": "not_elevated" }));
        return EXIT_NOT_ELEVATED;
    }
    let Some(root) = options.data_dir.clone().or_else(store::default_data_dir) else {
        diag!("radar13-service: no --data-dir and LOCALAPPDATA is not set");
        return EXIT_START_FAILED;
    };
    let data = DataDir::new(root);
    if let Err(error) = data.create() {
        diag!("radar13-service: cannot create the data directory {}: {error}", data.root().display());
        return EXIT_START_FAILED;
    }
    let orphans = cleanup_orphans();
    if let Err(error) = console::install_ctrl_handler() {
        diag!("radar13-service: {error}; Ctrl+C will end the process without an orderly stop");
    }
    let code = run_runtime(options, Flavor::Dev, data, &token, orphans, &NoLifecycle);
    console::mark_finished();
    code
}

/// Runs the installed service until it is stopped (module documentation,
/// *Start of the installed service*); returns the exit code. Called by
/// [`super::scm`] on the service's main thread.
pub fn run_installed(lifecycle: &dyn Lifecycle) -> i32 {
    let layout = match InstalledLayout::locate() {
        Ok(layout) => layout,
        Err(error) => {
            diag!("radar13-service: the installed layout cannot be located: {error}");
            return EXIT_LAYOUT;
        }
    };
    let logs = std::fs::symlink_metadata(&layout.logs).ok().map(|meta| {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes()
    });
    if judge_dir(logs).is_ok()
        && let Err(error) = output::open_service_log(&layout.logs)
    {
        diag!("radar13-service: the service log cannot be opened: {error}");
    }
    if let Err(problem) = layout.check() {
        diag!("radar13-service: {problem}; the service does not start");
        emit("start_failed", json!({ "error": problem, "flavor": Flavor::Installed.word() }));
        return EXIT_LAYOUT;
    }
    lifecycle.progress();
    let token = match TokenInfo::current_process() {
        Ok(token) => token,
        Err(error) => {
            diag!("radar13-service: cannot read the process token: {error}");
            return EXIT_START_FAILED;
        }
    };
    if !token.is_system {
        diag!("radar13-service: run --service must run as LocalSystem (the installer configures that)");
        emit("refused", json!({ "reason": "not_local_system", "flavor": Flavor::Installed.word() }));
        return EXIT_START_FAILED;
    }
    let data = DataDir::new(&layout.data).with_anchor_dir(&layout.anchor);
    if let Err(error) = data.create() {
        diag!("radar13-service: cannot create the journal directory in {}: {error}", data.root().display());
        return EXIT_START_FAILED;
    }
    let orphans = cleanup_orphans();
    lifecycle.progress();
    let options = RunOptions {
        data_dir: Some(layout.data.clone()),
        pipe: installed::PIPE_NAME.to_string(),
        no_etw: false,
        no_wfp: false,
        selftest_interval_s: None,
        test_panic_after_s: None,
    };
    run_runtime(&options, Flavor::Installed, data, &token, orphans, lifecycle)
}

/// Stops ETW sessions left behind by killed instances.
fn cleanup_orphans() -> etw::Cleanup {
    match etw::cleanup_orphans() {
        Ok(cleanup) => cleanup,
        Err(error) => {
            diag!("radar13-service: listing ETW sessions failed ({error}); no cleanup was done");
            etw::Cleanup::default()
        }
    }
}

/// Starts the runtime, runs the loop and stops; the exit code.
fn run_runtime(
    options: &RunOptions,
    flavor: Flavor,
    data: DataDir,
    token: &TokenInfo,
    orphans: etw::Cleanup,
    lifecycle: &dyn Lifecycle,
) -> i32 {
    let protection_profile = match flavor {
        Flavor::Dev => r13_winsec::self_protection::Profile::DeveloperService,
        Flavor::Installed => r13_winsec::self_protection::Profile::Service,
    };
    match r13_winsec::self_protection::inspect_current(protection_profile) {
        Ok(report) => emit("self_protection", json!({ "report": report })),
        Err(error) => emit("self_protection", json!({ "error": error.to_string() })),
    }
    let mut runtime = match Runtime::start(options, flavor, data, token, orphans, lifecycle) {
        Ok(runtime) => runtime,
        Err(error) => {
            diag!("radar13-service: start failed: {error}");
            emit("start_failed", json!({ "error": error }));
            etw::stop_own_sessions();
            return EXIT_START_FAILED;
        }
    };
    lifecycle.running();
    let outcome = catch_unwind(AssertUnwindSafe(|| runtime.run_loop(lifecycle)));
    lifecycle.stopping();
    let code = match outcome {
        Ok(()) => {
            runtime.finish_clean();
            EXIT_OK
        }
        Err(_) => {
            diag!("radar13-service: the coordinator panicked; stopping every thread and session");
            runtime.finish_after_panic();
            EXIT_PANIC
        }
    };
    drop(runtime);
    code
}

impl Runtime {
    fn start(
        options: &RunOptions,
        flavor: Flavor,
        data: DataDir,
        token: &TokenInfo,
        orphans: etw::Cleanup,
        lifecycle: &dyn Lifecycle,
    ) -> Result<Self, String> {
        let (tx, rx) = sync_channel::<Input>(INPUT_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let board = Arc::new(Board::new());
        // Installed: elevated clients of every session share the product pipe's instances.
        let hub = Arc::new(match flavor {
            Flavor::Dev => PipeHub::new(),
            Flavor::Installed => PipeHub::with_session_cap(pipe::MAX_CONNECTIONS_PER_SESSION),
        });
        let controls = Arc::new(ControlHub::new());
        let blocks = Arc::new(BlockRequests::new());

        let (policies, access, wfp_control) = match flavor {
            Flavor::Dev => {
                (PipePolicies::developer()?, ControlAccess::SameUser { service_user_sid: token.user_sid.clone() }, None)
            }
            Flavor::Installed => (
                PipePolicies::installed(),
                ControlAccess::Administrators,
                Some(WfpControl { requests: Arc::clone(&blocks), board: Arc::clone(&board) }),
            ),
        };
        let product_start: PipeStart = {
            let (name, policy, hub, tx) =
                (options.pipe.clone(), policies.product.clone(), Arc::clone(&hub), tx.clone());
            let access = match flavor {
                Flavor::Dev => pipe::ProductAccess::Developer,
                Flavor::Installed => pipe::ProductAccess::Administrators,
            };
            Box::new(move || pipe::start_product_pipe(&name, &policy, Arc::clone(&hub), tx.clone(), access))
        };
        let control_name = control_pipe_name(&options.pipe);
        let control_start: PipeStart = {
            let context = ControlContext { access, tx: tx.clone(), hub: Arc::clone(&controls), wfp: wfp_control };
            let (name, policy) = (control_name.clone(), policies.control.clone());
            Box::new(move || pipe::start_control_pipe(&name, &policy, context.clone()))
        };
        let pipes: SharedPipes = Arc::default();
        let mut missing_pipes: Vec<(String, PipeStart)> = Vec::new();
        for (name, mut start) in [(options.pipe.clone(), product_start), (control_name, control_start)] {
            match start() {
                Ok(handle) => lock_pipes(&pipes).push(handle),
                Err(error) if flavor == Flavor::Dev => {
                    stop_pipes(&pipes);
                    return Err(error);
                }
                Err(error) => {
                    // Installed service: never a precondition of the start
                    // (the `pipe` module, *When a name is taken*).
                    let holder = pipe::pipe_holder(&name);
                    diag!(
                        "radar13-service: {error}; held by {holder}; the service starts without this pipe and \
                         tries again"
                    );
                    emit(
                        "pipe_unavailable",
                        json!({
                            "pipe": name,
                            "error": error,
                            "holder": holder,
                            "retry_after_s": pipe::pipe_retry_delay(1).as_secs(),
                        }),
                    );
                    missing_pipes.push((name, start));
                }
            }
        }
        lifecycle.progress();

        let boot = r13_winsec::boot::boot_id().map_err(|error| format!("boot id: {error}"))?;
        let mut random = SystemRandom::new();
        let generation = draw_generation(&mut random);
        let service_process: ProcessKey =
            r13_etw::canary::current_process_key().map_err(|error| format!("own process key: {error}"))?;
        let mut config = Config::new(boot.clone(), generation);
        if let Some(anchor_dir) = data.anchor_dir() {
            config = config.with_anchor_dir(anchor_dir);
        }
        let (mut writer, open_report) = JournalWriter::open(data.journal(), config)
            .map_err(|error| format!("journal {}: {error}", data.journal().display()))?;
        if flavor == Flavor::Installed {
            writer.set_witness(Box::new(EventLogWitness::product()));
        }
        let state = journal_state(&open_report, &writer);
        let writer: SharedWriter = Arc::new(std::sync::Mutex::new(Some(writer)));
        lifecycle.progress();
        let policy = match store::read_policy(&data.policy()) {
            Ok(policy) => policy,
            Err(error) => {
                diag!("radar13-service: {error}; the policy is rebuilt from the journal");
                None
            }
        };
        let selftest_sources =
            if options.no_etw { Vec::new() } else { vec![SourceId::Win32kClipboard, SourceId::Win32kKeyboard] };
        let own_images = std::env::current_exe()
            .map(|exe| crate::core::own_component_images(&exe.to_string_lossy()))
            .unwrap_or_default();
        let config = StartConfig {
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            boot,
            generation,
            service_process,
            own_images,
            default_mode: Mode::Ask,
            dev_mode: flavor == Flavor::Dev,
            journal: state,
            selftest_sources,
            selftest_interval_ms: options.selftest_interval_s.map_or(0, |s| s.saturating_mul(1_000)),
        };
        let started = Core::start(
            config,
            policy,
            Box::new(JournalSink::new(Arc::clone(&writer))),
            Box::new(JournalSource::new(data.journal())),
            Box::new(random),
            now(),
        )
        .map_err(|error| format!("core: {error}"))?;

        let mut runtime = Runtime {
            options: options.clone(),
            flavor,
            data,
            core: started.core,
            rx: Some(rx),
            tx: tx.clone(),
            stop: Arc::clone(&stop),
            board: Arc::clone(&board),
            hub,
            controls,
            pipes,
            pipe_retries: Vec::new(),
            writer,
            blocks,
            identity: None,
            canary: None,
            sensors: Vec::new(),
            other_threads: Vec::new(),
            queue: VecDeque::new(),
            started_at: Instant::now(),
            settled_ticks: 0,
            startup_printed: false,
            stop_reason: None,
            stats: RuntimeStats::default(),
            start_report: started.report,
            open_report,
            orphans,
            shut_down: false,
        };
        lifecycle.progress();
        runtime.spawn_threads().map_err(|error| format!("threads: {error}"))?;
        for (name, start) in missing_pipes {
            match pipe::spawn_pipe_retry(name.clone(), Arc::clone(&stop), Arc::clone(&runtime.pipes), start) {
                Ok(handle) => runtime.pipe_retries.push(handle),
                Err(error) => diag!("radar13-service: no retry for pipe {name}: {error}; it stays unserved"),
            }
        }
        runtime.execute(started.effects);
        Ok(runtime)
    }

    fn context(&self) -> SensorContext {
        SensorContext { tx: self.tx.clone(), stop: Arc::clone(&self.stop), board: Arc::clone(&self.board) }
    }

    fn spawn_sensor(
        &mut self,
        sources: Vec<SourceId>,
        name: String,
        runner: Arc<dyn Fn(&SensorContext) -> RunEnd + Send + Sync>,
    ) -> std::io::Result<()> {
        let run = Arc::clone(&runner);
        let handle = supervise::spawn_supervised(&name, sources.clone(), self.context(), move |ctx| run(ctx))?;
        self.sensors.push(SensorThread { sources, name, handle: Some(handle), runner });
        Ok(())
    }

    fn spawn_threads(&mut self) -> std::io::Result<()> {
        self.other_threads.push(supervise::spawn_ticker(self.tx.clone(), Arc::clone(&self.stop))?);
        let book = Arc::new(ImageBook::new());
        self.identity = Some(IdentityPool::start(self.tx.clone(), Arc::clone(&self.stop), Arc::clone(&book))?);
        self.canary = Some(CanaryRunner::start(self.tx.clone(), Arc::clone(&self.stop))?);
        self.spawn_sensor(vec![SourceId::Wts], "r13-wts".into(), Arc::new(supervise::run_wts))?;
        for (source, name, runner) in [
            (SourceId::OsProtection, "r13-os-protection", super::defense::run_os as fn(&SensorContext) -> RunEnd),
            (SourceId::Persistence, "r13-persistence", super::defense::run_persistence),
            (SourceId::WindowsSecurity, "r13-security-log", super::defense::run_logs),
            (SourceId::SystemMonitor, "r13-system-monitor", super::defense::run_sysmon),
            (SourceId::ProcessAccess, "r13-process-access", super::defense::run_access),
            (SourceId::FileActivity, "r13-file-activity", super::defense::run_files),
        ] {
            self.spawn_sensor(vec![source], name.into(), Arc::new(runner))?;
        }
        if self.options.no_etw {
            self.board.set(SourceId::ProcessExecution, BoardState::Disabled("--no-etw"));
            for spec in SENSORS {
                self.board.set(spec.source, BoardState::Disabled("--no-etw"));
            }
        } else {
            self.spawn_sensor(
                vec![SourceId::ProcessExecution],
                "r13-process-execution".into(),
                Arc::new(super::defense::launches::run),
            )?;
            for spec in SENSORS {
                let book = (spec.source == SourceId::KernelProcess).then(|| Arc::clone(&book));
                self.spawn_sensor(
                    vec![spec.source],
                    format!("r13-etw-{}", spec.label),
                    Arc::new(move |ctx: &SensorContext| etw::run_sensor(spec, ctx, book.clone())),
                )?;
            }
        }
        if self.options.no_wfp {
            self.board.set(SourceId::Wfp, BoardState::Disabled("--no-wfp"));
            self.board.set(SourceId::WfpInbound, BoardState::Disabled("--no-wfp"));
        } else {
            // One engine session and one net-event subscription feed both
            // sources: own drops `wfp`, other filters' inbound drops
            // `wfp_inbound` (see the `wfp` module).
            let blocks = Arc::clone(&self.blocks);
            let mode = self.flavor.wfp_mode();
            self.spawn_sensor(
                vec![SourceId::Wfp, SourceId::WfpInbound],
                "r13-wfp".into(),
                Arc::new(move |ctx: &SensorContext| wfp::run_wfp(ctx, &blocks, mode)),
            )?;
            self.other_threads.push(gateways::spawn_gateway_poller(self.tx.clone(), Arc::clone(&self.stop))?);
        }
        Ok(())
    }

    fn run_loop(&mut self, lifecycle: &dyn Lifecycle) {
        loop {
            if self.stop_reason.is_none()
                && let Some(cause) = console::stop_requested()
            {
                lifecycle.stopping();
                let reason = cause.stop_reason();
                emit("stopping", json!({ "cause": cause.name(), "reason": reason.code() }));
                self.stop_reason = Some(reason);
                self.queue.push_back(Input::Shutdown { reason });
            }
            if let Some(after) = self.options.test_panic_after_s
                && self.started_at.elapsed() >= Duration::from_secs(after)
            {
                std::panic::panic_any("deliberate coordinator panic (--test-panic-after-s)");
            }
            let input = match self.queue.pop_front() {
                Some(input) => input,
                None => {
                    let Some(rx) = &self.rx else { break };
                    match rx.recv_timeout(LOOP_WAIT) {
                        Ok(input) => input,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            };
            self.stats.inputs = self.stats.inputs.saturating_add(1);
            let tick = matches!(input, Input::Tick);
            let now = now();
            let effects = self.core.handle(input, now);
            if self.execute(effects) {
                break;
            }
            if tick {
                self.on_tick(now);
            }
        }
    }

    /// Carries out effects in order; `true` after `Stop`.
    fn execute(&mut self, effects: Vec<Effect>) -> bool {
        let mut stop = false;
        let mut unconfirmed_policy_version = None;
        for effect in effects {
            self.stats.effects = self.stats.effects.saturating_add(1);
            match effect {
                Effect::Send { client, mut message } => {
                    confirm_decision_storage(&mut message, unconfirmed_policy_version);
                    match r13_policy::frame::encode(&*message) {
                        Ok(frame) => match self.hub.send(client, frame) {
                            Queued::Queued { frames, bytes } => {
                                self.stats.frames_queued = self.stats.frames_queued.saturating_add(1);
                                if frames >= BACKLOG_REPORT_FRAMES {
                                    self.queue.push_back(Input::ClientBacklog {
                                        client,
                                        queued_frames: frames,
                                        queued_bytes: bytes,
                                    });
                                }
                            }
                            Queued::Overflow | Queued::Unknown => {
                                self.stats.frames_refused = self.stats.frames_refused.saturating_add(1);
                            }
                        },
                        Err(_) => self.stats.encode_errors = self.stats.encode_errors.saturating_add(1),
                    }
                }
                Effect::Disconnect { client, reason } => {
                    // A hello timeout flushes like any other disconnect: what is
                    // queued (error replies at most) goes out within 2 s.
                    self.hub.disconnect(client, reason == DisconnectReason::SlowClient);
                }
                Effect::ResolveIdentity { query } => {
                    let refused = match &self.identity {
                        Some(pool) => pool.submit(query),
                        None => Some(query),
                    };
                    if let Some(query) = refused {
                        self.stats.identity_refused = self.stats.identity_refused.saturating_add(1);
                        self.queue.push_back(Input::IdentityResolved { query, resolution: None });
                    }
                }
                Effect::SetNetworkBlocked { targets } => {
                    if self.options.no_wfp {
                        if !targets.is_empty() {
                            diag!("radar13-service: {} network block(s) requested, but --no-wfp", targets.len());
                        }
                    } else {
                        self.blocks.set(targets);
                    }
                }
                Effect::RunSelfTest { source, test } => {
                    let queued = self.canary.as_ref().is_some_and(|runner| runner.submit(source, test));
                    if !queued {
                        self.stats.canary_refused = self.stats.canary_refused.saturating_add(1);
                        self.queue.push_back(Input::Sensor { source, signal: canary::refused(test) });
                    }
                }
                Effect::PersistPolicy { snapshot, journaled } => {
                    let stored =
                        confirm_policy_storage(store::write_policy(self.data.root(), &snapshot), journaled, || {
                            let mut guard = lock_writer(&self.writer);
                            let writer = guard.as_mut().ok_or_else(|| "journal writer is not available".to_string())?;
                            writer.sync().map_err(|error| error.to_string())
                        });
                    if let Some(error) = stored.snapshot_error {
                        self.stats.persist_errors = self.stats.persist_errors.saturating_add(1);
                        diag!("radar13-service: policy snapshot: {error}");
                    }
                    if !stored.durable {
                        unconfirmed_policy_version = Some(snapshot.version);
                        diag!(
                            "radar13-service: policy durability unconfirmed: {}",
                            stored.journal_error.unwrap_or_default()
                        );
                    } else if unconfirmed_policy_version == Some(snapshot.version) {
                        unconfirmed_policy_version = None;
                    }
                }
                Effect::ReadSetting { request } => {
                    let facts = system_settings::read_facts(self.data.root());
                    self.queue.push_front(Input::SettingRead { request, facts });
                }
                Effect::ApplySetting { request, facts, plan } => {
                    let applied = system_settings::apply(self.data.root(), &plan, now().utc_ms);
                    self.queue.push_front(Input::SettingApplied { request, facts, plan, applied });
                }
                Effect::ReplyControl { control, reply } => {
                    let report = ScanEventsReport::of(&reply);
                    emit("scan_events", serde_json::to_value(&report).unwrap_or_default());
                    if !self.controls.deliver(control, *reply) {
                        self.stats.control_replies_lost = self.stats.control_replies_lost.saturating_add(1);
                    }
                }
                Effect::Stop => stop = true,
            }
        }
        stop
    }

    fn on_tick(&mut self, now: Timestamp) {
        // Release the writer lock before the core handles the failure: that
        // path may try to journal its health transition through the same lock.
        let sync_error = lock_writer(&self.writer).as_mut().and_then(|writer| writer.sync_if_due(now).err());
        if let Some(error) = sync_error {
            self.stats.journal_sync_errors = self.stats.journal_sync_errors.saturating_add(1);
            if self.stats.journal_sync_errors == 1 {
                diag!("radar13-service: journal background sync: {error}");
            }
            self.queue.push_front(Input::Sensor {
                source: SourceId::Journal,
                signal: SensorSignal::Failed { reason: error.code().to_string() },
            });
        }
        self.watchdog();
        if self.board.take_changed() && self.startup_printed {
            emit("sensors", json!({ "sensors": self.board_json() }));
        }
        if !self.startup_printed {
            let settled = self.board.settled();
            if settled {
                self.settled_ticks = self.settled_ticks.saturating_add(1);
            }
            if self.settled_ticks >= 2 || self.started_at.elapsed() >= STARTUP_REPORT_WAIT {
                self.print_startup(now);
                self.startup_printed = true;
            }
        }
    }

    /// Restarts a sensor thread that ended although no stop was requested
    /// (`supervise` catches panics of a run, so this is a second line).
    fn watchdog(&mut self) {
        if self.stop.load(Ordering::SeqCst) {
            return;
        }
        let context = self.context();
        for sensor in &mut self.sensors {
            if sensor_thread_needs_restart(sensor.handle.as_ref()) {
                if let Some(handle) = sensor.handle.take() {
                    let _ = handle.join();
                }
                for source in &sensor.sources {
                    self.queue.push_back(Input::Sensor {
                        source: *source,
                        signal: SensorSignal::Failed { reason: reason::FAILED.into() },
                    });
                }
                let run = Arc::clone(&sensor.runner);
                let sources = sensor.sources.clone();
                match supervise::spawn_supervised(&sensor.name, sources, context.clone(), move |ctx| run(ctx)) {
                    Ok(handle) => {
                        sensor.handle = Some(handle);
                        self.stats.sensor_threads_restarted = self.stats.sensor_threads_restarted.saturating_add(1);
                    }
                    Err(error) => diag!("radar13-service: cannot restart {}: {error}", sensor.name),
                }
            }
        }
    }

    fn board_json(&self) -> serde_json::Value {
        let pid = std::process::id();
        let entries = self.board.snapshot();
        let sensors: Vec<serde_json::Value> = entries
            .iter()
            .map(|(source, entry)| {
                let session =
                    SENSORS.iter().find(|spec| spec.source == *source).map(|spec| etw::session_name(spec.label, pid));
                let (detail, why) = match &entry.state {
                    BoardState::Working { detail } => (Some(detail.clone()), None),
                    BoardState::Failed { reason } => (None, Some(reason.clone())),
                    BoardState::Disabled(flag) => (None, Some(format!("disabled by {flag}"))),
                    BoardState::Pending | BoardState::Stopped => (None, None),
                };
                json!({
                    "source": source_name(*source),
                    "state": entry.state.label(),
                    "session": session,
                    "detail": detail,
                    "reason": why,
                    "failures": entry.failures,
                })
            })
            .collect();
        serde_json::Value::Array(sensors)
    }

    fn print_startup(&self, now: Timestamp) {
        let integrity = match &self.open_report.integrity {
            Integrity::Verified => "verified".to_string(),
            Integrity::Broken { breaks, total } => {
                format!("broken ({total} breaks, first {})", breaks.first().map_or("?", |b| b.kind.code()))
            }
        };
        let capabilities = self.core.capabilities(now);
        let selftests = self.options.selftest_interval_s.unwrap_or(crate::core::SELFTEST_INTERVAL_MS / 1_000);
        emit(
            "started",
            json!({
                "service_version": env!("CARGO_PKG_VERSION"),
                "pid": std::process::id(),
                "dev_mode": self.flavor == Flavor::Dev,
                "flavor": self.flavor.word(),
                "wfp_set": self.flavor.wfp_mode(),
                "journal_witness": (self.flavor == Flavor::Installed).then_some("event_log"),
                "separate_anchor_dir": self.data.anchor_dir().is_some(),
                "pipe": self.options.pipe,
                "control_pipe": control_pipe_name(&self.options.pipe),
                "generation": self.core.generation(),
                "journal": {
                    "records_found": self.open_report.records,
                    "last_seq": self.open_report.last_seq,
                    "previous_run_closed_cleanly": self.open_report.previous_run_closed_cleanly,
                    "integrity": integrity,
                    "torn_tail": self.open_report.torn_tail,
                },
                "coverage_rebuilt": {
                    "runs": self.start_report.coverage.runs,
                    "records": self.start_report.coverage.records,
                    "known_since_utc_ms": self.start_report.coverage.known_since_utc_ms,
                },
                "policy": {
                    "origin": format!("{:?}", self.start_report.policy_origin),
                    "version": self.core.policy().version(),
                    "mode": self.core.policy().mode(),
                    "rules": self.core.policy().len(),
                    "replayed_records": self.start_report.replayed_records,
                    "rolled_forward": self.start_report.rolled_forward,
                },
                "selftest_interval_s": selftests,
                "etw_orphans_stopped": self.orphans.stopped,
                "etw_listing_truncated": self.orphans.truncated,
                "sensors": self.board_json(),
                "capabilities": capabilities,
            }),
        );
    }

    /// Stops every thread (idempotent). The channel is dropped first so that
    /// no producer can block on it.
    fn shutdown_threads(&mut self) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        self.stop.store(true, Ordering::SeqCst);
        self.rx = None;
        self.queue.clear();
        self.hub.close_all();
        self.controls.close_all();
        // A retry thread ends within one slice of the stop flag; joined
        // first, so no pipe it creates is left behind.
        for handle in self.pipe_retries.drain(..) {
            let _ = handle.join();
        }
        stop_pipes(&self.pipes);
        for sensor in &mut self.sensors {
            if let Some(handle) = sensor.handle.take() {
                let _ = handle.join();
            }
        }
        for handle in self.other_threads.drain(..) {
            let _ = handle.join();
        }
        if let Some(pool) = self.identity.take() {
            pool.join();
        }
        if let Some(runner) = self.canary.take() {
            runner.join();
        }
        let left = etw::stop_own_sessions();
        if !left.is_empty() {
            diag!("radar13-service: ETW sessions were still running and were stopped by name: {left:?}");
        }
    }

    /// Feeds `Shutdown { reason }` to a core that has not stopped and carries
    /// out its effects. Returns whether the core has stopped afterwards.
    fn stop_core(&mut self, reason: StopReason) -> bool {
        if !self.core.is_stopped() {
            self.stop_reason.get_or_insert(reason);
            let effects = self.core.handle(Input::Shutdown { reason }, now());
            self.execute(effects);
        }
        self.core.is_stopped()
    }

    /// Closes the journal (final checkpoint) and exports its anchor. Also
    /// returns the witness counters as they were before the close (the
    /// writer is consumed by it; the closing checkpoint's own witness call is
    /// not counted there).
    fn close_journal(&mut self) -> (Option<r13_journal::store::Anchor>, Option<serde_json::Value>) {
        let now = now();
        let version = self.core.policy().version();
        let writer = lock_writer(&self.writer).take();
        let witness = writer.as_ref().filter(|_| self.flavor == Flavor::Installed).map(|writer| {
            let stats = writer.witness_stats();
            json!({
                "recorded": stats.recorded,
                "failed": stats.failed,
                "last_error": writer.witness_error().map(|error| error.kind.word()),
            })
        });
        let anchor = match writer.map(|writer| writer.close(now, version)) {
            Some(Ok(anchor)) => {
                if let Err(error) = write_anchor(self.data.anchor(), &anchor) {
                    diag!("radar13-service: anchor export: {error}");
                }
                Some(anchor)
            }
            Some(Err(error)) => {
                diag!("radar13-service: journal close: {error}");
                None
            }
            None => None,
        };
        (anchor, witness)
    }

    fn finish_clean(&mut self) {
        // The loop ends with the core stopped; anything else is a fault.
        self.stop_core(StopReason::Fatal);
        let (anchor, witness) = self.close_journal();
        let core_stats = self.core.stats();
        let gauges = self.core.gauges();
        let inbound = self.core.inbound_stats();
        let keywords = self.core.net_event_keywords().map(r13_model::setting_value_hex);
        let cached = self.identity.as_ref().map_or(0, IdentityPool::cached);
        let identity = self.identity.as_ref().map(|pool| pool.stats().to_json());
        self.shutdown_threads();
        let left: Vec<String> = SENSORS
            .iter()
            .map(|spec| etw::session_name(spec.label, std::process::id()))
            .filter(|name| r13_etw::session_exists(name).unwrap_or(false))
            .collect();
        emit(
            "stopped",
            json!({
                "reason": self.stop_reason.map(StopReason::code),
                "clean": true,
                "anchor": anchor.map(|a| json!({ "seq": a.seq, "hash": a.hash })),
                "journal_witness": witness,
                "wfp_enforcement_withdrawn": self.blocks.is_withdrawn(),
                "service_log": output::log_stats().map(|stats| json!({
                    "lines_written": stats.lines_written,
                    "lines_lost": stats.lines_lost,
                    "rotations": stats.rotations,
                })),
                "etw_sessions_left": left,
                "runtime": {
                    "inputs": self.stats.inputs,
                    "effects": self.stats.effects,
                    "frames_queued": self.stats.frames_queued,
                    "frames_refused": self.stats.frames_refused,
                    "encode_errors": self.stats.encode_errors,
                    "identity_refused": self.stats.identity_refused,
                    "identity_cache": cached,
                    "identity": identity,
                    "canary_refused": self.stats.canary_refused,
                    "persist_errors": self.stats.persist_errors,
                    "journal_sync_errors": self.stats.journal_sync_errors,
                    "sensor_threads_restarted": self.stats.sensor_threads_restarted,
                    "control_replies_lost": self.stats.control_replies_lost,
                },
                "inbound": inbound_stop_json(inbound, keywords, gauges.scan_remotes, gauges.scan_allowlisted),
                "core": {
                    "lost_records": core_stats.lost_records,
                    "dossier_rebuilds": core_stats.dossier_rebuilds,
                    "reattributed": core_stats.reattributed,
                    "rules_truncated": core_stats.rules_truncated,
                    "canary_observations": core_stats.canary_observations,
                    "prompts_issued": core_stats.prompts_issued,
                    "rate_limited": core_stats.rate_limited,
                    "bad_frames": core_stats.bad_frames,
                    "flood_dropped": gauges.flood_dropped,
                    "forced_releases": gauges.forced_releases,
                    "live_processes": gauges.live_processes,
                    "processes_refused": gauges.processes_refused,
                    "ring_records": gauges.ring_records,
                },
            }),
        );
    }

    /// The panic path (module documentation, *Stop*).
    fn finish_after_panic(&mut self) {
        let stopped = catch_unwind(AssertUnwindSafe(|| self.stop_core(StopReason::Fatal))).unwrap_or(false);
        if !stopped {
            diag!("radar13-service: the core did not stop after the panic; ServiceStop may be missing");
        }
        let (anchor, _) = self.close_journal();
        if anchor.is_none()
            && let Some(writer) = lock_writer(&self.writer).as_mut()
        {
            let _ = writer.sync();
        }
        self.shutdown_threads();
        emit(
            "stopped",
            json!({
                "reason": StopReason::Fatal.code(),
                "clean": false,
                "core_stopped": stopped,
                "anchor": anchor.map(|a| json!({ "seq": a.seq, "hash": a.hash })),
            }),
        );
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.shutdown_threads();
    }
}

/// The `inbound` object of the clean `stopped` event: the net-event keywords
/// last read (hex, `null` when never read), every counter of
/// [`InboundStats`] under its field name, and the detector's two gauges
/// (`scan_remotes`, `allowlisted`).
///
/// Every counter is listed: the destructuring below names each field, so a
/// counter added to [`InboundStats`] does not compile until it is printed
/// here too. `reply_shaped` counts the reply-shaped drops of the run, late
/// ones included, and is their only record for minutes that were already
/// summarised; the attempts fed to the detector are
/// `drops − not_remote − incomplete − reply_shaped`.
fn inbound_stop_json(
    inbound: InboundStats,
    keywords: Option<String>,
    scan_remotes: usize,
    allowlisted: usize,
) -> serde_json::Value {
    let InboundStats {
        drops,
        not_remote,
        late_drops,
        incomplete,
        reply_shaped,
        lan_scans,
        internet_scans,
        scans_lost,
        suppressed,
        suppressed_late,
        summaries,
        early_summaries,
        gateways_ignored,
    } = inbound;
    json!({
        "keywords": keywords,
        "drops": drops,
        "not_remote": not_remote,
        "late_drops": late_drops,
        "incomplete": incomplete,
        "reply_shaped": reply_shaped,
        "lan_scans": lan_scans,
        "internet_scans": internet_scans,
        "scans_lost": scans_lost,
        "suppressed": suppressed,
        "suppressed_late": suppressed_late,
        "summaries": summaries,
        "early_summaries": early_summaries,
        "gateways_ignored": gateways_ignored,
        "scan_remotes": scan_remotes,
        "allowlisted": allowlisted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted_decision(version: u64) -> ServerMessage {
        ServerMessage::DecisionResult {
            request: 7,
            policy_version: version,
            rule: Some(r13_model::RuleId(3)),
            error: None,
            scope: Some(r13_model::RuleScope::Machine),
        }
    }

    #[test]
    fn decision_acknowledgement_requires_a_confirmed_snapshot_or_journal() {
        for (snapshot_ok, journaled, sync_ok, accepted) in [
            (true, false, false, true),
            (false, true, true, true),
            (false, true, false, false),
            (false, false, true, false),
        ] {
            let called = std::cell::Cell::new(false);
            let snapshot = if snapshot_ok { Ok(()) } else { Err("injected snapshot write failure".into()) };
            let stored = confirm_policy_storage(snapshot, journaled, || {
                called.set(true);
                if sync_ok { Ok(()) } else { Err("injected journal sync failure".into()) }
            });
            assert_eq!(stored.durable, accepted);
            assert_eq!(called.get(), !snapshot_ok && journaled);
            let mut reply = accepted_decision(9);
            confirm_decision_storage(&mut reply, (!stored.durable).then_some(9));
            let ServerMessage::DecisionResult { rule, error, scope, .. } = reply else { panic!("decision result") };
            if accepted {
                assert_eq!(rule, Some(r13_model::RuleId(3)));
                assert!(error.is_none());
                assert_eq!(scope, Some(r13_model::RuleScope::Machine));
            } else {
                assert_eq!((rule, scope), (None, None));
                let error = error.expect("unconfirmed storage cannot produce a successful answer");
                assert_eq!(error.code, IpcErrorCode::Unavailable);
                assert!(error.message.contains("outcome is unknown"));
            }
        }
    }

    #[test]
    fn storage_confirmation_never_overwrites_an_existing_refusal_or_another_policy_version() {
        let mut refused = accepted_decision(9);
        let ServerMessage::DecisionResult { rule, error, scope, .. } = &mut refused else { panic!("decision result") };
        *rule = None;
        *scope = None;
        *error = Some(IpcError { code: IpcErrorCode::PolicyRefused, message: "policy refusal".into() });
        let before = refused.clone();
        confirm_decision_storage(&mut refused, Some(9));
        assert_eq!(refused, before);
        let mut newer = accepted_decision(10);
        let before = newer.clone();
        confirm_decision_storage(&mut newer, Some(9));
        assert_eq!(newer, before);
    }

    #[test]
    fn flavours_choose_their_object_set() {
        assert_eq!(Flavor::Dev.wfp_mode(), WfpMode::Dev);
        assert_eq!(Flavor::Installed.wfp_mode(), WfpMode::Installed);
        assert!(!Flavor::Dev.wfp_mode().is_persistent());
        assert!(Flavor::Installed.wfp_mode().is_persistent());
        assert_eq!((Flavor::Dev.word(), Flavor::Installed.word()), ("dev", "service"));
    }

    #[test]
    fn exit_codes_are_distinct() {
        let codes = [EXIT_OK, EXIT_START_FAILED, EXIT_NOT_ELEVATED, EXIT_PANIC, EXIT_NOT_A_SERVICE, EXIT_LAYOUT];
        for (i, a) in codes.iter().enumerate() {
            for b in codes.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn the_stop_line_prints_every_inbound_counter_including_reply_shaped() {
        let stats = InboundStats {
            drops: 101,
            not_remote: 102,
            late_drops: 103,
            incomplete: 104,
            reply_shaped: 105,
            lan_scans: 106,
            internet_scans: 107,
            scans_lost: 108,
            suppressed: 109,
            suppressed_late: 110,
            summaries: 111,
            early_summaries: 112,
            gateways_ignored: 113,
        };
        let line = inbound_stop_json(stats, Some("0x00000020".into()), 7, 2);
        let expected = json!({
            "keywords": "0x00000020",
            "drops": 101,
            "not_remote": 102,
            "late_drops": 103,
            "incomplete": 104,
            "reply_shaped": 105,
            "lan_scans": 106,
            "internet_scans": 107,
            "scans_lost": 108,
            "suppressed": 109,
            "suppressed_late": 110,
            "summaries": 111,
            "early_summaries": 112,
            "gateways_ignored": 113,
            "scan_remotes": 7,
            "allowlisted": 2,
        });
        assert_eq!(line, expected);
        assert_eq!(inbound_stop_json(InboundStats::default(), None, 0, 0)["keywords"], serde_json::Value::Null);
    }

    #[test]
    fn channel_capacity_holds_a_rundown() {
        // A Kernel-Process rundown is one event per running process; the
        // process table of the core holds at most MAX_PROCESSES.
        const { assert!(INPUT_CAPACITY >= crate::core::MAX_PROCESSES) };
    }

    #[test]
    fn a_failed_sensor_respawn_remains_eligible_at_the_next_watchdog_tick() {
        use std::sync::mpsc::channel;
        let (release, wait) = channel();
        let running = std::thread::spawn(move || {
            let _ = wait.recv();
        });
        assert!(!sensor_thread_needs_restart(Some(&running)));
        release.send(()).unwrap();
        while !running.is_finished() {
            std::thread::yield_now();
        }
        let mut handle = Some(running);
        assert!(sensor_thread_needs_restart(handle.as_ref()));
        handle.take().unwrap().join().unwrap();
        // This is the state left after spawn_supervised returns Err. Every
        // later tick must still try until a replacement starts.
        assert!(sensor_thread_needs_restart(handle.as_ref()));
        assert!(sensor_thread_needs_restart(handle.as_ref()));
    }
}
