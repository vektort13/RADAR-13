//! Sensor threads, their watchdog, the sensor board, the ticker and the
//! WTS poller.
//!
//! # The watchdog ([`supervise`])
//!
//! Every sensor runs on its own thread inside one supervising loop:
//!
//! 1. If a stop was requested, the loop ends.
//! 2. The sensor's *run* function is called under `catch_unwind`. It starts
//!    the sensor, sends `Subscribed`, watches it, and returns when the sensor
//!    ends ([`RunEnd::Failed`] with a reason code) or when a stop was
//!    requested ([`RunEnd::Stopped`]). A panic counts as
//!    `Failed(`[`reason::FAILED`]`)`. Every resource of a run (ETW session,
//!    consumer, filtering-platform session) is owned by the run function and
//!    released by it or by its destructors, also when it panics.
//! 3. On `Failed` the loop sends `Sensor { source, Failed { reason } }` to the
//!    coordinator (journaled by the core as a source failure), notes it on
//!    the [`Board`] (for a run that serves several sources, such as the
//!    filtering platform's `wfp` and `wfp_inbound`, both steps are done for
//!    each of them, [`supervise_all`]), and waits the back-off delay before
//!    step 1:
//!    [`BACKOFF_FIRST`] = 1 s, doubled after every failure up to
//!    [`BACKOFF_MAX`] = 30 s, reset to 1 s when the previous run lasted
//!    at least [`HEALTHY_RUN`] = 60 s. The wait ends at once on a stop.
//!
//! What it does NOT do: it cannot restart a sensor whose run function blocks
//! forever inside the operating system; every run function used here polls
//! with timeouts of at most [`POLL`].
//!
//! # Board
//!
//! The [`Board`] holds, per source, the last outcome of its thread: pending,
//! working (with the session name), failed (with the reason code), stopped,
//! disabled. The coordinator prints it at start (the honest start-up output)
//! and every change as a `sensors` event.
//!
//! # Ticker and WTS poller
//!
//! * The ticker sends `Tick` every [`TICK`] = 1 s (blocking send: a tick is
//!   never dropped, it waits while the input channel is full).
//! * The WTS poller sends `Subscribed`, then a complete snapshot every
//!   [`WTS_POLL`] = 2 s; a failed enumeration ends the run with
//!   `wts.os_error` (back-off and retry as above).
//! * **Session-change nudge** (installed service only). The service control
//!   manager's `SERVICE_CONTROL_SESSIONCHANGE` notification calls
//!   [`nudge_wts`], which sets a process-wide flag. The poller looks at the
//!   flag every [`WTS_NUDGE_CHECK`] = 50 ms while it waits and, when it is
//!   set, clears it and takes the snapshot at once instead of at the end of
//!   the 2 s wait; the next wait starts from there. So a session that begins
//!   and ends between two polls is still seen when a notification arrives
//!   while it exists. Notifications that arrive while a snapshot is being
//!   taken are coalesced into one more snapshot. The 2 s poll stays as the
//!   backstop: it also covers notifications that never come. The developer
//!   console process gets no notifications and only polls.
//!
//! What a snapshot does NOT give, nudged or not: sessions that began and
//! ended entirely between two snapshots (in the developer console, any
//! session shorter than 2 s may be missed; in the installed service, only if
//! no notification arrived while it existed).

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r13_model::{SourceId, reason};

use crate::core::{Input, SensorSignal};

/// First back-off delay after a failure.
pub const BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// Longest back-off delay.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A run at least this long resets the back-off.
pub const HEALTHY_RUN: Duration = Duration::from_secs(60);
/// Longest wait of any sensor loop before it looks at the stop flag again.
pub const POLL: Duration = Duration::from_millis(250);
/// Interval of the ticker.
pub const TICK: Duration = Duration::from_secs(1);
/// Interval of the WTS poller.
pub const WTS_POLL: Duration = Duration::from_secs(2);
/// How often the WTS poller looks at the session-change flag while it waits.
pub const WTS_NUDGE_CHECK: Duration = Duration::from_millis(50);

/// Set by [`nudge_wts`], cleared by the WTS poller when it takes a snapshot.
static WTS_NUDGE: AtomicBool = AtomicBool::new(false);

/// Asks the WTS poller for a snapshot now (module documentation,
/// *Session-change nudge*). Never blocks; callable from any thread,
/// including the service control handler.
pub fn nudge_wts() {
    WTS_NUDGE.store(true, Ordering::SeqCst);
}

/// Takes the session-change flag: `true` once per [`nudge_wts`] burst.
fn take_wts_nudge() -> bool {
    WTS_NUDGE.swap(false, Ordering::SeqCst)
}

/// Why the WTS poller's wait ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WtsWake {
    /// A stop was requested.
    Stop,
    /// The poll interval passed.
    Due,
    /// A session-change notification arrived.
    Nudged,
}

/// Waits up to [`WTS_POLL`] for the next snapshot (module documentation,
/// *Session-change nudge*).
fn wts_wait(ctx: &SensorContext) -> WtsWake {
    let deadline = Instant::now() + WTS_POLL;
    loop {
        if ctx.stopping() {
            return WtsWake::Stop;
        }
        if take_wts_nudge() {
            return WtsWake::Nudged;
        }
        let now = Instant::now();
        if now >= deadline {
            return WtsWake::Due;
        }
        std::thread::sleep((deadline - now).min(WTS_NUDGE_CHECK));
    }
}

/// How a sensor run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEnd {
    /// A stop was requested; the sensor was shut down in order.
    Stopped,
    /// The sensor failed or ended on its own; reason code.
    Failed(String),
}

/// What the board knows about one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardState {
    /// Not started by configuration (for example `--no-etw`).
    Disabled(&'static str),
    /// Started, no outcome yet.
    Pending,
    /// Delivering; `detail` names the session or the mechanism.
    Working {
        /// Session name or mechanism.
        detail: String,
    },
    /// The last run failed with this reason code.
    Failed {
        /// Reason code.
        reason: String,
    },
    /// Stopped in order.
    Stopped,
}

impl BoardState {
    /// `working`, `failed`, ... as printed.
    pub fn label(&self) -> &'static str {
        match self {
            BoardState::Disabled(_) => "disabled",
            BoardState::Pending => "pending",
            BoardState::Working { .. } => "working",
            BoardState::Failed { .. } => "failed",
            BoardState::Stopped => "stopped",
        }
    }
}

/// One source on the board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardEntry {
    /// Current state.
    pub state: BoardState,
    /// Failures so far.
    pub failures: u64,
}

/// The sensor board (module documentation).
#[derive(Debug, Default)]
pub struct Board {
    entries: Mutex<BTreeMap<SourceId, BoardEntry>>,
    changed: AtomicBool,
}

impl Board {
    /// An empty board.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the state of a source.
    pub fn set(&self, source: SourceId, state: BoardState) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.entry(source).or_insert(BoardEntry { state: BoardState::Pending, failures: 0 });
        if matches!(state, BoardState::Failed { .. }) {
            entry.failures = entry.failures.saturating_add(1);
        }
        if entry.state != state {
            entry.state = state;
            self.changed.store(true, Ordering::SeqCst);
        }
    }

    /// A copy of every entry.
    pub fn snapshot(&self) -> BTreeMap<SourceId, BoardEntry> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether something changed since the last call.
    pub fn take_changed(&self) -> bool {
        self.changed.swap(false, Ordering::SeqCst)
    }

    /// Whether no source is pending any more.
    pub fn settled(&self) -> bool {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner).values().all(|e| e.state != BoardState::Pending)
    }
}

/// What every sensor thread shares.
#[derive(Clone, Debug)]
pub struct SensorContext {
    /// The coordinator's input channel.
    pub tx: SyncSender<Input>,
    /// Set when the service stops.
    pub stop: Arc<AtomicBool>,
    /// The board.
    pub board: Arc<Board>,
}

impl SensorContext {
    /// Whether a stop was requested.
    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Sends a control signal of a source (blocking: it must not be lost).
    pub fn signal(&self, source: SourceId, signal: SensorSignal) {
        let _ = self.tx.send(Input::Sensor { source, signal });
    }

    /// Sleeps up to `total`, in slices of [`POLL`], until a stop is requested.
    /// Returns `true` when a stop was requested.
    pub fn sleep(&self, total: Duration) -> bool {
        let deadline = Instant::now() + total;
        loop {
            if self.stopping() {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            std::thread::sleep((deadline - now).min(POLL));
        }
    }
}

/// The back-off delay after `failures` consecutive failures (1 s, 2 s, 4 s,
/// ... up to [`BACKOFF_MAX`]).
pub fn backoff(failures: u32) -> Duration {
    let factor = 1u32.checked_shl(failures.min(16)).unwrap_or(u32::MAX);
    BACKOFF_FIRST.saturating_mul(factor).min(BACKOFF_MAX)
}

/// The supervising loop (module documentation) of a run that serves one source.
pub fn supervise(source: SourceId, ctx: &SensorContext, run: impl FnMut(&SensorContext) -> RunEnd) {
    supervise_all(&[source], ctx, run);
}

/// The supervising loop of a run that serves several sources (the
/// filtering platform's one subscription feeds `wfp` and `wfp_inbound`):
/// every outcome is noted on the board and sent to the core for each of
/// them, in the order given.
pub fn supervise_all(sources: &[SourceId], ctx: &SensorContext, mut run: impl FnMut(&SensorContext) -> RunEnd) {
    let mut failures = 0u32;
    while !ctx.stopping() {
        let started = Instant::now();
        let end = catch_unwind(AssertUnwindSafe(|| run(ctx))).unwrap_or_else(|_| RunEnd::Failed(reason::FAILED.into()));
        match end {
            RunEnd::Stopped => {
                for source in sources {
                    ctx.board.set(*source, BoardState::Stopped);
                }
                break;
            }
            RunEnd::Failed(reason) => {
                for source in sources {
                    diag!("radar13-service: sensor {} failed: {reason}", source_name(*source));
                    ctx.board.set(*source, BoardState::Failed { reason: reason.clone() });
                }
                if ctx.stopping() {
                    break;
                }
                for source in sources {
                    ctx.signal(*source, SensorSignal::Failed { reason: reason.clone() });
                }
            }
        }
        if started.elapsed() >= HEALTHY_RUN {
            failures = 0;
        }
        let delay = backoff(failures);
        failures = failures.saturating_add(1);
        if ctx.sleep(delay) {
            break;
        }
    }
}

/// Starts a named thread that runs [`supervise_all`] for `sources`.
pub fn spawn_supervised(
    name: &str,
    sources: Vec<SourceId>,
    ctx: SensorContext,
    run: impl FnMut(&SensorContext) -> RunEnd + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    for source in &sources {
        ctx.board.set(*source, BoardState::Pending);
    }
    std::thread::Builder::new().name(name.to_string()).spawn(move || supervise_all(&sources, &ctx, run))
}

/// The snake-case name of a source, as in the model's JSON.
pub fn source_name(source: SourceId) -> String {
    serde_json::to_value(source).ok().and_then(|value| value.as_str().map(str::to_string)).unwrap_or_default()
}

/// One run of the WTS poller (module documentation).
pub fn run_wts(ctx: &SensorContext) -> RunEnd {
    let first = match r13_winsec::wts::sessions() {
        Ok(sessions) => sessions,
        Err(error) => {
            diag!("radar13-service: WTS snapshot: {error}");
            return RunEnd::Failed(reason::WTS_OS_ERROR.into());
        }
    };
    ctx.signal(SourceId::Wts, SensorSignal::Subscribed);
    ctx.board.set(SourceId::Wts, BoardState::Working { detail: "WTSEnumerateSessionsW every 2 s".into() });
    if ctx.tx.send(Input::Sessions { sessions: first }).is_err() {
        return RunEnd::Stopped;
    }
    loop {
        if wts_wait(ctx) == WtsWake::Stop {
            return RunEnd::Stopped;
        }
        match r13_winsec::wts::sessions() {
            Ok(sessions) => {
                if ctx.tx.send(Input::Sessions { sessions }).is_err() {
                    return RunEnd::Stopped;
                }
            }
            Err(error) => {
                diag!("radar13-service: WTS snapshot: {error}");
                return RunEnd::Failed(reason::WTS_OS_ERROR.into());
            }
        }
    }
}

/// Starts the ticker thread (module documentation).
pub fn spawn_ticker(tx: SyncSender<Input>, stop: Arc<AtomicBool>) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("r13-ticker".into()).spawn(move || {
        let mut next = Instant::now() + TICK;
        while !stop.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now >= next {
                next += TICK;
                if next < now {
                    next = now + TICK;
                }
                if tx.send(Input::Tick).is_err() {
                    break;
                }
            } else {
                std::thread::sleep((next - now).min(POLL));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(1), Duration::from_secs(2));
        assert_eq!(backoff(4), Duration::from_secs(16));
        assert_eq!(backoff(5), BACKOFF_MAX);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }

    #[test]
    fn a_session_change_nudge_ends_the_wts_wait_early_and_once() {
        // The only test that touches the process-wide flag.
        let (tx, _rx) = sync_channel(1);
        let ctx = SensorContext { tx, stop: Arc::new(AtomicBool::new(false)), board: Arc::new(Board::new()) };
        nudge_wts();
        nudge_wts();
        let started = Instant::now();
        assert_eq!(wts_wait(&ctx), WtsWake::Nudged, "two nudges, one early snapshot");
        assert!(started.elapsed() < WTS_POLL);
        assert!(!take_wts_nudge(), "the burst was taken");
        ctx.stop.store(true, Ordering::SeqCst);
        nudge_wts();
        assert_eq!(wts_wait(&ctx), WtsWake::Stop, "a stop wins over a nudge");
        assert!(take_wts_nudge());
        const { assert!(WTS_NUDGE_CHECK.as_millis() < WTS_POLL.as_millis()) };
    }

    #[test]
    fn a_failing_run_is_reported_and_retried_until_stop() {
        let (tx, rx) = sync_channel(16);
        let ctx = SensorContext { tx, stop: Arc::new(AtomicBool::new(false)), board: Arc::new(Board::new()) };
        let mut runs = 0;
        let stop = Arc::clone(&ctx.stop);
        supervise(SourceId::Wts, &ctx, |_| {
            runs += 1;
            if runs == 2 {
                stop.store(true, Ordering::SeqCst);
                RunEnd::Stopped
            } else {
                RunEnd::Failed("wts.os_error".into())
            }
        });
        assert_eq!(runs, 2);
        let first = rx.try_recv();
        assert!(matches!(
            first,
            Ok(Input::Sensor { source: SourceId::Wts, signal: SensorSignal::Failed { ref reason } }) if reason == "wts.os_error"
        ));
        let board = ctx.board.snapshot();
        assert_eq!(board.get(&SourceId::Wts).map(|e| e.failures), Some(1));
        assert_eq!(board.get(&SourceId::Wts).map(|e| e.state.clone()), Some(BoardState::Stopped));
    }

    #[test]
    fn a_panicking_run_counts_as_a_failure() {
        let (tx, rx) = sync_channel(16);
        let ctx = SensorContext { tx, stop: Arc::new(AtomicBool::new(false)), board: Arc::new(Board::new()) };
        let stop = Arc::clone(&ctx.stop);
        let mut runs = 0;
        supervise(SourceId::Wfp, &ctx, |_| {
            runs += 1;
            if runs == 1 {
                std::panic::panic_any("test panic in a sensor run");
            }
            stop.store(true, Ordering::SeqCst);
            RunEnd::Stopped
        });
        assert!(matches!(
            rx.try_recv(),
            Ok(Input::Sensor { signal: SensorSignal::Failed { ref reason }, .. }) if reason == reason::FAILED
        ));
    }

    #[test]
    fn a_run_serving_two_sources_reports_both() {
        let (tx, rx) = sync_channel(16);
        let ctx = SensorContext { tx, stop: Arc::new(AtomicBool::new(false)), board: Arc::new(Board::new()) };
        let stop = Arc::clone(&ctx.stop);
        let mut runs = 0;
        supervise_all(&[SourceId::Wfp, SourceId::WfpInbound], &ctx, |_| {
            runs += 1;
            if runs == 1 {
                return RunEnd::Failed("wfp.engine_unavailable".into());
            }
            stop.store(true, Ordering::SeqCst);
            RunEnd::Stopped
        });
        let sources: Vec<SourceId> = rx
            .try_iter()
            .filter_map(|input| match input {
                Input::Sensor { source, signal: SensorSignal::Failed { reason } }
                    if reason == "wfp.engine_unavailable" =>
                {
                    Some(source)
                }
                _ => None,
            })
            .collect();
        assert_eq!(sources, vec![SourceId::Wfp, SourceId::WfpInbound]);
        let board = ctx.board.snapshot();
        for source in [SourceId::Wfp, SourceId::WfpInbound] {
            assert_eq!(board.get(&source).map(|e| (e.failures, e.state.clone())), Some((1, BoardState::Stopped)));
        }
    }

    #[test]
    fn board_tracks_changes_and_settling() {
        let board = Board::new();
        board.set(SourceId::Wts, BoardState::Pending);
        assert!(!board.settled());
        board.take_changed();
        board.set(SourceId::Wts, BoardState::Working { detail: "x".into() });
        assert!(board.take_changed());
        assert!(!board.take_changed());
        assert!(board.settled());
        assert_eq!(source_name(SourceId::Win32kClipboard), "win32k_clipboard");
    }
}
