//! The three ETW sensors: one real-time session and one consumer each.
//!
//! | sensor | session name | provider, level, keywords | event ids |
//! |---|---|---|---|
//! | `win32k_clipboard` | `RADAR13-clipboard-<pid>` | Win32k, 4, `0x0400_0000_0000 \| 0x0800_0000_0000` | 459, 460, 463 |
//! | `win32k_keyboard` | `RADAR13-keyboard-<pid>` | Win32k, 4, `0x400` | 1001, 1002, 1003 |
//! | `kernel_process` | `RADAR13-process-<pid>` | Kernel-Process, 4, `0x10` | 1, 2, 15 |
//!
//! `<pid>` is the service's process id, so two instances never share a
//! session and a session left behind by a killed instance can be recognised.
//!
//! # One run of a sensor ([`run_sensor`])
//!
//! 1. Start the session (`TraceSession::start`, default configuration:
//!    64 KiB buffers, 16..64 buffers, 1 s flush timer; an existing session
//!    of the same name is replaced).
//! 2. Enable the provider with the level, keywords and event-id filter of
//!    the table.
//! 3. Anchor an `EventClock` at one reading of the wall and monotonic
//!    clocks; every event's header time is mapped through it.
//! 4. Attach the consumer. Its handler runs on the consumer thread and
//!    translates there: Win32k events with `Win32kAdapter` (a raw clipboard
//!    call becomes `SensorSignal::ClipboardCall`, a keyboard observation an
//!    `Observation`), Kernel-Process events with `KernelProcessAdapter`.
//!    Only results of the sensor's own source are forwarded. The process
//!    sensor also writes the image and session of every instance it reports
//!    into the identity pool's `ImageBook`, so that a program that has
//!    already exited can still be identified.
//! 5. Forwarding uses `try_send` on the bounded input channel: a full
//!    channel never blocks ETW delivery; the event is counted as lost for
//!    this sensor. An event that does not decode is counted the same way;
//!    additionally any adapter error leaves this subscription's integrity
//!    unverified, with the decoding/schema reason preserved. A canary of a
//!    different event shape cannot clear it. A new subscription checks anew.
//! 6. Send `Subscribed`. For Kernel-Process, then request a rundown
//!    (`capture_state`): one event 15 per running process fills the
//!    process table.
//! 7. Every [`WATCH_INTERVAL`] = 500 ms: a consumer that ended ends the run
//!    (`etw.session_stopped`); a session that no longer answers ends it with
//!    its reason code; otherwise the loss counter is computed and sent as
//!    `EventsLost { total }` on every look, changed or not. Each report is a
//!    loss check of the health monitor: when the total grew by
//!    N since the previous report, the core marks the source `partial`
//!    (`etw.events_lost`) and journals a `CoverageGap` with `lost_events:
//!    Some(N)` from the previous check to this one, so the gap is at most
//!    about 500 ms wide. A report the full channel refuses is not retried;
//!    the next look carries the grown total.
//! 8. On a stop request: stop the consumer (wait up to
//!    [`CONSUMER_STOP_TIMEOUT`]), then the session; the session is also
//!    stopped by its destructor on every other path out of the run,
//!    including a panic.
//!
//! The loss counter of one run is: the session's `EventsLost`, plus its
//! `RealTimeBuffersLost` (each lost buffer counted as one event: a lower
//! bound), plus events refused by the full channel, plus events that did not
//! decode, plus handler panics. It starts at 0 with every run, as the health
//! monitor expects after `Subscribed`.
//!
//! # Sessions left behind ([`cleanup_orphans`])
//!
//! A real-time session outlives a process that is killed (`taskkill /F`).
//! At start every session whose name has the shape `RADAR13-<sensor>-<pid>`
//! is stopped when `<pid>` is not this process and no *running* process with
//! that id has this executable's file name (a process that has exited but
//! whose object another program still holds open counts as gone).
//!
//! 1. `r13_etw::sessions_with_prefix(SESSION_PREFIX)` lists the sessions
//!    whose name starts with `RADAR13-` (ETW lists at most
//!    `r13_etw::MAX_LISTED_SESSIONS` = 128 sessions of the machine; beyond
//!    that a left-behind session can be missed, and the listing says
//!    `truncated`, which is printed).
//! 2. Names without the exact shape are left alone ([`session_owner`]).
//! 3. An orphan is stopped with `r13_etw::stop_listed_session`, which stops
//!    only the instance that was listed: a session of the same name started
//!    again in between is left running.
//!
//! # Limits
//!
//! * Only the event ids of the table are delivered; what Win32k does not
//!   audit (`GetKeyState`, clipboard *content*) is not observed.
//! * Event 1003 is emitted by Win32k at the next keyboard event, not at the
//!   call; it names the polling process by id only.
//! * Tested from an elevated console process in the interactive session.
//!   Session-0 behaviour (as a service) was not tested.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::time::Duration;

use r13_etw::{
    AdapterError, Consumer, EventClock, Guid, KernelProcessAdapter, RawEvent, SessionConfig, SessionError,
    TraceSession, Win32kAdapter, Win32kEvent, kernel_process, win32k,
};
use r13_model::{Evidence, Observation, ObservationKind, SourceId, reason};

use super::identity::ImageBook;
use super::supervise::{BoardState, RunEnd, SensorContext};
use crate::core::{Input, SensorSignal};

/// Interval of the watch loop of a running sensor.
pub const WATCH_INTERVAL: Duration = Duration::from_millis(500);
/// Longest wait for a consumer thread to end at stop.
pub const CONSUMER_STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Prefix of every session name of the service.
pub const SESSION_PREFIX: &str = "RADAR13-";

/// One ETW sensor (see the table in the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorSpec {
    /// The model source.
    pub source: SourceId,
    /// Middle part of the session name.
    pub label: &'static str,
    /// Provider GUID.
    pub provider: Guid,
    /// Level.
    pub level: u8,
    /// Match-any keywords.
    pub keywords: u64,
    /// Event-id filter.
    pub event_ids: &'static [u16],
    /// Whether a rundown is requested after enabling.
    pub capture_state: bool,
}

/// The three sensors.
pub const SENSORS: [SensorSpec; 3] = [
    SensorSpec {
        source: SourceId::Win32kClipboard,
        label: "clipboard",
        provider: win32k::PROVIDER,
        level: win32k::LEVEL,
        keywords: win32k::KEYWORDS_CLIPBOARD,
        event_ids: &win32k::CLIPBOARD_EVENT_IDS,
        capture_state: false,
    },
    SensorSpec {
        source: SourceId::Win32kKeyboard,
        label: "keyboard",
        provider: win32k::PROVIDER,
        level: win32k::LEVEL,
        keywords: win32k::KEYWORDS_KEYBOARD,
        event_ids: &win32k::KEYBOARD_EVENT_IDS,
        capture_state: false,
    },
    SensorSpec {
        source: SourceId::KernelProcess,
        label: "process",
        provider: kernel_process::PROVIDER,
        level: kernel_process::LEVEL,
        keywords: kernel_process::KEYWORD_PROCESS,
        event_ids: &kernel_process::EVENT_IDS,
        capture_state: true,
    },
];

/// The session name of a sensor of process `pid`.
pub fn session_name(label: &str, pid: u32) -> String {
    format!("{SESSION_PREFIX}{label}-{pid}")
}

/// The process id in a session name of the service's shape, if it has one.
pub fn session_owner(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(SESSION_PREFIX)?;
    let (label, pid) = rest.rsplit_once('-')?;
    if !SENSORS.iter().any(|spec| spec.label == label) || pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// Counters of one run, shared with the consumer thread.
#[derive(Debug, Default)]
pub struct RunCounters {
    /// Inputs handed to the channel.
    pub delivered: AtomicU64,
    /// Inputs refused because the channel was full.
    pub dropped: AtomicU64,
    /// Events that did not decode.
    pub undecodable: AtomicU64,
    /// 0: verified so far; 1: decoding failed; 2: schema mismatch. Sticky
    /// for this subscription, with the more specific schema error winning.
    integrity_failure: AtomicU8,
}

impl RunCounters {
    fn note_adapter_error(&self, error: &AdapterError) {
        self.undecodable.fetch_add(1, Ordering::Relaxed);
        let code = match error {
            AdapterError::Decode { .. } => 1,
            AdapterError::SchemaMismatch { .. } => 2,
        };
        self.integrity_failure.fetch_max(code, Ordering::Relaxed);
    }

    fn integrity_signal(&self) -> Option<SensorSignal> {
        let reason = match self.integrity_failure.load(Ordering::Relaxed) {
            1 => reason::ETW_DECODE_FAILED,
            2 => reason::ETW_SCHEMA_MISMATCH,
            _ => return None,
        };
        Some(SensorSignal::Integrity { ok: false, reason: reason.into() })
    }
}

/// Hands one input to the coordinator without ever blocking.
pub fn forward(tx: &SyncSender<Input>, counters: &RunCounters, input: Input) {
    match tx.try_send(input) {
        Ok(()) => counters.delivered.fetch_add(1, Ordering::Relaxed),
        Err(TrySendError::Full(_)) => counters.dropped.fetch_add(1, Ordering::Relaxed),
        Err(TrySendError::Disconnected(_)) => 0,
    };
}

/// The adapter of a sensor.
enum Translator {
    Win32k(Box<Win32kAdapter>),
    Process(Box<KernelProcessAdapter>),
}

impl Translator {
    fn for_source(source: SourceId) -> Self {
        match source {
            SourceId::KernelProcess => Translator::Process(Box::default()),
            _ => Translator::Win32k(Box::default()),
        }
    }

    /// Step 4 of the module documentation. `Err` for an undecodable event.
    /// A process start or rundown is also written into `book`.
    fn translate(
        &mut self,
        source: SourceId,
        clock: &EventClock,
        event: &RawEvent<'_>,
        book: Option<&ImageBook>,
    ) -> Result<Option<Input>, AdapterError> {
        let observation =
            |kind| Observation { at: clock.timestamp(event.timestamp()), source, evidence: Evidence::Observed, kind };
        match self {
            Translator::Win32k(adapter) => match adapter.translate(event)? {
                Some(Win32kEvent::Clipboard(call)) if source == SourceId::Win32kClipboard => {
                    Ok(Some(Input::Sensor { source, signal: SensorSignal::ClipboardCall(call) }))
                }
                Some(Win32kEvent::Observation(kind)) if source == SourceId::Win32kKeyboard => {
                    Ok(Some(Input::Sensor { source, signal: SensorSignal::Observation(observation(kind)) }))
                }
                _ => Ok(None),
            },
            Translator::Process(adapter) => {
                let kind = adapter.translate(event)?;
                let observation = kind.map(observation);
                if let Some(observed) = &observation {
                    super::defense::launches::offer(observed, book);
                }
                if let (Some(book), Some(observed)) = (book, &observation) {
                    match &observed.kind {
                        ObservationKind::ProcessStarted { process, image, session, .. }
                        | ObservationKind::ProcessSeen { process, image, session, .. } => {
                            book.record(*process, image, *session);
                        }
                        ObservationKind::ProcessExited { process, .. } => {
                            book.record_exit(*process, observed.at.utc_ms)
                        }
                        _ => {}
                    }
                }
                Ok(observation.map(|observed| Input::Sensor { source, signal: SensorSignal::Observation(observed) }))
            }
        }
    }
}

/// One run of an ETW sensor (module documentation). The process sensor
/// writes every instance it reports into `book` (see `identity`).
pub fn run_sensor(spec: SensorSpec, ctx: &SensorContext, book: Option<Arc<ImageBook>>) -> RunEnd {
    let name = session_name(spec.label, std::process::id());
    let mut session = match TraceSession::start(&name, &SessionConfig::default()) {
        Ok(session) => session,
        Err(error) => {
            diag!("radar13-service: ETW session {name}: {error}");
            return RunEnd::Failed(error.reason_code().into());
        }
    };
    if let Err(error) = session.enable_provider(spec.provider, spec.level, spec.keywords, Some(spec.event_ids)) {
        diag!("radar13-service: ETW session {name}: {error}");
        return RunEnd::Failed(error.reason_code().into());
    }
    for warning in session.warnings() {
        diag!("radar13-service: ETW session {name}: {warning}");
    }
    let clock = EventClock::new(r13_winsec::clock::filetime_now(), r13_winsec::clock::monotonic_ns());
    let counters = Arc::new(RunCounters::default());
    let handler = {
        let tx = ctx.tx.clone();
        let counters = Arc::clone(&counters);
        let mut translator = Translator::for_source(spec.source);
        move |event: &RawEvent<'_>| match translator.translate(spec.source, &clock, event, book.as_deref()) {
            Ok(Some(input)) => forward(&tx, &counters, input),
            Ok(None) => {}
            Err(error) => {
                counters.note_adapter_error(&error);
            }
        }
    };
    let mut consumer = match Consumer::spawn(&name, handler) {
        Ok(consumer) => consumer,
        Err(error) => {
            diag!("radar13-service: ETW consumer {name}: {error}");
            return RunEnd::Failed(error.reason_code().into());
        }
    };
    // A new subscription starts a fresh schema check; an error in the
    // previous run must not permanently poison a recovered consumer.
    ctx.signal(spec.source, SensorSignal::Integrity { ok: true, reason: String::new() });
    ctx.signal(spec.source, SensorSignal::Subscribed);
    ctx.board.set(spec.source, BoardState::Working { detail: name.clone() });
    if spec.capture_state
        && let Err(error) = session.capture_state(spec.provider, spec.level, spec.keywords)
    {
        diag!("radar13-service: ETW rundown {name}: {error}");
        let _ = consumer.stop(CONSUMER_STOP_TIMEOUT);
        return RunEnd::Failed(error.reason_code().into());
    }
    loop {
        if ctx.sleep(WATCH_INTERVAL) {
            let _ = consumer.stop(CONSUMER_STOP_TIMEOUT);
            let _ = session.stop();
            return RunEnd::Stopped;
        }
        if let Some(cause) = consumer.exit_cause() {
            diag!("radar13-service: ETW consumer {name} ended ({cause:?})");
            let _ = consumer.stop(CONSUMER_STOP_TIMEOUT);
            return RunEnd::Failed(reason::ETW_SESSION_STOPPED.into());
        }
        let stats = match session.stats() {
            Ok(stats) => stats,
            Err(error) => {
                let _ = consumer.stop(CONSUMER_STOP_TIMEOUT);
                return RunEnd::Failed(error.reason_code().into());
            }
        };
        // Keep retrying when the coordinator is full. A successful canary
        // tests one event shape and cannot verify other unknown shapes.
        if let Some(signal) = counters.integrity_signal() {
            let _ = ctx.tx.try_send(Input::Sensor { source: spec.source, signal });
        }
        let total = u64::from(stats.events_lost)
            .saturating_add(u64::from(stats.real_time_buffers_lost))
            .saturating_add(counters.dropped.load(Ordering::Relaxed))
            .saturating_add(counters.undecodable.load(Ordering::Relaxed))
            .saturating_add(consumer.stats().handler_panics);
        // Every look is a loss check (step 7); a refused report is not retried.
        let _ = ctx.tx.try_send(Input::Sensor { source: spec.source, signal: SensorSignal::EventsLost { total } });
    }
}

/// What [`cleanup_orphans`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cleanup {
    /// Names of the sessions that were stopped.
    pub stopped: Vec<String>,
    /// ETW listed more sessions than it could examine (module documentation).
    pub truncated: bool,
}

/// Whether a session of `owner` is left behind (module documentation).
fn is_orphan(owner: u32, own_pid: u32, own_image: Option<&str>) -> bool {
    if owner == own_pid {
        return false;
    }
    match r13_winsec::process::query(owner) {
        Err(_) => true,
        // Exited; its object lives on only because somebody holds a handle.
        Ok(snapshot) if snapshot.exit_code.is_some() => true,
        Ok(snapshot) => match (snapshot.name.as_deref(), own_image) {
            (Some(theirs), Some(ours)) => !theirs.eq_ignore_ascii_case(ours),
            // Unknown image: the process is alive and might be a service
            // instance; leave its sessions alone.
            _ => false,
        },
    }
}

/// Stops the sessions killed instances left behind (module documentation,
/// steps 1–3).
///
/// # Errors
///
/// The listing's error; nothing was stopped then. A failed stop of one
/// session is written as a diagnostic and the others are still tried.
pub fn cleanup_orphans() -> Result<Cleanup, SessionError> {
    let own_pid = std::process::id();
    let own_image = std::env::current_exe()
        .ok()
        .and_then(|path| path.file_name().and_then(|name| name.to_str()).map(str::to_string));
    let listing = r13_etw::sessions_with_prefix(SESSION_PREFIX)?;
    let mut cleanup = Cleanup { stopped: Vec::new(), truncated: listing.truncated };
    for session in &listing.sessions {
        let Some(owner) = session_owner(&session.name) else { continue };
        if !is_orphan(owner, own_pid, own_image.as_deref()) {
            continue;
        }
        match r13_etw::stop_listed_session(session) {
            Ok(true) => cleanup.stopped.push(session.name.clone()),
            Ok(false) => {}
            Err(error) => diag!("radar13-service: stopping the orphaned ETW session {}: {error}", session.name),
        }
    }
    Ok(cleanup)
}

/// Stops the sessions of this process by name, whatever state the sensor
/// threads are in. Idempotent: an absent session is not an error.
pub fn stop_own_sessions() -> Vec<String> {
    let pid = std::process::id();
    SENSORS
        .iter()
        .map(|spec| session_name(spec.label, pid))
        .filter(|name| r13_etw::stop_session_by_name(name).unwrap_or(false))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn session_names_round_trip() {
        assert_eq!(session_name("clipboard", 42), "RADAR13-clipboard-42");
        assert_eq!(session_owner("RADAR13-clipboard-42"), Some(42));
        assert_eq!(session_owner("RADAR13-process-7"), Some(7));
        assert_eq!(session_owner("RADAR13-other-7"), None, "unknown sensor label");
        assert_eq!(session_owner("RADAR13-keyboard-"), None);
        assert_eq!(session_owner("RADAR13-keyboard-x1"), None);
        assert_eq!(session_owner("r13lab-keyboard-1"), None);
        assert_eq!(session_owner("RADAR13-keyboard-99999999999"), None, "out of u32 range");
    }

    #[test]
    fn the_table_matches_the_adapters() {
        assert_eq!(SENSORS.len(), 3);
        for spec in SENSORS {
            assert!(spec.event_ids.len() <= r13_etw::session::MAX_FILTER_EVENT_IDS);
            if spec.source != SourceId::KernelProcess {
                assert_eq!(win32k::keywords_of(spec.source), Some(spec.keywords));
                assert_eq!(win32k::event_ids_of(spec.source), Some(spec.event_ids));
            }
        }
    }

    #[test]
    fn a_full_channel_drops_and_counts_instead_of_blocking() {
        let (tx, rx) = sync_channel(1);
        let counters = RunCounters::default();
        forward(&tx, &counters, Input::Tick);
        forward(&tx, &counters, Input::Tick);
        forward(&tx, &counters, Input::Tick);
        assert_eq!(counters.delivered.load(Ordering::Relaxed), 1);
        assert_eq!(counters.dropped.load(Ordering::Relaxed), 2);
        drop(rx);
        forward(&tx, &counters, Input::Tick);
        assert_eq!(counters.dropped.load(Ordering::Relaxed), 2, "a closed channel is not a loss");
    }

    #[test]
    fn adapter_errors_keep_the_specific_integrity_failure_for_the_run() {
        let counters = RunCounters::default();
        assert!(counters.integrity_signal().is_none());
        let decode = AdapterError::Decode { event_id: 1001, error: r13_etw::tdh::DecodeError::SchemaNotFound };
        counters.note_adapter_error(&decode);
        assert!(matches!(counters.integrity_signal(), Some(SensorSignal::Integrity { ok: false, reason })
            if reason == reason::ETW_DECODE_FAILED));
        let schema = AdapterError::SchemaMismatch {
            event_id: 1001,
            field: "ProcessID",
            cause: r13_etw::tdh::FieldError::Missing { field: "ProcessID".into() },
        };
        counters.note_adapter_error(&schema);
        counters.note_adapter_error(&decode);
        assert!(matches!(counters.integrity_signal(), Some(SensorSignal::Integrity { ok: false, reason })
            if reason == reason::ETW_SCHEMA_MISMATCH));
        assert_eq!(counters.undecodable.load(Ordering::Relaxed), 3);
        // A fresh run has fresh counters; successful events in the same run
        // leave the error intact, including after a refused notification.
        let (tx, rx) = sync_channel(1);
        tx.try_send(Input::Tick).unwrap();
        let input = || Input::Sensor { source: SourceId::Win32kKeyboard, signal: counters.integrity_signal().unwrap() };
        assert!(matches!(tx.try_send(input()), Err(TrySendError::Full(_))));
        rx.recv().unwrap();
        tx.try_send(input()).unwrap();
        assert!(matches!(rx.recv().unwrap(), Input::Sensor { signal: SensorSignal::Integrity { ok: false, .. }, .. }));
        assert!(RunCounters::default().integrity_signal().is_none());
    }

    #[test]
    fn the_session_prefix_is_accepted_by_the_listing() {
        // The listing refuses an empty or over-long prefix; ours is neither,
        // and every name we start begins with it.
        assert!(!SESSION_PREFIX.is_empty());
        for spec in SENSORS {
            assert!(session_name(spec.label, 1).starts_with(SESSION_PREFIX));
        }
    }
}
