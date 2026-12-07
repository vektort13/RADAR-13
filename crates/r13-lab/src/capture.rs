//! One live capture: a real-time ETW session around one action.
//!
//! # Algorithm
//!
//! 1. Start a real-time session named `RADAR13-lab-<probe pid>-<n>` with the
//!    default [`SessionConfig`] (64 KiB buffers, 16..64 of them, flush timer
//!    1 s; an existing session of the same name is replaced).
//! 2. Attach the consumer first, so nothing is written before someone reads.
//!    Its handler translates every event at once with the product adapters
//!    ([`Win32kAdapter`], [`KernelProcessAdapter`]) and keeps the header facts,
//!    the arrival time and the translation ([`Seen`]); at most
//!    [`MAX_CAPTURED_EVENTS`], beyond that it only counts (`overflow`), and an
//!    overflowing capture is invalid.
//! 3. Enable Win32k (level 4, keywords `0xC0000000400`, event-id filter
//!    459/460/463/1001/1002/1003) and Kernel-Process (level 4, keyword
//!    `0x10`, ids 1/2/15), exactly as the service does.
//! 4. Ask Kernel-Process for a rundown (capture state), flush, and wait up to
//!    [`RUNDOWN_WAIT`] for the rundown event of the probe itself. The adapter
//!    needs the running table to give a new process its exact parent and
//!    creator, and the probe's own entry shows the table is loaded.
//! 5. Run the action (the simulator).
//! 6. End marker: [`keyboard_canary`] in the probe (a harmless Raw Input
//!    removal; it writes one 1001 naming the probe). The marker is written
//!    after every event of the action.
//! 7. Wait up to [`MARKER_NATURAL_WAIT`] for the marker without forcing
//!    anything (the 1 s flush timer delivers it; this keeps the measured
//!    delivery times honest). If it has not come, flush and wait up to
//!    [`MARKER_FLUSH_WAIT`] more.
//! 8. Stop the session (ETW flushes the rest and ends the stream), wait up to
//!    [`CONSUMER_EXIT_WAIT`] for the consumer to end, then close it.
//! 9. The capture is valid when the marker arrived, the session reported no
//!    lost events or buffers, the consumer saw no loss notice and no handler
//!    panic, and nothing overflowed. Only a valid capture is evaluated: an
//!    absence ("no event") means something only when everything around it
//!    was delivered.
//!
//! Every session started here is stopped before the function returns, on
//! every path (the session's own `Drop` stops it if an early return skips
//! step 8). The caller checks at the end that none of the names exists.
//!
//! # What it does NOT prove
//!
//! Real-time delivery is not ordered across processor buffers; the marker
//! arriving means its buffer was delivered, and stopping the session then
//! delivers the rest. Events of the action written *after* the marker (1003 is
//! written at the next key event, possibly much later) are not in the capture.
//!
//! # Privacy
//!
//! Events of other programs are kept in memory for the duration of one capture
//! only, because the lab processes are known only from the simulator's report
//! afterwards; they are never printed or written.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use r13_etw::canary::keyboard_canary;
use r13_etw::win32k::Win32kEvent;
use r13_etw::{
    Consumer, ConsumerStats, KernelProcessAdapter, RawEvent, SessionConfig, SessionError, SessionStats, TraceSession,
    Win32kAdapter, kernel_process, win32k,
};
use r13_model::{ObservationKind, ProcessKey};
use windows::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;

use crate::evaluate::{Item, Provider, Seen};

/// Largest number of events one capture keeps. A capture holds one
/// simulator run of under a second plus one rundown (a few hundred events)
/// plus whatever other programs do meanwhile; 65 536 is far above that.
pub const MAX_CAPTURED_EVENTS: usize = 65_536;

/// Longest wait for the probe's own rundown event.
pub const RUNDOWN_WAIT: Duration = Duration::from_secs(5);

/// Longest wait for the end marker before forcing a flush: three flush-timer periods.
pub const MARKER_NATURAL_WAIT: Duration = Duration::from_secs(3);

/// Longest wait for the end marker after the forced flush.
pub const MARKER_FLUSH_WAIT: Duration = Duration::from_secs(5);

/// Longest wait for the consumer to end after the session stopped.
pub const CONSUMER_EXIT_WAIT: Duration = Duration::from_secs(5);

/// Polling interval of the waits.
pub const POLL: Duration = Duration::from_millis(10);

/// Session name prefix (`RADAR13-<something>`, as the lab rules require).
pub const SESSION_PREFIX: &str = "RADAR13-lab";

#[derive(Debug, Default)]
struct Shared {
    seen: Vec<Seen>,
    overflow: u64,
}

fn lock(shared: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    // A panicking handler is contained by the consumer; the data it left is
    // still a list of complete entries.
    shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The result of one capture.
#[derive(Debug, Default)]
pub struct Capture {
    /// Events kept, in arrival order.
    pub seen: Vec<Seen>,
    /// Events beyond [`MAX_CAPTURED_EVENTS`].
    pub overflow: u64,
    /// The probe's rundown event arrived before the action.
    pub rundown_seen: bool,
    /// The end marker arrived.
    pub marker_seen: bool,
    /// It arrived without a forced flush.
    pub marker_natural: bool,
    /// Final session counters, if the stop succeeded.
    pub session: Option<SessionStats>,
    /// Consumer counters.
    pub consumer: ConsumerStats,
    /// The consumer thread ended.
    pub consumer_ended: bool,
    /// What went wrong around the action (Russian, for the matrix notes).
    pub problems: Vec<String>,
}

impl Capture {
    /// Why the capture may not be evaluated, or `None` when it may (step 9).
    pub fn invalid_reason(&self) -> Option<String> {
        let mut reasons: Vec<String> = self.problems.clone();
        if !self.marker_seen {
            reasons.push("конечная метка не пришла".into());
        }
        match &self.session {
            Some(s) if s.any_loss() => reasons.push("сеанс сообщил о потерях".into()),
            Some(_) => {}
            None => reasons.push("сеанс не дал итоговых счётчиков".into()),
        }
        if self.consumer.lost_event_notices + self.consumer.lost_buffer_notices > 0 {
            reasons.push("потребитель получил уведомление о потерях".into());
        }
        if self.consumer.handler_panics > 0 {
            reasons.push("паника в обработчике".into());
        }
        if self.overflow > 0 {
            reasons.push("запись зонда переполнена".into());
        }
        if reasons.is_empty() { None } else { Some(reasons.join(", ")) }
    }
}

/// Why a capture could not even start.
#[derive(Debug)]
pub enum CaptureError {
    /// The session or a provider could not be set up.
    Session(SessionError),
    /// The consumer could not attach.
    Consumer(r13_etw::ConsumerError),
}

impl CaptureError {
    /// Whether the cause is missing elevation (exit code 3).
    pub fn is_access_denied(&self) -> bool {
        matches!(self, CaptureError::Session(SessionError::ElevationRequired { .. }))
            || matches!(self, CaptureError::Consumer(e) if e.reason_code() == r13_model::reason::ETW_ACCESS_DENIED)
    }
}

impl std::fmt::Display for CaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaptureError::Session(e) => write!(f, "ETW session: {e}"),
            CaptureError::Consumer(e) => write!(f, "ETW consumer: {e}"),
        }
    }
}

impl std::error::Error for CaptureError {}

fn now_filetime() -> u64 {
    // SAFETY: no preconditions; the function only returns a value.
    let ft = unsafe { GetSystemTimePreciseAsFileTime() };
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// The handler state: both adapters and the shared list.
struct Handler {
    win32k: Win32kAdapter,
    process: KernelProcessAdapter,
    shared: Arc<Mutex<Shared>>,
}

impl Handler {
    fn on_event(&mut self, event: &RawEvent<'_>) {
        let arrived = now_filetime();
        let (provider, item) = if event.provider() == win32k::PROVIDER {
            let item = match self.win32k.translate(event) {
                Ok(Some(Win32kEvent::Clipboard(call))) => Item::Clipboard(call),
                Ok(Some(Win32kEvent::Observation(kind))) => Item::Observation(kind),
                Ok(None) => Item::Nothing,
                Err(e) => Item::Undecoded(e.reason_code()),
            };
            (Provider::Win32k, item)
        } else if event.provider() == kernel_process::PROVIDER {
            let item = match self.process.translate(event) {
                Ok(Some(kind)) => Item::Observation(kind),
                Ok(None) => Item::Nothing,
                Err(e) => Item::Undecoded(e.reason_code()),
            };
            (Provider::KernelProcess, item)
        } else {
            return;
        };
        let seen = Seen {
            provider,
            id: event.id(),
            version: event.version(),
            header_pid: event.pid(),
            time: event.timestamp(),
            arrived,
            item,
        };
        let mut shared = lock(&self.shared);
        if shared.seen.len() < MAX_CAPTURED_EVENTS {
            shared.seen.push(seen);
        } else {
            shared.overflow = shared.overflow.saturating_add(1);
        }
    }
}

/// Waits until an event after `*cursor` satisfies `pred` or `timeout` passes.
fn wait_for(shared: &Mutex<Shared>, cursor: &mut usize, timeout: Duration, pred: &dyn Fn(&Seen) -> bool) -> bool {
    let start = Instant::now();
    loop {
        {
            let shared = lock(shared);
            let found = shared.seen.iter().skip(*cursor).any(pred);
            *cursor = shared.seen.len();
            if found {
                return true;
            }
        }
        if start.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(POLL);
    }
}

/// Runs `action` inside a capture (algorithm in the module documentation).
pub fn capture<T>(
    session_name: &str,
    probe: ProcessKey,
    action: impl FnOnce() -> T,
) -> Result<(Capture, T), CaptureError> {
    let mut session = TraceSession::start(session_name, &SessionConfig::default()).map_err(CaptureError::Session)?;
    let shared = Arc::new(Mutex::new(Shared::default()));
    let mut handler =
        Handler { win32k: Win32kAdapter::new(), process: KernelProcessAdapter::new(), shared: Arc::clone(&shared) };
    let mut consumer =
        Consumer::spawn(session_name, move |event| handler.on_event(event)).map_err(CaptureError::Consumer)?;
    let enable = |session: &mut TraceSession| -> Result<(), SessionError> {
        session.enable_provider(win32k::PROVIDER, win32k::LEVEL, win32k::KEYWORDS_ALL, Some(&win32k::ALL_EVENT_IDS))?;
        session.enable_provider(
            kernel_process::PROVIDER,
            kernel_process::LEVEL,
            kernel_process::KEYWORD_PROCESS,
            Some(&kernel_process::EVENT_IDS),
        )?;
        session.capture_state(kernel_process::PROVIDER, kernel_process::LEVEL, kernel_process::KEYWORD_PROCESS)?;
        session.flush().map(|_| ())
    };
    if let Err(e) = enable(&mut session) {
        let _ = session.stop();
        let _ = consumer.wait_exit(CONSUMER_EXIT_WAIT);
        let _ = consumer.stop(Duration::from_secs(1));
        return Err(CaptureError::Session(e));
    }
    let mut out = Capture::default();
    for warning in session.warnings() {
        out.problems.push(format!("предупреждение сеанса: {warning}"));
    }

    let mut cursor = 0;
    let is_probe_rundown = |e: &Seen| matches!(&e.item, Item::Observation(ObservationKind::ProcessSeen { process, .. }) if *process == probe);
    out.rundown_seen = wait_for(&shared, &mut cursor, RUNDOWN_WAIT, &is_probe_rundown);

    let result = action();

    match keyboard_canary() {
        Ok(marker) => {
            let is_marker = |e: &Seen| matches!(&e.item, Item::Observation(kind) if marker.matches(kind));
            let mut cursor = 0;
            out.marker_natural = wait_for(&shared, &mut cursor, MARKER_NATURAL_WAIT, &is_marker);
            out.marker_seen = out.marker_natural || {
                if let Err(e) = session.flush() {
                    out.problems.push(format!("сброс буферов не удался: {e}"));
                }
                wait_for(&shared, &mut cursor, MARKER_FLUSH_WAIT, &is_marker)
            };
        }
        Err(e) => out.problems.push(format!("конечная метка не поставлена: {e}")),
    }

    match session.stop() {
        Ok(stats) => out.session = Some(stats),
        Err(e) => out.problems.push(format!("остановка сеанса: {e}")),
    }
    let _ = consumer.wait_exit(CONSUMER_EXIT_WAIT);
    let report = consumer.stop(Duration::from_secs(1));
    out.consumer = report.stats;
    out.consumer_ended = report.ended;
    if !report.ended {
        out.problems.push("поток потребителя не завершился".into());
    }
    let mut shared = lock(&shared);
    out.seen = std::mem::take(&mut shared.seen);
    out.overflow = shared.overflow;
    Ok((out, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_reasons() {
        let mut c = Capture { marker_seen: true, session: Some(SessionStats::default()), ..Capture::default() };
        assert_eq!(c.invalid_reason(), None);
        c.overflow = 1;
        c.marker_seen = false;
        let reason = c.invalid_reason().unwrap_or_default();
        assert!(reason.contains("метка") && reason.contains("переполнена"), "{reason}");
        let c = Capture { marker_seen: true, session: None, ..Capture::default() };
        assert!(c.invalid_reason().is_some());
    }

    #[test]
    fn overflow_is_counted_at_the_cap() {
        let shared = Arc::new(Mutex::new(Shared::default()));
        lock(&shared).seen = vec![
            Seen {
                provider: Provider::Win32k,
                id: 1,
                version: 0,
                header_pid: 0,
                time: 0,
                arrived: 0,
                item: Item::Nothing
            };
            MAX_CAPTURED_EVENTS
        ];
        let mut handler =
            Handler { win32k: Win32kAdapter::new(), process: KernelProcessAdapter::new(), shared: Arc::clone(&shared) };
        let header = r13_etw::EventHeader {
            provider: win32k::PROVIDER,
            id: 9999,
            version: 0,
            channel: 0,
            level: 4,
            opcode: 0,
            task: 0,
            keyword: 0,
            pid: 1,
            tid: 1,
            timestamp: 1,
            is_32bit: false,
        };
        handler.on_event(&RawEvent::synthetic(header, &[]));
        let foreign = r13_etw::EventHeader { provider: r13_etw::Guid::from_u128(1), ..header };
        handler.on_event(&RawEvent::synthetic(foreign, &[]));
        let s = lock(&shared);
        assert_eq!((s.seen.len(), s.overflow), (MAX_CAPTURED_EVENTS, 1));
    }
}
