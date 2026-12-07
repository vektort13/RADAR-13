//! The real-time consumer: a thread that pumps events of one session into a handler.
//!
//! # Algorithm
//!
//! * [`Consumer::spawn`] first asks ETW whether the session exists
//!   (`ControlTraceW` QUERY by name). This is needed because `OpenTraceW`
//!   itself succeeds for a real-time session that does not exist (observed on
//!   Windows 11 build 26200: the failure only shows up later, as status 4201
//!   from `ProcessTrace`). A missing session is therefore reported
//!   synchronously as [`ConsumerError::SessionNotFound`] and a refused query
//!   as [`ConsumerError::ElevationRequired`].
//! * It then calls `OpenTraceW` on the calling thread, in real-time +
//!   `EVENT_RECORD` mode, and starts a thread named `r13-etw-consumer` that
//!   calls `ProcessTrace`, which blocks and invokes the callback once per
//!   event, on that thread, in order. `spawn` returns once that thread has
//!   signalled that it is about to enter `ProcessTrace`.
//! * The callback turns the native record into a [`RawEvent`], updates the
//!   counters and calls the handler inside `catch_unwind`. A panic in the
//!   handler is counted ([`ConsumerStats::handler_panics`]) and swallowed; it
//!   never unwinds into Windows. The handler keeps being called for later
//!   events: after a panic its own state is whatever the panic left behind.
//! * `ProcessTrace` returns when the session is stopped, when the trace handle
//!   is closed, or on an error. The thread then drops the handler and reports
//!   the `ProcessTrace` status through a channel; [`ExitCause`] names the
//!   statuses that were observed.
//! * [`ConsumerHandle::stop`] calls `CloseTrace` and waits on that channel up
//!   to the given timeout; if the report arrives the thread is joined.
//!   Dropping the handle does the same with [`DROP_JOIN_TIMEOUT`].
//!
//! # What is delivered
//!
//! Every record ETW hands over, unfiltered. That includes records of ETW's
//! own *EventTrace* provider (`68fdd900-4a3e-11d1-84f4-0000f80464e3`) if any
//! arrive; its real-time loss notifications (opcodes 32 `RT_LostEvent`, 33
//! `RT_LostBuffer`, 34 `RT_LostFile`) are additionally counted in
//! [`ConsumerStats`]. In the live runs no EventTrace record arrived at all
//! (the event count equalled the number of provider events, and nothing was
//! lost), so the loss counting was exercised with synthetic records only.
//! Adapters ignore providers they do not know. What the product does with a
//! loss is the rule in the crate documentation, *Lost events*.
//!
//! # Limits
//!
//! * The handler runs on the consumer thread and blocks delivery while it
//!   runs. A slow handler makes ETW drop buffers (visible in
//!   [`crate::SessionStats::real_time_buffers_lost`]); hand work to another
//!   thread through a bounded queue.
//! * Panic containment needs unwinding. Both profiles of this workspace
//!   unwind: the root `Cargo.toml` sets `panic = "unwind"` for release on
//!   purpose, so that one bad event cannot end the service. A build made with
//!   `panic = "abort"` (not this workspace's) would end the process at the
//!   first handler panic instead of counting it; that would not unwind into
//!   Windows either.
//! * `CloseTrace` makes `ProcessTrace` return after the events already
//!   buffered in the consumer have been delivered, so the handler can still be
//!   called for a short time after `stop` was entered. If the thread does not
//!   end within the timeout it is left running (detached); it owns everything
//!   it uses, so this is safe, and [`StopReport::ended`] says so.
//! * Events logged before the consumer attached are delivered only while they
//!   are still in the session's buffers.
//! * Delivery lags: `ProcessTrace` handed an event over about 1 s after the
//!   session flushed the buffer holding it (measured on an idle session; see
//!   the limits of [`crate::session`]).
//! * The existence check and the attach are separate steps. A session that is
//!   stopped after `spawn` checked it but before `ProcessTrace` attached makes
//!   the thread end at once with status 4201
//!   ([`ExitCause::SessionNotFound`]); poll [`ConsumerHandle::exit_status`].
//! * ETW gives no signal for "the consumer is attached now"; nothing in this
//!   module claims it. Events are buffered by the session in the meantime.
//! * Trace handle values can be reused by Windows. Closing the handle (stop)
//!   in the instant between the thread's ready signal and its `ProcessTrace`
//!   call, while another thread of the process opens a trace, could hand the
//!   other trace to this thread. The window is a few instructions long and
//!   needs a third thread; it is not closed.

use std::any::Any;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use r13_model::reason;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_PATHNAME, ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, GetLastError,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, EVENT_RECORD, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EventTraceGuid,
    OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace,
};
use windows::core::PWSTR;

use crate::session::MAX_SESSION_NAME_UNITS;
use crate::{Guid, RawEvent};

/// How long dropping a [`ConsumerHandle`] waits for its thread to end.
pub const DROP_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Exit status reported when the consumer thread ended without sending its
/// `ProcessTrace` status. The thread always sends one, so this value means a
/// defect in this crate; it exists so that such a thread is still reported as ended.
pub const UNREPORTED_EXIT: u32 = u32::MAX;

/// EventTrace opcode of a real-time "events were lost" notification.
const OPCODE_RT_LOST_EVENT: u8 = 32;
/// EventTrace opcode of a real-time "a buffer was lost" notification.
const OPCODE_RT_LOST_BUFFER: u8 = 33;
/// EventTrace opcode of a real-time "the backing file was lost" notification.
const OPCODE_RT_LOST_FILE: u8 = 34;

/// A failed attempt to attach a consumer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumerError {
    /// No session with this name is running.
    SessionNotFound {
        /// The session name.
        name: String,
    },
    /// Windows answered `ERROR_ACCESS_DENIED`: the process lacks the right to
    /// query or consume the session. In practice it is not elevated (see the
    /// limits of [`crate::session`] for the exact rule).
    ElevationRequired,
    /// The session name is empty, too long or contains a NUL.
    InvalidName {
        /// What was wrong.
        reason: &'static str,
    },
    /// The consumer thread could not be created.
    ThreadSpawn {
        /// The operating system's explanation.
        message: String,
    },
    /// Any other Win32 failure of the existence check or of `OpenTraceW`.
    Os {
        /// The API that failed.
        operation: &'static str,
        /// The Win32 error code.
        code: u32,
    },
}

impl ConsumerError {
    /// A stable machine-readable reason, suitable for `SourceHealth::reason`.
    pub const fn reason_code(&self) -> &'static str {
        match self {
            ConsumerError::SessionNotFound { .. } => reason::ETW_SESSION_STOPPED,
            ConsumerError::ElevationRequired => reason::ETW_ACCESS_DENIED,
            ConsumerError::InvalidName { .. } => reason::ETW_INVALID_ARGUMENT,
            ConsumerError::ThreadSpawn { .. } => reason::ETW_CONSUMER_THREAD,
            ConsumerError::Os { .. } => reason::ETW_OS_ERROR,
        }
    }
}

impl fmt::Display for ConsumerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConsumerError::SessionNotFound { name } => write!(f, "no ETW session named {name} is running"),
            ConsumerError::ElevationRequired => f.write_str(
                "access denied: consuming a real-time ETW session requires elevation (run as administrator)",
            ),
            ConsumerError::InvalidName { reason } => write!(f, "invalid session name: {reason}"),
            ConsumerError::ThreadSpawn { message } => write!(f, "could not start the consumer thread: {message}"),
            ConsumerError::Os { operation, code } => write!(f, "{operation} failed with Win32 error {code}"),
        }
    }
}

impl std::error::Error for ConsumerError {}

/// Maps a failure of the existence check or of `OpenTraceW`.
fn map_open_error(operation: &'static str, code: u32, name: &str) -> ConsumerError {
    if code == ERROR_ACCESS_DENIED.0 {
        ConsumerError::ElevationRequired
    } else if code == ERROR_WMI_INSTANCE_NOT_FOUND.0 || code == ERROR_BAD_PATHNAME.0 {
        ConsumerError::SessionNotFound { name: name.to_string() }
    } else {
        ConsumerError::Os { operation, code }
    }
}

/// Why a consumer thread ended, read from the status `ProcessTrace` returned.
///
/// Only statuses that were actually observed have a name; everything else is
/// [`ExitCause::Other`]. Microsoft documents 1223 (`ERROR_CANCELLED`) for a
/// cancelled trace and 6 (`ERROR_INVALID_HANDLE`) for a handle closed before
/// `ProcessTrace` started; neither was seen during development.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitCause {
    /// Status 0: the stream ended. Seen both after `CloseTrace`
    /// ([`ConsumerHandle::stop`]) and after the session was stopped while the
    /// consumer was attached.
    EndOfStream,
    /// Status 4201 (`ERROR_WMI_INSTANCE_NOT_FOUND`): no session with that name
    /// existed when `ProcessTrace` tried to attach.
    SessionNotFound,
    /// Any other status, including [`UNREPORTED_EXIT`].
    Other(u32),
}

impl ExitCause {
    /// Classifies a `ProcessTrace` status.
    pub const fn from_status(status: u32) -> Self {
        if status == ERROR_SUCCESS.0 {
            ExitCause::EndOfStream
        } else if status == ERROR_WMI_INSTANCE_NOT_FOUND.0 {
            ExitCause::SessionNotFound
        } else {
            ExitCause::Other(status)
        }
    }
}

/// Counters of a consumer. All are monotonic and readable at any time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConsumerStats {
    /// Records handed to the callback (including EventTrace bookkeeping events).
    pub events: u64,
    /// Handler invocations that panicked.
    pub handler_panics: u64,
    /// `RT_LostEvent` notifications seen: the session dropped events.
    pub lost_event_notices: u64,
    /// `RT_LostBuffer` / `RT_LostFile` notifications seen: the session dropped whole buffers.
    pub lost_buffer_notices: u64,
}

#[derive(Debug, Default)]
struct Shared {
    events: AtomicU64,
    handler_panics: AtomicU64,
    lost_event_notices: AtomicU64,
    lost_buffer_notices: AtomicU64,
}

impl Shared {
    fn stats(&self) -> ConsumerStats {
        ConsumerStats {
            events: self.events.load(Ordering::Relaxed),
            handler_panics: self.handler_panics.load(Ordering::Relaxed),
            lost_event_notices: self.lost_event_notices.load(Ordering::Relaxed),
            lost_buffer_notices: self.lost_buffer_notices.load(Ordering::Relaxed),
        }
    }
}

type Handler = Box<dyn FnMut(&RawEvent<'_>) + Send + 'static>;

/// A panic payload is user-owned and can panic again in its destructor.
/// Destroy it once under containment, then retain only a secondary payload
/// that also failed destruction: dropping that result would panic a third
/// time and could unwind through the native ETW callback.
fn discard_panic_payload(payload: Box<dyn Any + Send>) {
    if let Err(secondary) = catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(secondary);
    }
}

/// What the callback needs; owned by the consumer thread, reached by ETW
/// through `EVENT_RECORD::UserContext`.
struct CallbackContext {
    handler: Handler,
    shared: Arc<Shared>,
}

impl CallbackContext {
    /// Counts the event and calls the handler without letting a panic out.
    fn deliver(&mut self, event: &RawEvent<'_>) {
        self.shared.events.fetch_add(1, Ordering::Relaxed);
        if event.provider() == Guid::from(EventTraceGuid) {
            match event.opcode() {
                OPCODE_RT_LOST_EVENT => {
                    self.shared.lost_event_notices.fetch_add(1, Ordering::Relaxed);
                }
                OPCODE_RT_LOST_BUFFER | OPCODE_RT_LOST_FILE => {
                    self.shared.lost_buffer_notices.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        let handler = &mut self.handler;
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| handler(event))) {
            self.shared.handler_panics.fetch_add(1, Ordering::Relaxed);
            // Dropping a panic payload can itself panic; that must not escape either.
            discard_panic_payload(payload);
        }
    }
}

/// The `EventRecordCallback` given to ETW.
unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a pointer to a record that is valid for the duration
    // of this call; `as_ref` additionally tolerates null.
    let Some(record) = (unsafe { record.as_ref() }) else { return };
    let context = record.UserContext.cast::<CallbackContext>();
    // SAFETY: `UserContext` is the `Context` pointer given to `OpenTraceW`: a
    // `CallbackContext` that the consumer thread keeps alive until
    // `ProcessTrace` has returned. ETW calls this function only from inside
    // `ProcessTrace`, on that one thread, one call at a time, so the exclusive
    // reference is unique.
    let Some(context) = (unsafe { context.as_mut() }) else { return };
    // SAFETY: the record and its `UserData` stay valid until this callback returns,
    // and `event` does not outlive it.
    let event = unsafe { RawEvent::from_native(record) };
    context.deliver(&event);
}

/// An open `PROCESSTRACE_HANDLE`, closed on drop.
#[derive(Debug)]
struct OpenTrace(u64);

impl OpenTrace {
    /// `CloseTrace`; returns the Win32 status (`ERROR_CTX_CLOSE_PENDING` is
    /// the normal answer while `ProcessTrace` is running).
    fn close(self) -> u32 {
        let handle = self.0;
        std::mem::forget(self);
        close_trace(handle)
    }
}

impl Drop for OpenTrace {
    fn drop(&mut self) {
        close_trace(self.0);
    }
}

fn close_trace(handle: u64) -> u32 {
    // SAFETY: `handle` came from a successful `OpenTraceW` and is closed
    // exactly once (the `OpenTrace` wrapper is consumed or dropped once).
    unsafe { CloseTrace(PROCESSTRACE_HANDLE { Value: handle }) }.0
}

/// A raw context pointer that may cross to the consumer thread.
struct ContextPtr(*mut CallbackContext);

// SAFETY: the pointee is a `CallbackContext`, whose fields (`Box<dyn FnMut +
// Send>`, `Arc<Shared>`) are `Send`; ownership of the allocation moves to the
// consumer thread together with this wrapper.
unsafe impl Send for ContextPtr {}

/// Namespace for [`Consumer::spawn`].
#[derive(Debug)]
pub struct Consumer;

impl Consumer {
    /// Attaches a consumer to the running session `session_name` and starts
    /// delivering its events to `handler` on a new thread.
    ///
    /// Errors are reported before any thread is created; a session that does
    /// not exist is [`ConsumerError::SessionNotFound`]. On success the
    /// consumer thread is running and about to attach; the handler may be
    /// called at any moment, including before this function returns. The
    /// session may still disappear before the thread has attached: see the
    /// module limits and [`ConsumerHandle::exit_status`].
    pub fn spawn<F>(session_name: &str, handler: F) -> Result<ConsumerHandle, ConsumerError>
    where
        F: FnMut(&RawEvent<'_>) + Send + 'static,
    {
        let mut name = encode_name(session_name)?;
        if let Err(code) = crate::session::query_by_name(&name) {
            return Err(map_open_error("ControlTraceW(QUERY)", code, session_name));
        }
        let shared = Arc::new(Shared::default());
        let context =
            Box::into_raw(Box::new(CallbackContext { handler: Box::new(handler), shared: Arc::clone(&shared) }));

        let trace = match open_trace(&mut name, context) {
            Ok(trace) => trace,
            Err(code) => {
                // SAFETY: `context` came from `Box::into_raw` above and was
                // not handed to a successful `OpenTraceW`, so this is the only owner.
                drop(unsafe { Box::from_raw(context) });
                return Err(map_open_error("OpenTraceW", code, session_name));
            }
        };

        let (done_tx, done_rx) = sync_channel::<u32>(1);
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        let handle_value = trace.0;
        let context = ContextPtr(context);
        let spawned = std::thread::Builder::new().name("r13-etw-consumer".to_string()).spawn(move || {
            // Capacity 1 and a single send: this never blocks.
            let _ = ready_tx.try_send(());
            drop(ready_tx);
            consumer_thread(handle_value, context, &done_tx);
        });
        match spawned {
            Ok(thread) => {
                // Returns when the thread has signalled (or, were it to die
                // first, when its sender is dropped): from here on a stop
                // finds the thread at or inside ProcessTrace.
                let _ = ready_rx.recv();
                Ok(ConsumerHandle {
                    trace: Some(trace),
                    thread: Some(thread),
                    done: done_rx,
                    exit_status: None,
                    shared,
                })
            }
            Err(error) => {
                // The closure, and with it the context, was dropped by the
                // failed spawn without running. `ProcessTrace` was never
                // called on this handle, so the callback never ran and never
                // will: closing the handle is all that is left to do.
                drop(trace);
                Err(ConsumerError::ThreadSpawn { message: error.to_string() })
            }
        }
    }
}

impl Drop for ContextPtr {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `Box::into_raw` and this wrapper is
        // its only owner. It is dropped either by the consumer thread after
        // `ProcessTrace` returned (no callback can run any more) or, when the
        // thread could not be spawned, before `ProcessTrace` was ever called.
        let context = unsafe { Box::from_raw(self.0) };
        // A handler whose destructor panics must not take the thread down mid-report.
        if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(context))) {
            discard_panic_payload(payload);
        }
    }
}

/// Body of the consumer thread.
fn consumer_thread(handle: u64, context: ContextPtr, done: &SyncSender<u32>) {
    // SAFETY: `handle` is an open trace handle (or one that was closed
    // already, which `ProcessTrace` reports as an error). The callback context
    // it refers to is owned by `context`, which lives until after this call.
    let status = unsafe { ProcessTrace(&[PROCESSTRACE_HANDLE { Value: handle }], None, None) }.0;
    // Drop the handler before reporting, so that whoever waits for the report
    // knows the handler is gone.
    drop(context);
    // The receiver may already be gone (handle dropped after a timeout).
    let _ = done.try_send(status);
}

fn encode_name(name: &str) -> Result<Vec<u16>, ConsumerError> {
    if name.is_empty() {
        return Err(ConsumerError::InvalidName { reason: "the name is empty" });
    }
    if name.contains('\0') {
        return Err(ConsumerError::InvalidName { reason: "the name contains a NUL character" });
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    if wide.len() > MAX_SESSION_NAME_UNITS {
        return Err(ConsumerError::InvalidName { reason: "the name is longer than 200 UTF-16 units" });
    }
    wide.push(0);
    Ok(wide)
}

/// `OpenTraceW` for a real-time session. `name` must be NUL-terminated.
fn open_trace(name: &mut [u16], context: *mut CallbackContext) -> Result<OpenTrace, u32> {
    debug_assert_eq!(name.last(), Some(&0));
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(name.as_mut_ptr()),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 { EventRecordCallback: Some(event_record_callback) },
        Context: context.cast(),
        ..Default::default()
    };
    // SAFETY: `logfile` is fully initialised; `LoggerName` points to a
    // NUL-terminated buffer that outlives the call (ETW copies the name);
    // the callback has the required signature and `Context` stays valid for
    // as long as the returned handle can deliver events.
    let handle = unsafe { OpenTraceW(&mut logfile) };
    // INVALID_PROCESSTRACE_HANDLE is all ones; a 32-bit process sees 0x00000000FFFFFFFF.
    if handle.Value == u64::MAX || handle.Value == u64::from(u32::MAX) {
        // SAFETY: reads the calling thread's last-error value; no preconditions.
        Err(unsafe { GetLastError() }.0)
    } else {
        Ok(OpenTrace(handle.Value))
    }
}

/// How a consumer thread ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopReport {
    /// The thread finished within the timeout. `false` means it is still
    /// running detached and the handler may still be called.
    pub ended: bool,
    /// Status returned by `ProcessTrace` (see [`ExitCause`]); `None` when the
    /// thread did not end in time.
    pub process_trace_status: Option<u32>,
    /// Final counters (still moving when `ended` is false).
    pub stats: ConsumerStats,
}

impl StopReport {
    /// [`StopReport::process_trace_status`], classified.
    pub fn cause(&self) -> Option<ExitCause> {
        self.process_trace_status.map(ExitCause::from_status)
    }
}

/// Owner of a running consumer. Stops it when dropped.
#[derive(Debug)]
pub struct ConsumerHandle {
    trace: Option<OpenTrace>,
    thread: Option<JoinHandle<()>>,
    done: Receiver<u32>,
    exit_status: Option<u32>,
    shared: Arc<Shared>,
}

impl ConsumerHandle {
    /// Current counters.
    pub fn stats(&self) -> ConsumerStats {
        self.shared.stats()
    }

    /// Whether the consumer thread has ended on its own (the session was
    /// stopped, or `ProcessTrace` failed), and with which `ProcessTrace`
    /// status. Never blocks. A consumer that ended is delivering nothing:
    /// the sensor behind it is down.
    pub fn exit_status(&mut self) -> Option<u32> {
        if self.exit_status.is_none() {
            match self.done.try_recv() {
                Ok(status) => self.exit_status = Some(status),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.exit_status = Some(UNREPORTED_EXIT),
            }
        }
        self.exit_status
    }

    /// [`ConsumerHandle::exit_status`], classified. Never blocks.
    pub fn exit_cause(&mut self) -> Option<ExitCause> {
        self.exit_status().map(ExitCause::from_status)
    }

    /// Waits up to `timeout` for the consumer thread to end on its own,
    /// without asking it to. Returns the `ProcessTrace` status if it did.
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<u32> {
        if self.exit_status.is_none() {
            match self.done.recv_timeout(timeout) {
                Ok(status) => self.exit_status = Some(status),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => self.exit_status = Some(UNREPORTED_EXIT),
            }
        }
        self.exit_status
    }

    /// Stops the consumer: closes the trace handle, waits up to `timeout` for
    /// the thread to report, and joins it if it did.
    pub fn stop(mut self, timeout: Duration) -> StopReport {
        self.stop_inner(timeout)
    }

    fn stop_inner(&mut self, timeout: Duration) -> StopReport {
        if let Some(trace) = self.trace.take() {
            // The status is not interesting: success, "close pending" and
            // "already invalid" all mean ProcessTrace is on its way out.
            let _ = trace.close();
        }
        let status = self.wait_exit(timeout);
        // Taking the JoinHandle out in both cases: joined when the thread has
        // reported (its report is its last action, so joining is immediate),
        // dropped otherwise, which detaches the thread.
        if let Some(thread) = self.thread.take()
            && status.is_some()
        {
            let _ = thread.join();
        }
        StopReport { ended: status.is_some(), process_trace_status: status, stats: self.shared.stats() }
    }
}

impl Drop for ConsumerHandle {
    fn drop(&mut self) {
        if self.trace.is_some() || self.thread.is_some() {
            let _ = self.stop_inner(DROP_JOIN_TIMEOUT);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::test_support::header;
    use std::sync::Mutex;

    fn context(handler: impl FnMut(&RawEvent<'_>) + Send + 'static) -> (CallbackContext, Arc<Shared>) {
        let shared = Arc::new(Shared::default());
        (CallbackContext { handler: Box::new(handler), shared: Arc::clone(&shared) }, shared)
    }

    #[test]
    fn deliver_counts_and_calls_the_handler() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (mut ctx, shared) =
            context(move |event| sink.lock().unwrap().push((event.id(), event.user_data().to_vec())));
        let data = [1u8, 2, 3];
        ctx.deliver(&RawEvent::synthetic(header(Guid::from_u128(9), 463, 0, 1), &data));
        ctx.deliver(&RawEvent::synthetic(header(Guid::from_u128(9), 1001, 0, 1), &[]));
        assert_eq!(*seen.lock().unwrap(), vec![(463, vec![1, 2, 3]), (1001, vec![])]);
        assert_eq!(shared.stats(), ConsumerStats { events: 2, ..Default::default() });
    }

    #[test]
    fn handler_panic_is_counted_and_delivery_continues() {
        let calls = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&calls);
        let (mut ctx, shared) = context(move |event| {
            counter.fetch_add(1, Ordering::Relaxed);
            if event.id() == 13 {
                // resume_unwind does not invoke the panic hook, so the test output stays clean.
                std::panic::resume_unwind(Box::new("handler failure"));
            }
        });
        for id in [1, 13, 13, 2] {
            ctx.deliver(&RawEvent::synthetic(header(Guid::from_u128(9), id, 0, 1), &[]));
        }
        assert_eq!(calls.load(Ordering::Relaxed), 4, "the handler keeps being called after a panic");
        assert_eq!(shared.stats(), ConsumerStats { events: 4, handler_panics: 2, ..Default::default() });
    }

    #[test]
    fn panic_payload_whose_drop_panics_is_contained() {
        struct Bomb;
        impl Drop for Bomb {
            fn drop(&mut self) {
                if !std::thread::panicking() {
                    std::panic::resume_unwind(Box::new("payload drop failure"));
                }
            }
        }
        let (mut ctx, shared) = context(|_| std::panic::resume_unwind(Box::new(Bomb)));
        ctx.deliver(&RawEvent::synthetic(header(Guid::from_u128(9), 1, 0, 1), &[]));
        assert_eq!(shared.stats().handler_panics, 1);
    }

    /// Every destruction raises another owning payload. The caller must
    /// never let even this failure escape into ETW's native callback.
    struct RecursivePanicPayload;

    impl Drop for RecursivePanicPayload {
        fn drop(&mut self) {
            std::panic::resume_unwind(Box::new(Self));
        }
    }

    fn assert_no_recursive_panic(body: impl FnOnce()) {
        let result = catch_unwind(AssertUnwindSafe(body));
        let escaped = result.is_err();
        if let Err(payload) = result {
            // Keep the regression itself safe on the broken implementation.
            std::mem::forget(payload);
        }
        assert!(!escaped, "a recursive panic payload escaped containment");
    }

    #[test]
    fn recursively_panicking_payload_cannot_escape_delivery() {
        let (mut ctx, shared) = context(|event| {
            if event.id() == 13 {
                std::panic::resume_unwind(Box::new(RecursivePanicPayload));
            }
        });
        assert_no_recursive_panic(|| {
            for id in [13, 1] {
                ctx.deliver(&RawEvent::synthetic(header(Guid::from_u128(9), id, 0, 1), &[]));
            }
        });
        assert_eq!(shared.stats(), ConsumerStats { events: 2, handler_panics: 1, ..Default::default() });
    }

    #[test]
    fn recursively_panicking_handler_drop_cannot_break_thread_cleanup() {
        let payload = RecursivePanicPayload;
        let (ctx, _) = context(move |_| {
            let _keep = &payload;
        });
        let ptr = ContextPtr(Box::into_raw(Box::new(ctx)));
        assert_no_recursive_panic(|| drop(ptr));
    }

    #[test]
    fn realtime_loss_notifications_are_counted() {
        let (mut ctx, shared) = context(|_| {});
        let event_trace = Guid::from(EventTraceGuid);
        for opcode in [0u8, 32, 32, 33, 34, 8] {
            let mut h = header(event_trace, 0, 2, 1);
            h.opcode = opcode;
            ctx.deliver(&RawEvent::synthetic(h, &[]));
        }
        // The same opcodes from another provider mean nothing.
        let mut other = header(Guid::from_u128(9), 0, 0, 1);
        other.opcode = 32;
        ctx.deliver(&RawEvent::synthetic(other, &[]));
        assert_eq!(
            shared.stats(),
            ConsumerStats { events: 7, handler_panics: 0, lost_event_notices: 2, lost_buffer_notices: 2 }
        );
    }

    #[test]
    fn callback_tolerates_null_record_and_null_context() {
        // SAFETY: the callback documents that it tolerates a null record.
        unsafe { event_record_callback(std::ptr::null_mut()) };
        let mut record = EVENT_RECORD::default();
        // SAFETY: `record` is a valid zeroed record with a null `UserContext`
        // and no payload; the callback must return without touching anything.
        unsafe { event_record_callback(&mut record) };
    }

    #[test]
    fn callback_delivers_through_the_context_pointer() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let (mut ctx, shared) =
            context(move |event| sink.lock().unwrap().push((event.pid(), event.user_data().to_vec())));
        let mut data = [5u8, 6];
        let mut record = EVENT_RECORD::default();
        record.EventHeader.ProcessId = 4242;
        record.UserData = data.as_mut_ptr().cast();
        record.UserDataLength = 2;
        record.UserContext = std::ptr::from_mut(&mut ctx).cast();
        // SAFETY: `record` is valid, its `UserData` points to `data` (2 bytes)
        // and its `UserContext` to `ctx`; both outlive the call and nothing
        // else uses `ctx` during it.
        unsafe { event_record_callback(&mut record) };
        assert_eq!(*seen.lock().unwrap(), vec![(4242, vec![5, 6])]);
        assert_eq!(shared.stats().events, 1);
    }

    #[test]
    fn open_error_mapping() {
        assert_eq!(map_open_error("OpenTraceW", 5, "s"), ConsumerError::ElevationRequired);
        assert_eq!(map_open_error("ControlTraceW(QUERY)", 5, "s"), ConsumerError::ElevationRequired);
        assert_eq!(
            map_open_error("ControlTraceW(QUERY)", 4201, "s"),
            ConsumerError::SessionNotFound { name: "s".into() }
        );
        assert_eq!(map_open_error("OpenTraceW", 161, "s"), ConsumerError::SessionNotFound { name: "s".into() });
        assert_eq!(map_open_error("OpenTraceW", 87, "s"), ConsumerError::Os { operation: "OpenTraceW", code: 87 });
        assert_eq!(ConsumerError::ElevationRequired.reason_code(), reason::ETW_ACCESS_DENIED);
        assert_eq!(ConsumerError::SessionNotFound { name: "s".into() }.reason_code(), reason::ETW_SESSION_STOPPED);
        assert_eq!(
            ConsumerError::SessionNotFound { name: "s".into() }.to_string(),
            "no ETW session named s is running"
        );
        assert_eq!(
            ConsumerError::Os { operation: "ControlTraceW(QUERY)", code: 87 }.to_string(),
            "ControlTraceW(QUERY) failed with Win32 error 87"
        );
    }

    #[test]
    fn exit_causes() {
        assert_eq!(ExitCause::from_status(0), ExitCause::EndOfStream);
        assert_eq!(ExitCause::from_status(4201), ExitCause::SessionNotFound);
        assert_eq!(ExitCause::from_status(1223), ExitCause::Other(1223));
        assert_eq!(ExitCause::from_status(UNREPORTED_EXIT), ExitCause::Other(u32::MAX));
        let report = StopReport { ended: true, process_trace_status: Some(4201), stats: ConsumerStats::default() };
        assert_eq!(report.cause(), Some(ExitCause::SessionNotFound));
        let running = StopReport { ended: false, process_trace_status: None, stats: ConsumerStats::default() };
        assert_eq!(running.cause(), None);
    }

    #[test]
    fn invalid_names_fail_before_any_system_call() {
        assert_eq!(Consumer::spawn("", |_| {}).err(), Some(ConsumerError::InvalidName { reason: "the name is empty" }));
        assert!(matches!(Consumer::spawn("a\0b", |_| {}), Err(ConsumerError::InvalidName { .. })));
        let too_long = "n".repeat(MAX_SESSION_NAME_UNITS + 1);
        assert!(matches!(Consumer::spawn(&too_long, |_| {}), Err(ConsumerError::InvalidName { .. })));
    }

    #[test]
    fn dropping_the_context_pointer_drops_the_handler() {
        struct Flag(Arc<AtomicU64>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(AtomicU64::new(0));
        let flag = Flag(Arc::clone(&dropped));
        let (ctx, _shared) = context(move |_| {
            let _keep = &flag;
        });
        let ptr = ContextPtr(Box::into_raw(Box::new(ctx)));
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        drop(ptr);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    /// Needs an elevated process: attaches to a real session and stops by closing the trace.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session"]
    fn live_consumer_attaches_and_stops() {
        use crate::session::{SessionConfig, TraceSession};
        let name = format!("RADAR13-dev-etw-test-consumer-{}", std::process::id());
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        let mut consumer = Consumer::spawn(&name, |_| {}).unwrap();
        assert_eq!(consumer.exit_status(), None, "the consumer must still be running");
        let report = consumer.stop(Duration::from_secs(5));
        assert!(report.ended, "the consumer thread must end after CloseTrace: {report:?}");
        assert_eq!(report.stats.handler_panics, 0);
        session.stop().unwrap();
    }

    /// Needs an elevated process: the consumer must notice that its session was stopped.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session"]
    fn live_consumer_ends_when_the_session_stops() {
        use crate::session::{SessionConfig, TraceSession};
        use crate::win32k;
        let name = format!("RADAR13-dev-etw-test-ends-{}", std::process::id());
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        session
            .enable_provider(
                win32k::PROVIDER,
                win32k::LEVEL,
                win32k::KEYWORDS_KEYBOARD,
                Some(&[win32k::EVENT_REGISTER_RAW_INPUT]),
            )
            .unwrap();
        let (tx, rx) = sync_channel::<u16>(64);
        let mut consumer = Consumer::spawn(&name, move |event| {
            if event.provider() == win32k::PROVIDER {
                let _ = tx.try_send(event.id());
            }
        })
        .unwrap();
        // ETW has no "attached" signal, so prove it with an event that makes
        // it through: only then is "the session stops under an attached
        // consumer" what is being tested.
        crate::canary::keyboard_canary().unwrap();
        session.flush().unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(win32k::EVENT_REGISTER_RAW_INPUT));
        assert_eq!(consumer.exit_status(), None, "the consumer must still be running");

        session.stop().unwrap();
        let status = consumer.wait_exit(Duration::from_secs(5));
        assert_eq!(status, Some(0), "ProcessTrace must return normally when the session stops");
        let report = consumer.stop(Duration::from_secs(1));
        assert!(report.ended);
        assert_eq!(report.cause(), Some(ExitCause::EndOfStream));
    }

    /// Needs an elevated process: a handler panic inside the real ETW callback
    /// must be contained and counted, and delivery must go on.
    #[test]
    #[ignore = "needs elevation: starts a real ETW session"]
    fn live_handler_panic_does_not_break_the_consumer() {
        use crate::session::{SessionConfig, TraceSession};
        use crate::win32k;
        let name = format!("RADAR13-dev-etw-test-panic-{}", std::process::id());
        let mut session = TraceSession::start(&name, &SessionConfig::default()).unwrap();
        session
            .enable_provider(
                win32k::PROVIDER,
                win32k::LEVEL,
                win32k::KEYWORDS_KEYBOARD,
                Some(&[win32k::EVENT_REGISTER_RAW_INPUT]),
            )
            .unwrap();
        let own_pid = std::process::id();
        let (tx, rx) = sync_channel::<u32>(64);
        let mut seen = 0u32;
        let mut consumer = Consumer::spawn(&name, move |event| {
            // Only this process's canary events count; other processes may register raw input too.
            if event.provider() == win32k::PROVIDER && event.pid() == own_pid {
                seen += 1;
                let _ = tx.try_send(seen);
                if seen == 1 {
                    // resume_unwind: a real unwind through the callback frame, without the panic hook's output.
                    std::panic::resume_unwind(Box::new("deliberate handler failure"));
                }
            }
        })
        .unwrap();

        crate::canary::keyboard_canary().unwrap();
        session.flush().unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(1),
            "first event: the handler panics after reporting it"
        );
        crate::canary::keyboard_canary().unwrap();
        session.flush().unwrap();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(2),
            "second event: delivered although the handler panicked before"
        );
        assert_eq!(consumer.exit_status(), None, "the consumer thread survived the panic");

        let report = consumer.stop(Duration::from_secs(5));
        assert!(report.ended);
        assert_eq!(report.stats.handler_panics, 1);
        assert_eq!(report.cause(), Some(ExitCause::EndOfStream));
        session.stop().unwrap();
    }

    /// Needs an elevated process only to make sure the answer is not "access denied".
    #[test]
    #[ignore = "needs elevation: asks ETW for a session that does not exist"]
    fn live_missing_session_is_a_typed_error() {
        let name = format!("RADAR13-dev-etw-test-missing-{}", std::process::id());
        assert_eq!(Consumer::spawn(&name, |_| {}).err(), Some(ConsumerError::SessionNotFound { name }));
    }

    /// Needs an elevated process: documents what Windows itself does for a
    /// missing real-time session, which is why `spawn` checks beforehand.
    #[test]
    #[ignore = "needs elevation: asks ETW for a session that does not exist"]
    fn live_open_trace_alone_does_not_notice_a_missing_session() {
        let name = format!("RADAR13-dev-etw-test-missing2-{}", std::process::id());
        let mut wide = encode_name(&name).unwrap();
        assert_eq!(crate::session::query_by_name(&wide), Err(ERROR_WMI_INSTANCE_NOT_FOUND.0));
        // No context is needed: ProcessTrace fails before any callback.
        let trace =
            open_trace(&mut wide, std::ptr::null_mut()).expect("OpenTraceW accepts a missing real-time session");
        // SAFETY: `trace` holds an open handle; the callback tolerates the null context.
        let status = unsafe { ProcessTrace(&[PROCESSTRACE_HANDLE { Value: trace.0 }], None, None) }.0;
        assert_eq!(ExitCause::from_status(status), ExitCause::SessionNotFound);
        drop(trace);
    }
}
