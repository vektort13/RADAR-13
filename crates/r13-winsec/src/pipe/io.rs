//! Overlapped pipe I/O with timeouts and cancellation, shared by both ends.
//!
//! # Algorithm
//!
//! Every pipe handle of this crate is opened with `FILE_FLAG_OVERLAPPED`.
//! One operation (`ReadFile`, `WriteFile`, `ConnectNamedPipe`) runs like this:
//!
//! 1. If the cancel event is already set, fail with `Cancelled` without
//!    starting anything.
//! 2. Reset the operation's manual-reset event, put it into a fresh
//!    `OVERLAPPED`, start the operation.
//! 3. If it did not complete at once (`ERROR_IO_PENDING`), wait with
//!    `WaitForMultipleObjects` on *(operation event, cancel event)* for at
//!    most the configured timeout.
//! 4. If the wait ended for any reason other than completion, ask the kernel
//!    to abort exactly this operation (`CancelIoEx` with its `OVERLAPPED`).
//! 5. **Always** collect the final state with `GetOverlappedResult(wait =
//!    TRUE)`. The function returns only after this, so the kernel no longer
//!    refers to the caller's buffer or to the `OVERLAPPED` on the stack.
//! 6. If the operation turns out to have completed with data although the
//!    wait timed out or was cancelled (the two raced), the data wins and the
//!    call succeeds: bytes that left the pipe are never dropped.
//!
//! Reads and writes are serialised per direction by a mutex that also owns
//! that direction's event, so two threads may read and write the same pipe
//! concurrently (one each), and two readers simply take turns.
//!
//! # Sending a whole message under one deadline (`send`)
//!
//! `Write::write` bounds one call and may accept only part of the buffer; a
//! service that answers several clients from threads other than their
//! readers needs more: a whole message or nothing usable, under one time
//! limit, never interleaved with another thread's message. `send(parts,
//! timeout)` does that:
//!
//! 1. **Cap.** The parts together may be at most [`MAX_SEND_BYTES`]
//!    (2 MiB: twice `r13_model::MAX_FRAME_BYTES`, so that the largest frame
//!    of the control protocol fits whatever its header). A longer message is
//!    refused with `InvalidArgument` before anything is written.
//! 2. **Deadline.** `timeout` (at least 1 ms, at most about 24.8 days) is one
//!    budget for the whole call, counted from its start.
//! 3. **Turn.** Senders take turns: the call waits until no other `send` is
//!    in progress on this pipe end. If the budget runs out while waiting,
//!    the call fails with `TimedOut` and **nothing was written**: the
//!    connection is intact and may be used again.
//! 4. **Write.** The parts are written in order, in chunks of at most 64 KiB,
//!    each chunk an overlapped `WriteFile` limited to the time that is left.
//! 5. **Failure after the first chunk was started.** If a chunk times out,
//!    is cancelled or fails, the peer may have received part of the message
//!    and the stream position is unknown. The pipe end is then *cancelled*
//!    (as by [`PipeCanceller::cancel`]): the thread blocked in `read` on the
//!    same end wakes with `ConnectionAborted`, every later read, write and
//!    send fails, and the owner drops the connection. A half-sent message is
//!    never followed by another one.
//!
//! A slow or silent peer therefore costs the sender at most `timeout`, and
//! costs the peer its connection. `send` never blocks behind a reader: the
//! two directions are independent.
//!
//! What `send` does not prove: that the peer *read* the message. A completed
//! send means the bytes are in the kernel's pipe buffer.
//!
//! Do not mix `send` with `Write::write` from different threads on one pipe
//! end: `write` does not take the turn, so its bytes could land between the
//! chunks of a message. One connection uses one of the two.
//!
//! # Limits
//!
//! * A timeout bounds one `read`/`write` call, not a whole `read_exact` or
//!   `write_all`.
//! * After a **write** timed out or was cancelled, part of the buffer may
//!   already be in the pipe. The stream position is then unknown to the
//!   caller; the connection should be closed.
//! * `flush` does nothing: a completed write is already in the kernel's pipe
//!   buffer. `FlushFileBuffers` would block until the peer has read
//!   everything, which a silent peer could use to pin the thread.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};

use super::{PIPE_BUFFER_BYTES, is_signalled};
use crate::error::WinError;
use crate::handle::{Event, OwnedHandle};

/// Largest number of bytes handed to one `ReadFile`/`WriteFile` call.
pub(crate) const MAX_IO_CHUNK: usize = PIPE_BUFFER_BYTES as usize;

/// Largest message one `send` accepts, in bytes (all parts together): twice
/// the largest frame of the control protocol (`r13_model::MAX_FRAME_BYTES`),
/// so that a frame of the maximum size fits with any header. A longer
/// message is refused before anything is written.
pub const MAX_SEND_BYTES: usize = 2 * r13_model::MAX_FRAME_BYTES;

/// Longest timeout that can be configured (about 24.8 days). Longer values are clamped.
const MAX_TIMEOUT_MS: u32 = i32::MAX as u32;

/// Value of the timeout cell meaning "wait without limit".
const NO_TIMEOUT: u32 = 0;

/// Cancels the I/O of one pipe end from any thread.
///
/// Obtained from a connection or client. After [`PipeCanceller::cancel`],
/// the read or write in progress fails with
/// [`std::io::ErrorKind::ConnectionAborted`] and so does every later one:
/// cancellation is permanent for that pipe end. The canceller may outlive the
/// pipe end; cancelling then has no effect.
#[derive(Clone, Debug)]
pub struct PipeCanceller {
    event: Arc<Event>,
}

impl PipeCanceller {
    /// Aborts current and future I/O on the pipe end this canceller belongs to.
    pub fn cancel(&self) {
        // Setting an event we own cannot fail short of handle-table
        // corruption; there is nothing useful a caller could do about it.
        let _ = self.event.set();
    }

    /// Whether the pipe end has been cancelled (by this or any other
    /// canceller of it, by a failed `send`, or by the server's
    /// `shutdown_all`).
    pub fn is_cancelled(&self) -> bool {
        is_signalled(self.event.raw())
    }

    /// A canceller that belongs to no pipe end, for tests of the bookkeeping around cancellers.
    #[cfg(test)]
    pub(crate) fn detached() -> Result<Self, WinError> {
        Ok(Self { event: Arc::new(Event::new_manual(false)?) })
    }
}

/// How the wait for an overlapped operation ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitEnd {
    Completed,
    Cancelled,
    TimedOut,
    Failed(u32),
}

/// Pure decision of step 6 of the module algorithm: combines how the wait
/// ended with the final state of the operation.
///
/// `result` is `Ok(bytes)` when the operation completed successfully and
/// `Err(code)` with its Win32 completion code otherwise.
fn conclude(api: &'static str, wait: WaitEnd, result: Result<u32, u32>) -> Result<u32, WinError> {
    match (wait, result) {
        // Completed with data: the data wins over a racing timeout or cancel.
        (_, Ok(bytes)) => Ok(bytes),
        (WaitEnd::Cancelled, Err(code)) if code == ERROR_OPERATION_ABORTED.0 => Err(WinError::Cancelled),
        (WaitEnd::TimedOut, Err(code)) if code == ERROR_OPERATION_ABORTED.0 => Err(WinError::TimedOut { api }),
        (WaitEnd::Failed(wait_code), Err(code)) if code == ERROR_OPERATION_ABORTED.0 => {
            Err(WinError::Api { api: "WaitForMultipleObjects", code: wait_code })
        }
        (_, Err(code)) => Err(WinError::Api { api, code }),
    }
}

/// Converts a `Duration` to the timeout cell value. `None` means no limit; a
/// zero duration is rounded up to 1 ms so that it cannot be mistaken for "no limit".
fn timeout_to_ms(timeout: Option<Duration>) -> u32 {
    match timeout {
        None => NO_TIMEOUT,
        Some(duration) => u32::try_from(duration.as_millis()).unwrap_or(MAX_TIMEOUT_MS).clamp(1, MAX_TIMEOUT_MS),
    }
}

fn ms_to_timeout(ms: u32) -> Option<Duration> {
    if ms == NO_TIMEOUT { None } else { Some(Duration::from_millis(u64::from(ms))) }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // The guarded values are plain handles; a panic elsewhere cannot leave
    // them in a state that would make continuing unsound.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Waits for an overlapped operation that reported `ERROR_IO_PENDING` and
/// returns only when the kernel is done with it.
///
/// # Safety
///
/// `overlapped` must be the structure passed to the operation that was just
/// started on `handle`, with `hEvent` set to `io_event`; `handle`,
/// `io_event` and `cancel_event` must be valid for the duration of the call;
/// the buffer of the operation must stay alive and unmoved until this
/// function returns.
unsafe fn finish_pending(
    api: &'static str,
    handle: HANDLE,
    overlapped: &mut OVERLAPPED,
    io_event: HANDLE,
    cancel_event: HANDLE,
    timeout_ms: u32,
) -> Result<u32, WinError> {
    let handles = [io_event, cancel_event];
    let limit = if timeout_ms == NO_TIMEOUT { INFINITE } else { timeout_ms };
    // SAFETY: both handles are valid events (caller contract).
    let waited = unsafe { WaitForMultipleObjects(&handles, false, limit) };
    let wait = if waited == WAIT_OBJECT_0 {
        WaitEnd::Completed
    } else if waited.0 == WAIT_OBJECT_0.0 + 1 {
        WaitEnd::Cancelled
    } else if waited == WAIT_TIMEOUT {
        WaitEnd::TimedOut
    } else {
        WaitEnd::Failed(WinError::last("WaitForMultipleObjects").win32_code().unwrap_or(0))
    };
    if wait != WaitEnd::Completed {
        // SAFETY: `overlapped` identifies the pending operation on `handle`.
        // A failure with ERROR_NOT_FOUND means it already completed, which
        // the collection below handles.
        let _ = unsafe { CancelIoEx(handle, Some(std::ptr::from_mut(overlapped).cast_const())) };
    }
    // SAFETY: caller contract; `collect` blocks until the operation is final.
    let result = unsafe { collect(handle, overlapped) };
    conclude(api, wait, result)
}

/// Blocks until the overlapped operation is final and returns its outcome:
/// `Ok(bytes)` or `Err(win32 completion code)`.
///
/// # Safety
///
/// `overlapped` must belong to an operation started on `handle` whose event
/// is a valid manual-reset event; both must be valid for the call.
unsafe fn collect(handle: HANDLE, overlapped: &mut OVERLAPPED) -> Result<u32, u32> {
    loop {
        let mut transferred = 0u32;
        // SAFETY: caller contract. With `wait = true` the call returns only
        // when the operation has completed, successfully or not.
        let outcome =
            unsafe { GetOverlappedResult(handle, std::ptr::from_mut(overlapped).cast_const(), &mut transferred, true) };
        match outcome {
            Ok(()) => return Ok(transferred),
            Err(error) => {
                let code = WinError::from_win("GetOverlappedResult", &error).win32_code().unwrap_or(0);
                // Never leave while the kernel may still write to the buffer.
                if code != ERROR_IO_INCOMPLETE.0 {
                    return Err(code);
                }
                std::thread::yield_now();
            }
        }
    }
}

/// Runs one overlapped operation to its end. `start` must begin the
/// operation with the given `OVERLAPPED` and return the immediate result.
///
/// # Safety
///
/// `start` must start exactly one overlapped operation on `handle` using the
/// `OVERLAPPED` it is given, and any buffer it captured must stay alive and
/// unmoved until this function returns. `handle` and `cancel_event` must be
/// valid for the call.
pub(crate) unsafe fn run_overlapped(
    api: &'static str,
    handle: HANDLE,
    io_event: &Event,
    cancel_event: HANDLE,
    timeout_ms: u32,
    start: impl FnOnce(&mut OVERLAPPED) -> windows::core::Result<()>,
) -> Result<u32, WinError> {
    if is_signalled(cancel_event) {
        return Err(WinError::Cancelled);
    }
    io_event.reset()?;
    let mut overlapped = OVERLAPPED { hEvent: io_event.raw(), ..Default::default() };
    match start(&mut overlapped) {
        // Completed synchronously; the byte count is in the OVERLAPPED.
        // SAFETY: the operation was started on `handle` with this OVERLAPPED
        // and has completed, so collecting returns at once.
        Ok(()) => unsafe { collect(handle, &mut overlapped) }.map_err(|code| WinError::Api { api, code }),
        Err(error) => {
            let error = WinError::from_win(api, &error);
            if error.is_win32(ERROR_IO_PENDING) {
                // SAFETY: the operation is pending on `handle` with this
                // OVERLAPPED whose event is `io_event`; buffers are kept alive
                // by the caller until we return (function contract).
                unsafe { finish_pending(api, handle, &mut overlapped, io_event.raw(), cancel_event, timeout_ms) }
            } else {
                // Not started at all: nothing is pending.
                Err(error)
            }
        }
    }
}

/// One end of a pipe opened for overlapped I/O.
#[derive(Debug)]
pub(crate) struct PipeIo {
    handle: OwnedHandle,
    /// Serialises readers and owns the event that completes a read.
    read_gate: Mutex<Event>,
    /// Serialises writers and owns the event that completes a write.
    write_gate: Mutex<Event>,
    cancel: Arc<Event>,
    read_timeout_ms: AtomicU32,
    write_timeout_ms: AtomicU32,
    /// `true` while a `send` is writing its message; guarded by the condition variable below.
    sending: Mutex<bool>,
    /// Signalled when a `send` ends.
    send_done: Condvar,
}

/// Gives the send turn back when dropped, however the send ended.
struct SendTurn<'a> {
    io: &'a PipeIo,
}

impl Drop for SendTurn<'_> {
    fn drop(&mut self) {
        *lock(&self.io.sending) = false;
        self.io.send_done.notify_all();
    }
}

/// The time left of a budget that started at `started`, as a `WriteFile`
/// timeout in milliseconds; `None` when nothing is left. A remainder below
/// one millisecond counts as one, so that "some time left" never becomes
/// "no limit".
fn remaining_ms(budget: Duration, started: Instant) -> Option<u32> {
    let left = budget.checked_sub(started.elapsed())?;
    if left.is_zero() {
        return None;
    }
    Some(timeout_to_ms(Some(left)))
}

impl PipeIo {
    /// Wraps a pipe handle that was opened with `FILE_FLAG_OVERLAPPED`.
    pub(crate) fn new(handle: OwnedHandle) -> Result<Self, WinError> {
        Ok(Self {
            handle,
            read_gate: Mutex::new(Event::new_manual(false)?),
            write_gate: Mutex::new(Event::new_manual(false)?),
            cancel: Arc::new(Event::new_manual(false)?),
            read_timeout_ms: AtomicU32::new(NO_TIMEOUT),
            write_timeout_ms: AtomicU32::new(NO_TIMEOUT),
            sending: Mutex::new(false),
            send_done: Condvar::new(),
        })
    }

    /// Whether this pipe end has been cancelled.
    pub(crate) fn is_cancelled(&self) -> bool {
        is_signalled(self.cancel.raw())
    }

    /// Writes all `parts` as one message within `timeout`. See "Sending a
    /// whole message under one deadline" in the [module documentation](self).
    pub(crate) fn send(&self, parts: &[&[u8]], timeout: Duration) -> Result<(), WinError> {
        let total = parts.iter().try_fold(0usize, |sum, part| sum.checked_add(part.len()));
        if !total.is_some_and(|total| total <= MAX_SEND_BYTES) {
            return Err(WinError::InvalidArgument { what: "message longer than MAX_SEND_BYTES" });
        }
        // The same clamping as for the per-call timeouts: at least 1 ms, at most MAX_TIMEOUT_MS.
        let budget = Duration::from_millis(u64::from(timeout_to_ms(Some(timeout))));
        let started = Instant::now();

        // The turn. Nothing has been written while we wait, so giving up
        // here leaves the connection usable.
        let mut sending = lock(&self.sending);
        loop {
            if self.is_cancelled() {
                return Err(WinError::Cancelled);
            }
            if !*sending {
                break;
            }
            let Some(left) = budget.checked_sub(started.elapsed()).filter(|left| !left.is_zero()) else {
                return Err(WinError::TimedOut { api: "pipe send (waiting for its turn)" });
            };
            // A sender that fails cancels the pipe end before it gives the
            // turn back, and a sender blocked in the kernel is woken by the
            // cancel event, so a waiter always learns of a cancellation here.
            sending = self.send_done.wait_timeout(sending, left).unwrap_or_else(PoisonError::into_inner).0;
        }
        *sending = true;
        drop(sending);
        let _turn = SendTurn { io: self };

        let mut started_writing = false;
        for part in parts {
            let mut rest: &[u8] = part;
            while !rest.is_empty() {
                let outcome = match remaining_ms(budget, started) {
                    Some(limit) => {
                        started_writing = true;
                        self.write_chunk(rest, limit)
                    }
                    None => Err(WinError::TimedOut { api: "WriteFile" }),
                };
                let written = match outcome {
                    Ok(0) => Err(WinError::Unexpected { api: "WriteFile", what: "a write accepted no bytes" }),
                    other => other,
                };
                match written {
                    Ok(written) => rest = rest.get(written..).unwrap_or_default(),
                    Err(error) => {
                        if started_writing {
                            // Part of the message may be in the pipe: this end is finished.
                            let _ = self.cancel.set();
                        }
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.handle.as_raw()
    }

    pub(crate) fn canceller(&self) -> PipeCanceller {
        PipeCanceller { event: Arc::clone(&self.cancel) }
    }

    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) {
        self.read_timeout_ms.store(timeout_to_ms(timeout), Ordering::Relaxed);
    }

    pub(crate) fn set_write_timeout(&self, timeout: Option<Duration>) {
        self.write_timeout_ms.store(timeout_to_ms(timeout), Ordering::Relaxed);
    }

    pub(crate) fn read_timeout(&self) -> Option<Duration> {
        ms_to_timeout(self.read_timeout_ms.load(Ordering::Relaxed))
    }

    pub(crate) fn write_timeout(&self) -> Option<Duration> {
        ms_to_timeout(self.write_timeout_ms.load(Ordering::Relaxed))
    }

    /// Reads at most [`MAX_IO_CHUNK`] bytes. `Ok(0)` means the peer closed
    /// its end (or `buffer` is empty).
    pub(crate) fn read(&self, buffer: &mut [u8]) -> Result<usize, WinError> {
        let length = buffer.len().min(MAX_IO_CHUNK);
        let Some(chunk) = buffer.get_mut(..length) else {
            return Ok(0);
        };
        if chunk.is_empty() {
            return Ok(0);
        }
        let gate = lock(&self.read_gate);
        let handle = self.handle.as_raw();
        let timeout = self.read_timeout_ms.load(Ordering::Relaxed);
        // SAFETY: the closure starts exactly one ReadFile on `handle` with
        // the given OVERLAPPED; `chunk` borrows the caller's buffer, which
        // cannot move or be freed before run_overlapped returns; the handles
        // are owned by `self`.
        let outcome = unsafe {
            run_overlapped("ReadFile", handle, &gate, self.cancel.raw(), timeout, |overlapped| {
                ReadFile(handle, Some(chunk), None, Some(std::ptr::from_mut(overlapped)))
            })
        };
        match outcome {
            Ok(bytes) => Ok(bytes as usize),
            Err(error) if is_end_of_stream(&error) => Ok(0),
            Err(error) => Err(error),
        }
    }

    /// Writes at most [`MAX_IO_CHUNK`] bytes and returns how many were accepted.
    pub(crate) fn write(&self, buffer: &[u8]) -> Result<usize, WinError> {
        self.write_chunk(buffer, self.write_timeout_ms.load(Ordering::Relaxed))
    }

    /// One `WriteFile` of at most [`MAX_IO_CHUNK`] bytes, limited to
    /// `timeout` milliseconds ([`NO_TIMEOUT`] for no limit).
    fn write_chunk(&self, buffer: &[u8], timeout: u32) -> Result<usize, WinError> {
        let length = buffer.len().min(MAX_IO_CHUNK);
        let Some(chunk) = buffer.get(..length) else {
            return Ok(0);
        };
        if chunk.is_empty() {
            return Ok(0);
        }
        let gate = lock(&self.write_gate);
        let handle = self.handle.as_raw();
        // SAFETY: the closure starts exactly one WriteFile on `handle` with
        // the given OVERLAPPED; `chunk` borrows the caller's buffer, which
        // cannot move or be freed before run_overlapped returns; the handles
        // are owned by `self`.
        let outcome = unsafe {
            run_overlapped("WriteFile", handle, &gate, self.cancel.raw(), timeout, |overlapped| {
                WriteFile(handle, Some(chunk), None, Some(std::ptr::from_mut(overlapped)))
            })
        };
        outcome.map(|bytes| bytes as usize)
    }
}

/// Completion codes of a read that mean "the peer is gone; no more data".
fn is_end_of_stream(error: &WinError) -> bool {
    error.is_win32(ERROR_BROKEN_PIPE) || error.is_win32(ERROR_PIPE_NOT_CONNECTED) || error.is_win32(ERROR_HANDLE_EOF)
}

/// Completion codes of a write that mean "the peer is gone".
fn is_peer_gone(error: &WinError) -> bool {
    error.is_win32(ERROR_BROKEN_PIPE) || error.is_win32(ERROR_PIPE_NOT_CONNECTED) || error.is_win32(ERROR_NO_DATA)
}

/// Maps a read error to `std::io::Error` (see [`From<WinError> for std::io::Error`]).
pub(crate) fn read_error(error: WinError) -> std::io::Error {
    error.into()
}

/// Maps a write error to `std::io::Error`; a vanished peer becomes
/// [`std::io::ErrorKind::BrokenPipe`] whichever of the three Win32 codes reported it.
pub(crate) fn write_error(error: WinError) -> std::io::Error {
    if is_peer_gone(&error) { std::io::Error::new(std::io::ErrorKind::BrokenPipe, error) } else { error.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABORTED: u32 = ERROR_OPERATION_ABORTED.0;
    const BROKEN: u32 = ERROR_BROKEN_PIPE.0;

    #[test]
    fn conclude_table() {
        // Plain completion.
        assert_eq!(conclude("ReadFile", WaitEnd::Completed, Ok(7)), Ok(7));
        assert_eq!(
            conclude("ReadFile", WaitEnd::Completed, Err(BROKEN)),
            Err(WinError::Api { api: "ReadFile", code: BROKEN })
        );
        // Timeout / cancel that really aborted the operation.
        assert_eq!(conclude("ReadFile", WaitEnd::TimedOut, Err(ABORTED)), Err(WinError::TimedOut { api: "ReadFile" }));
        assert_eq!(conclude("ReadFile", WaitEnd::Cancelled, Err(ABORTED)), Err(WinError::Cancelled));
        // The operation completed while we were deciding to give up: data wins.
        assert_eq!(conclude("ReadFile", WaitEnd::TimedOut, Ok(3)), Ok(3));
        assert_eq!(conclude("ReadFile", WaitEnd::Cancelled, Ok(3)), Ok(3));
        assert_eq!(conclude("ReadFile", WaitEnd::Failed(6), Ok(3)), Ok(3));
        // The peer vanished while we were deciding to give up: report the real cause.
        assert_eq!(
            conclude("ReadFile", WaitEnd::TimedOut, Err(BROKEN)),
            Err(WinError::Api { api: "ReadFile", code: BROKEN })
        );
        assert_eq!(
            conclude("ReadFile", WaitEnd::Cancelled, Err(BROKEN)),
            Err(WinError::Api { api: "ReadFile", code: BROKEN })
        );
        // An operation aborted by somebody else is reported as such.
        assert_eq!(
            conclude("ReadFile", WaitEnd::Completed, Err(ABORTED)),
            Err(WinError::Api { api: "ReadFile", code: ABORTED })
        );
        // The wait itself failed.
        assert_eq!(
            conclude("ReadFile", WaitEnd::Failed(6), Err(ABORTED)),
            Err(WinError::Api { api: "WaitForMultipleObjects", code: 6 })
        );
    }

    #[test]
    fn timeout_conversion_boundaries() {
        assert_eq!(timeout_to_ms(None), NO_TIMEOUT);
        // Zero is rounded up so it cannot mean "no limit".
        assert_eq!(timeout_to_ms(Some(Duration::ZERO)), 1);
        assert_eq!(timeout_to_ms(Some(Duration::from_micros(10))), 1);
        assert_eq!(timeout_to_ms(Some(Duration::from_millis(250))), 250);
        assert_eq!(timeout_to_ms(Some(Duration::from_secs(u64::MAX))), MAX_TIMEOUT_MS);
        assert_eq!(ms_to_timeout(NO_TIMEOUT), None);
        assert_eq!(ms_to_timeout(250), Some(Duration::from_millis(250)));
        assert_ne!(MAX_TIMEOUT_MS, INFINITE);
    }

    #[test]
    fn send_budget_arithmetic() {
        assert_eq!(MAX_SEND_BYTES, 2 * 1024 * 1024);
        const { assert!(MAX_SEND_BYTES >= r13_model::MAX_FRAME_BYTES) };
        let now = Instant::now();
        // Plenty left: the remainder, never more than the budget.
        let left = remaining_ms(Duration::from_secs(10), now).unwrap();
        assert!((9_000..=10_000).contains(&left), "{left}");
        // Less than a millisecond left still counts as one, never as "no limit".
        assert_eq!(remaining_ms(Duration::from_micros(900), now + Duration::from_micros(100)), Some(1));
        assert_ne!(remaining_ms(Duration::from_millis(5), now), Some(NO_TIMEOUT));
        // Nothing left.
        assert_eq!(remaining_ms(Duration::ZERO, now), None);
        let long_ago = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        if long_ago != now {
            assert_eq!(remaining_ms(Duration::from_secs(1), long_ago), None);
        }
        // A budget beyond the clamp is clamped, not wrapped.
        assert_eq!(remaining_ms(Duration::from_secs(u64::from(u32::MAX)), now), Some(MAX_TIMEOUT_MS));
    }

    #[test]
    fn stream_end_classification() {
        let api = |code: u32| WinError::Api { api: "x", code };
        assert!(is_end_of_stream(&api(ERROR_BROKEN_PIPE.0)));
        assert!(is_end_of_stream(&api(ERROR_PIPE_NOT_CONNECTED.0)));
        assert!(!is_end_of_stream(&api(ERROR_OPERATION_ABORTED.0)));
        assert!(!is_end_of_stream(&WinError::Cancelled));
        assert!(!is_end_of_stream(&WinError::TimedOut { api: "ReadFile" }));
        assert_eq!(write_error(api(ERROR_NO_DATA.0)).kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(write_error(api(ERROR_PIPE_NOT_CONNECTED.0)).kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(write_error(WinError::TimedOut { api: "WriteFile" }).kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(read_error(WinError::Cancelled).kind(), std::io::ErrorKind::ConnectionAborted);
    }
}
