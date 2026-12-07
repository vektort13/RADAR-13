//! Serving several clients: one accepting thread, one reader thread per
//! connection, answers from any thread, everything cancelled at shutdown.
//!
//! # What [`PipeServer::serve`] does
//!
//! 1. It starts one **accepting thread** (named [`ACCEPTOR_THREAD_NAME`]).
//!    That thread calls [`PipeServer::accept`] in a loop and does nothing
//!    else: it runs no code of the service and never touches a connection's
//!    data.
//! 2. Each accepted connection is put into an `Arc` and given its own
//!    **reader thread** (named [`READER_THREAD_NAME`]), which calls the
//!    service's handler once with `&Arc<PipeConnection>`.
//! 3. When the handler returns, the reader thread drops its reference to the
//!    connection and ends. If nobody else holds a reference, the pipe
//!    instance closes and its slot is free for the next client.
//! 4. If `accept` fails for any reason other than shutdown, the failure is
//!    counted, the error is kept as [`ServeStats::last_accept_error`], and
//!    the accepting thread pauses for [`ACCEPT_RETRY_DELAY`] (100 ms: long
//!    enough that a persistent failure costs no measurable CPU, short enough
//!    that a client notices nothing) before it accepts again. The pause ends
//!    at once on shutdown.
//! 5. If a reader thread cannot be started, the connection is dropped (the
//!    client sees end of stream), the failure is counted, and the same pause
//!    follows.
//! 6. If the handler panics, the panic is caught on its reader thread, the
//!    connection is cancelled (nobody may go on using a conversation that
//!    was abandoned half-way) and the panic is counted. Other connections
//!    and the accepting thread are not affected. (This holds for builds that
//!    unwind, which both profiles of this workspace do: the root `Cargo.toml`
//!    sets `panic = "unwind"` for release. A build made with
//!    `panic = "abort"` would stop at the panic.)
//! 7. When `accept` reports shutdown, the accepting thread ends.
//!
//! # The threading contract
//!
//! **Which thread does what**
//!
//! * The *accepting thread* only accepts. In particular it does not identify
//!   clients: identification impersonates the client and queries its
//!   process, and a client must not be able to delay the next client's
//!   accept by being slow about it.
//! * The *reader thread* of a connection is the only thread that **reads**
//!   that connection. The handler runs on it, once, for the whole life of
//!   the conversation. Its first step is [`PipeConnection::client`], its
//!   second [`ClientInfo::command_refusal`](super::server::ClientInfo::command_refusal):
//!   a refused client is served its own status and nothing else. Only then
//!   does it read requests.
//! * *Any thread* may call [`PipeConnection::send`],
//!   [`PipeConnection::is_cancelled`], [`PipeConnection::disconnect`],
//!   [`PipeConnection::client`] (cached after the first call) and
//!   [`PipeCanceller::cancel`](super::PipeCanceller::cancel) on any
//!   connection it holds a reference to. `send` calls on one connection take
//!   turns and never block behind its reader.
//! * A connection uses either `send` or the [`std::io::Write`]
//!   implementation, not both from different threads: `write` does not take
//!   the senders' turn.
//!
//! **Lifetimes and bounds**
//!
//! * A connection occupies one of the server's `capacity` slots (instance cap
//!   minus one) from `accept` until the **last** `Arc` to it is dropped. A
//!   service that keeps clones (for example in a list of subscribers to push
//!   notifications to) must remove them when the handler returns, or the slot
//!   stays taken although nobody reads the connection any more.
//! * The reader thread holds its own reference until the handler has
//!   returned. Therefore there are never more reader threads than slots: at
//!   most `capacity` (at most 63) plus the one accepting thread.
//! * At the cap the accepting thread waits inside `accept`. One further
//!   client can complete its open and waits unanswered until a slot frees;
//!   clients beyond that are told the pipe is busy
//!   (see "Bounding" in [`super::server`]).
//!
//! **Shutdown** ([`ServeHandle::stop`])
//!
//! 1. [`PipeServer::shutdown_all`]: `accept` is cancelled for good and every
//!    connection is cancelled, so every read, write and send in progress
//!    fails at once ([`std::io::ErrorKind::ConnectionAborted`] /
//!    [`WinError::Cancelled`]) and so does every later one.
//! 2. The accepting thread is joined. It is never blocked in anything
//!    shutdown does not wake.
//! 3. The call waits until every handler has returned, for at most the given
//!    timeout. If handlers are still running after that it fails with
//!    [`WinError::TimedOut`]; it may be called again to wait longer.
//!
//! For step 3 to finish, a handler must treat a failed read or send as "leave
//! now" and must not block without limit on anything that is not this pipe:
//! `shutdown_all` cancels pipe I/O and nothing else. `stop` must not be called
//! from a handler (it would wait for itself and time out).
//!
//! After `stop` returned `Ok`, no thread of this module is running service
//! code or ever will, and every reference this module held to the handler
//! and to the connections has been dropped. Dropping the [`ServeHandle`]
//! without `stop` performs steps 1 and 2 only.
//!
//! # Example
//!
//! ```no_run
//! use std::io::Read;
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use r13_winsec::pipe::PipePolicy;
//! use r13_winsec::pipe::server::{PipeConnection, PipeServer};
//!
//! # fn main() -> Result<(), r13_winsec::WinError> {
//! let server = Arc::new(PipeServer::create(r13_model::PIPE_NAME, &PipePolicy::installed())?);
//! let mut serving = server.serve(|connection| {
//!     // 1. Who is it? Nothing is read before this is known.
//!     let Ok(client) = connection.client() else { return };
//!     let _commands_allowed = client.may_send_commands();
//!     // 2. Read requests until the client leaves or the connection is cancelled.
//!     let mut reader: &PipeConnection = connection;
//!     let mut header = [0u8; 4];
//!     while reader.read_exact(&mut header).is_ok() {
//!         // ... read the frame; refuse commands unless they are allowed ...
//!         // 3. Answer under a deadline. A failure ends this conversation.
//!         if connection.send(&[&header, b"..."], Duration::from_secs(5)).is_err() {
//!             break;
//!         }
//!     }
//! })?;
//! // ... until the service is told to stop ...
//! serving.stop(Duration::from_secs(10))?;
//! # Ok(())
//! # }
//! ```
//!
//! # What this does not do
//!
//! * No framing and no protocol: the handler reads and writes bytes.
//! * No per-client rate limit and no idle timeout: set a read timeout on the
//!   connection if a silent client should be dropped.
//! * It does not make a handler stop that is blocked outside the pipe.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use super::server::{PipeConnection, PipeServer};
use crate::error::WinError;

/// How long the accepting thread pauses after a failed `accept` or a reader
/// thread that could not be started, before it accepts again. Shutdown ends
/// the pause at once.
pub const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// Name of the accepting thread, as debuggers and crash reports show it.
pub const ACCEPTOR_THREAD_NAME: &str = "r13-pipe-accept";

/// Name of every reader thread, as debuggers and crash reports show it.
pub const READER_THREAD_NAME: &str = "r13-pipe-reader";

/// Counters of one [`PipeServer::serve`] run. A snapshot: the values may have
/// moved on by the time the caller looks at them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServeStats {
    /// Connections accepted so far (whether or not a reader could be started).
    pub accepted: u64,
    /// `accept` calls that failed for a reason other than shutdown.
    pub accept_errors: u64,
    /// The most recent of those failures.
    pub last_accept_error: Option<WinError>,
    /// Connections dropped because no reader thread could be started.
    pub spawn_failures: u64,
    /// Handlers that panicked. Each cost its own connection only.
    pub handler_panics: u64,
    /// Handlers running right now. Never more than the server's capacity.
    pub active: usize,
    /// Whether the accepting thread is still running.
    pub accepting: bool,
}

/// Counters shared by the handle, the accepting thread and the reader threads.
#[derive(Debug, Default)]
struct ServeState {
    stats: Mutex<ServeStats>,
    /// Signalled whenever a handler has returned.
    handler_done: Condvar,
}

impl ServeState {
    fn lock(&self) -> MutexGuard<'_, ServeStats> {
        // Plain counters, each updated in one statement under the lock: a
        // poisoned lock cannot hold a half-updated state.
        self.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts one running handler from its creation to its drop.
struct ActiveReader {
    state: Arc<ServeState>,
}

impl ActiveReader {
    fn enter(state: &Arc<ServeState>) -> Self {
        let mut stats = state.lock();
        stats.active = stats.active.saturating_add(1);
        drop(stats);
        Self { state: Arc::clone(state) }
    }
}

impl Drop for ActiveReader {
    fn drop(&mut self) {
        let mut stats = self.state.lock();
        stats.active = stats.active.saturating_sub(1);
        drop(stats);
        self.state.handler_done.notify_all();
    }
}

/// A running [`PipeServer::serve`]. See the [module documentation](self).
///
/// Dropping the handle shuts the server down for good
/// ([`PipeServer::shutdown_all`]) and joins the accepting thread; it does not
/// wait for handlers. Use [`ServeHandle::stop`] to wait for them.
#[derive(Debug)]
pub struct ServeHandle {
    server: Arc<PipeServer>,
    state: Arc<ServeState>,
    acceptor: Option<JoinHandle<()>>,
}

impl ServeHandle {
    /// The current counters.
    pub fn stats(&self) -> ServeStats {
        self.state.lock().clone()
    }

    /// The server being served.
    pub fn server(&self) -> &Arc<PipeServer> {
        &self.server
    }

    /// Shuts everything down and waits for the handlers. See "Shutdown" in
    /// the [module documentation](self).
    ///
    /// Returns the final counters when every handler has returned within
    /// `timeout`, and [`WinError::TimedOut`] when some are still running; the
    /// server is shut down and all pipe I/O is cancelled in both cases, and
    /// the call may be repeated to wait longer. Must not be called from a
    /// handler.
    pub fn stop(&mut self, timeout: Duration) -> Result<ServeStats, WinError> {
        self.server.shutdown_all();
        self.join_acceptor();
        let stats = self.state.lock();
        let (stats, _) = self
            .state
            .handler_done
            .wait_timeout_while(stats, timeout, |stats| stats.active > 0)
            .unwrap_or_else(PoisonError::into_inner);
        if stats.active > 0 {
            return Err(WinError::TimedOut { api: "pipe serve stop (handlers still running)" });
        }
        Ok(stats.clone())
    }

    fn join_acceptor(&mut self) {
        if let Some(acceptor) = self.acceptor.take() {
            // The accepting thread runs no code of the service and nothing
            // that panics; a join error could only repeat that it has ended.
            let _ = acceptor.join();
        }
    }
}

impl Drop for ServeHandle {
    fn drop(&mut self) {
        self.server.shutdown_all();
        self.join_acceptor();
    }
}

impl PipeServer {
    /// Starts serving clients: one accepting thread, and for every connection
    /// a reader thread that calls `handler` once with it. See the module
    /// [`serve`](self) for the algorithm and the threading contract.
    ///
    /// The server must be in an `Arc` because the accepting thread shares it.
    /// Fails only when the accepting thread cannot be started
    /// ([`WinError::Io`]). Serving ends with [`ServeHandle::stop`] or when the
    /// handle is dropped; both shut the server down permanently, so a server
    /// is served once.
    pub fn serve<H>(self: &Arc<Self>, handler: H) -> Result<ServeHandle, WinError>
    where
        H: Fn(&Arc<PipeConnection>) + Send + Sync + 'static,
    {
        let state = Arc::new(ServeState::default());
        state.lock().accepting = true;
        let server = Arc::clone(self);
        let acceptor_state = Arc::clone(&state);
        let spawned = Builder::new().name(ACCEPTOR_THREAD_NAME.to_string()).spawn(move || {
            accept_loop(&server, &acceptor_state, &Arc::new(handler));
            acceptor_state.lock().accepting = false;
        });
        match spawned {
            Ok(acceptor) => Ok(ServeHandle { server: Arc::clone(self), state, acceptor: Some(acceptor) }),
            Err(error) => {
                state.lock().accepting = false;
                Err(WinError::io("spawn the pipe accepting thread", &error))
            }
        }
    }
}

/// Steps 2 and 4 to 7 of the module algorithm; runs on the accepting thread.
fn accept_loop<H>(server: &PipeServer, state: &Arc<ServeState>, handler: &Arc<H>)
where
    H: Fn(&Arc<PipeConnection>) + Send + Sync + 'static,
{
    loop {
        let failed = match server.accept() {
            Ok(connection) => {
                let mut stats = state.lock();
                stats.accepted = stats.accepted.saturating_add(1);
                drop(stats);
                !start_reader(Arc::new(connection), state, handler)
            }
            Err(WinError::Cancelled) => return,
            Err(error) => {
                let mut stats = state.lock();
                stats.accept_errors = stats.accept_errors.saturating_add(1);
                stats.last_accept_error = Some(error);
                true
            }
        };
        if failed && server.wait_shutdown(ACCEPT_RETRY_DELAY) {
            return;
        }
    }
}

/// Starts the reader thread of one connection. Returns `false` when the
/// thread could not be started; the connection has then been dropped.
fn start_reader<H>(connection: Arc<PipeConnection>, state: &Arc<ServeState>, handler: &Arc<H>) -> bool
where
    H: Fn(&Arc<PipeConnection>) + Send + Sync + 'static,
{
    // Counted before the thread exists, so that `stop` never sees zero
    // running handlers while one is about to start.
    let active = ActiveReader::enter(state);
    let reader_state = Arc::clone(state);
    let reader_handler = Arc::clone(handler);
    let spawned = Builder::new().name(READER_THREAD_NAME.to_string()).spawn(move || {
        run_handler(connection, reader_handler.as_ref(), &reader_state);
        // In this order: when `stop` sees the count reach zero, this thread
        // holds neither the connection (dropped by `run_handler`) nor the handler.
        drop(reader_handler);
        drop(active);
    });
    match spawned {
        // The thread is left to itself: it ends when its handler returns.
        Ok(_detached) => true,
        Err(_) => {
            // `spawn` dropped the closure and with it the connection and the count.
            let mut stats = state.lock();
            stats.spawn_failures = stats.spawn_failures.saturating_add(1);
            false
        }
    }
}

/// Step 6 of the module algorithm: runs the handler and contains its panic.
fn run_handler<H>(connection: Arc<PipeConnection>, handler: &H, state: &ServeState)
where
    H: Fn(&Arc<PipeConnection>),
{
    // The handler is the only thing that can panic here. What it may have
    // left half-done concerns this connection only, and the connection is
    // cancelled before anyone else can use it again.
    if catch_unwind(AssertUnwindSafe(|| handler(&connection))).is_err() {
        connection.canceller().cancel();
        let mut stats = state.lock();
        stats.handler_panics = stats.handler_panics.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_and_defaults() {
        assert_eq!(ACCEPT_RETRY_DELAY, Duration::from_millis(100));
        assert_ne!(ACCEPTOR_THREAD_NAME, READER_THREAD_NAME);
        let stats = ServeStats::default();
        assert_eq!(
            (stats.accepted, stats.accept_errors, stats.spawn_failures, stats.handler_panics, stats.active),
            (0, 0, 0, 0, 0)
        );
        assert!(!stats.accepting);
        assert_eq!(stats.last_accept_error, None);
    }

    #[test]
    fn the_active_count_follows_the_guards() {
        let state = Arc::new(ServeState::default());
        let first = ActiveReader::enter(&state);
        let second = ActiveReader::enter(&state);
        assert_eq!(state.lock().active, 2);
        drop(first);
        assert_eq!(state.lock().active, 1);
        drop(second);
        assert_eq!(state.lock().active, 0);
    }
}
