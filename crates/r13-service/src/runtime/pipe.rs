//! The pipe server: connections, framing, outbound queues; and the
//! control pipe.
//!
//! # Descriptors
//!
//! | pipe | developer console | installed service |
//! |---|---|---|
//! | product (`--pipe`, default `\\.\pipe\radar13-dev-v1`; installed `\\.\pipe\radar13-v1`) | `PipePolicy::developer`: owner `BUILTIN\Administrators`, client access for the current user only | `PipePolicy::installed` (`r13_winsec::pipe::INSTALLED_SDDL`): owner `SYSTEM`, client access for SYSTEM and elevated Administrators |
//! | control (`<pipe>-control`) | the same developer descriptor | [`INSTALLED_CONTROL_SDDL`]: owner `SYSTEM`, access for `SYSTEM` and `BUILTIN\Administrators` only (an unelevated administrator's token holds that group deny-only, so it cannot open the pipe) |
//!
//! Every descriptor denies network logons, and the pipe itself rejects remote
//! clients. The descriptors decide who may create *further* instances of a
//! pipe this service created (`SYSTEM` and Administrators). They do not
//! reserve the *name*: a pipe name is free until someone creates its first
//! instance, and any process, of any user, can create a pipe under
//! `\\.\pipe\radar13-v1` or `\\.\pipe\radar13-v1-control` with a descriptor
//! of its own before the service does (it cannot give it owner `SYSTEM` or
//! `BUILTIN\Administrators` without those rights, so every RADAR-13 client,
//! which checks the owner, refuses to talk to it). What the service does then
//! is the next section.
//!
//! # When a name is taken
//!
//! The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`; a name
//! that already exists fails with `PipeNameTaken` (or access denied, when the
//! holder's descriptor does not admit the service).
//!
//! * Developer console: the start fails (exit code 1), so the developer sees
//!   the problem at once.
//! * Installed service: a pipe is **not** a precondition of the start. The
//!   journal, the core and every sensor start as usual; the failure is
//!   written to the service log with the holder as far as a client open of
//!   the name tells it ([`pipe_holder`]: owner SID of the pipe object, server
//!   PID, image; opened with identification-level impersonation only, so
//!   the holder can read the service's identity but not act as it; nothing
//!   is sent). A thread per missing pipe tries again after
//!   [`pipe_retry_delay`]: 1, 2, 4, 8, 16 s, then every [`PIPE_RETRY_MAX`] =
//!   30 s, until it succeeds or the service stops. Failures are logged at
//!   the 1st, 2nd, 4th, 8th, ... attempt ([`log_this_failure`]), so a name
//!   held for a day writes about a dozen lines, not thousands.
//!
//! What this does not do: it does not end the squatting (the service never
//! touches another process), and while the product pipe is held no window
//! host can connect: the user sees "service unavailable", not the cause. The
//! cause is in `%ProgramData%\RADAR-13\logs\service.log`. The journal holds
//! no record of it (its record vocabulary has no pipe state in this version).
//!
//! # One connection
//!
//! `r13_winsec::pipe::server::PipeServer` calls the handler on a reader
//! thread of its own per connection. The handler:
//!
//! 1. reads the client facts from the pipe (`PipeConnection::client`: the
//!    token captured by impersonation: SID, session, elevation, integrity,
//!    AppContainer). A client that cannot be identified is dropped; installed
//!    connections must additionally pass the elevation/AppContainer gate.
//! 2. gives the connection a new [`ClientId`] (a counter, never reused),
//!    registers an outbound queue and starts the connection's writer thread.
//!    In the installed service a connection whose token's logon session
//!    holds [`MAX_CONNECTIONS_PER_SESSION`] = 4 connections already is closed
//!    here instead, without a word (below);
//! 3. sends `ClientConnected { client, token }` to the coordinator;
//! 4. reads frames with `r13_policy::frame::read_frame` (length prefix,
//!    at most `MAX_FRAME_BYTES`) and forwards each body as
//!    `ClientMessage`; the blocking send applies back-pressure to this one
//!    client only;
//! 5. on end of stream, a read error or a frame the codec refuses (the
//!    stream cannot be resynchronised), closes the queue, waits for the
//!    writer, unregisters and sends `ClientGone`.
//!
//! # Outbound queue and writer
//!
//! The coordinator never writes to a pipe. [`PipeHub::send`] appends the
//! encoded frame to the client's queue and returns the queue length; the
//! coordinator reports it to the core (`ClientBacklog`), which disconnects a
//! client over 1 024 frames or 16 MiB. As a second bound the hub itself
//! refuses a frame when the queue holds [`HARD_MAX_FRAMES`] frames or
//! [`HARD_MAX_BYTES`] bytes and cancels the connection.
//!
//! The writer thread takes frames in order and writes each with
//! `PipeConnection::send` under [`SEND_TIMEOUT`] = 5 s; a client that does
//! not read within that time is cancelled by the pipe crate. A
//! `Disconnect` from the core lets the writer flush what is queued for at
//! most [`FLUSH_ON_CLOSE`] = 2 s (a slow client: not at all), then cancels
//! the connection, which ends the reader and frees the pipe instance.
//!
//! A product connection that has not had a `Hello` accepted 10 s after it
//! was registered is disconnected that way by the core (the core's `clients`
//! module, *Hello deadline*), so silent connections cannot hold the capped
//! instances.
//!
//! # Sessions share the instances
//!
//! The installed product pipe admits the interactive users of every
//! session, and its instances are capped ([`INSTALLED_PRODUCT_INSTANCES`] =
//! 64, the pipe crate's largest). A client that says `Hello` may stay, so
//! without a further rule one user's programs could hold every instance
//! and no other session's window host could connect. Hence step 2: at most
//! [`MAX_CONNECTIONS_PER_SESSION`] = 4 registered connections per logon
//! session of the client's token (the window host needs one; the rest is
//! room for `ctl` and a reconnect that overlaps its predecessor's close).
//! A refused connection is closed at once, which frees its instance; the
//! refusals are counted and logged at the 1st, 2nd, 4th, ... one. With the
//! listening instance, 15 sessions fit with their full share.
//!
//! What this does NOT prevent: a program of a session can still hold that
//! session's four, so the user's own window host can be shut out by
//! another program of the same session (which can end the host anyway);
//! and programs of more than 15 sessions together can still fill the pipe.
//! The developer console has no cap per session (its pipe admits only its
//! own user).
//!
//! # Control pipe
//!
//! `<pipe>-control`. A connection is served one request
//! ([`answer_control`]):
//!
//! 1. The client's token is checked first ([`control_refusal`] with the
//!    mode's [`ControlAccess`]). Developer console: the client must be the
//!    same user as the service (token SID), elevated and not in an
//!    AppContainer. Installed service: any elevated client the descriptor
//!    admitted (members of Administrators, `SYSTEM`) of any session, not in
//!    an AppContainer. A refused client is answered at once with the reason
//!    and **nothing is read**: it holds a pipe instance only for the time of
//!    the token check and one write, not for the read timeout, so clients
//!    that may not use the pipe cannot keep its instances busy.
//! 2. One request frame must arrive completely within
//!    [`CONTROL_READ_TIMEOUT`] = 5 s of the start of the read: an absolute
//!    deadline ([`deadline_left`]), not one per read call, so a client that
//!    sends one byte at a time gains nothing. None, or one that does not
//!    decode, is answered `bad_request` and the connection is closed. This
//!    is the control pipe's form of the 10 s hello deadline of the product
//!    pipe: its one request is its greeting, and 5 s is within 10 s
//!    (checked at compile time).
//!
//! What step 1 does not prevent: a client of the descriptor's allowed users
//! that passes the check can still connect and send nothing for 5 s. The
//! requests ([`ControlRequest`]):
//!
//! * `{"type":"shutdown"}` requests an orderly stop (`control.shutdown`):
//!   the protocol of the product pipe has no stop message. The installed
//!   service is normally stopped by the service control manager; this stop
//!   is journaled as `service.stop_requested` there too.
//! * `{"type":"wfp_purge"}` (installed service only; the developer console
//!   answers `dev_mode`): deletes every filtering-platform object of the
//!   installed key and withdraws enforcement until the next start (the `wfp`
//!   module, *`ctl wfp purge`*); the answer carries [`WfpPurgeReport`], or
//!   `wfp_purge_failed` with the WFP reason code in `detail`.
//! * `{"type":"scan_events","action":"status"|"enable"|"disable"}` reads or
//!   changes bit `0x20` of the engine's net-event keywords (the core's
//!   `settings` module). The handler registers the request in the
//!   [`ControlHub`] (at most [`MAX_CONTROL_WAITERS`] = 8 at once, refused
//!   with `busy` beyond), sends `Input::ScanEvents` with the actor taken from
//!   the client's token, and waits up to [`CONTROL_REPLY_TIMEOUT`] = 8 s for
//!   the core's `ReplyControl` (`timeout` otherwise; `service_stopping` when
//!   the service stops meanwhile).
//!
//! The answer is one frame [`ControlReply`]: `{"ok":true|false,"reason":...}`,
//! plus `"detail"` when a failure has more to say, `"scan_events": {...}`
//! ([`ScanEventsReport`]) for a scan-events request and `"wfp_purge": {...}`
//! for a successful purge.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r13_model::setting_value_hex;
use r13_policy::frame::read_frame;
use r13_winsec::TokenInfo;
use r13_winsec::pipe::PipePolicy;
use r13_winsec::pipe::serve::ServeHandle;
use r13_winsec::pipe::server::{PipeConnection, PipeServer};
use serde::{Deserialize, Serialize};

use super::console::{StopCause, request_stop};
use super::supervise::Board;
use super::wfp::{BlockRequests, WfpPurgeReport, purge_installed};
use crate::core::{
    ClientId, ControlId, HELLO_TIMEOUT_MS, Input, MAX_BACKLOG_BYTES, MAX_BACKLOG_FRAMES, PORT_SCAN_BIT,
    ScanEventsAction, ScanEventsOutcome, ScanEventsReply, SettingError, SettingRequest,
};

/// Descriptor of the installed service's control pipe (module
/// documentation, *Descriptors*):
///
/// ```text
/// O:SY              owner: LocalSystem
/// D:P               protected DACL, in this order:
///   (D;;GA;;;NU)    deny everything to network logons
///   (A;;GA;;;SY)    full access for LocalSystem
///   (A;;GA;;;BA)    full access for Administrators (elevated tokens only)
/// ```
///
/// Built with `PipePolicy::from_sddl`, which checks nothing itself; a unit
/// test pins the access list and that only SYSTEM and Administrators may
/// create instances.
pub const INSTALLED_CONTROL_SDDL: &str = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";

/// Deadline of one frame write.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// How long queued frames are flushed after `Disconnect`.
pub const FLUSH_ON_CLOSE: Duration = Duration::from_secs(2);
/// The hub's own bound on a queue, in frames (twice the core's limit).
pub const HARD_MAX_FRAMES: usize = 2 * MAX_BACKLOG_FRAMES as usize;
/// The hub's own bound on a queue, in bytes (twice the core's limit).
pub const HARD_MAX_BYTES: u64 = 2 * MAX_BACKLOG_BYTES;
/// Time a control client has to deliver its one request frame (an absolute
/// deadline, module documentation).
pub const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(5);
const _: () = assert!(CONTROL_READ_TIMEOUT.as_millis() <= HELLO_TIMEOUT_MS as u128);
/// Longest wait of a control connection for the core's answer (shorter than
/// `ctl`'s own 10 s reply timeout, so the client sees why).
pub const CONTROL_REPLY_TIMEOUT: Duration = Duration::from_secs(8);
/// Most control requests waiting for the core at once.
pub const MAX_CONTROL_WAITERS: usize = 8;
/// Longest wait of the writer for a frame before it looks at its state again.
const WRITER_WAIT: Duration = Duration::from_millis(500);

#[derive(Debug, Default)]
struct OutQueue {
    frames: VecDeque<Vec<u8>>,
    bytes: u64,
    /// No more frames are accepted; flush until the deadline, then cancel.
    closing: Option<Instant>,
}

impl OutQueue {
    /// Appends a frame within the hard bounds; `None` at a bound (nothing
    /// is appended).
    fn push(&mut self, frame: Vec<u8>) -> Option<(u32, u64)> {
        let length = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        if self.frames.len() >= HARD_MAX_FRAMES || self.bytes.saturating_add(length) > HARD_MAX_BYTES {
            return None;
        }
        self.bytes = self.bytes.saturating_add(length);
        self.frames.push_back(frame);
        Some((u32::try_from(self.frames.len()).unwrap_or(u32::MAX), self.bytes))
    }

    /// Takes the oldest frame.
    fn pop(&mut self) -> Option<Vec<u8>> {
        let frame = self.frames.pop_front()?;
        self.bytes = self.bytes.saturating_sub(u64::try_from(frame.len()).unwrap_or(u64::MAX));
        Some(frame)
    }
}

/// One registered connection.
#[derive(Debug)]
struct Slot {
    conn: Arc<PipeConnection>,
    /// Logon session of the client's token.
    session: u32,
    queue: Mutex<OutQueue>,
    ready: Condvar,
}

impl Slot {
    fn close(&self, flush: Duration) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.closing.is_none() {
            queue.closing = Some(Instant::now() + flush);
        }
        if flush.is_zero() {
            queue.frames.clear();
            queue.bytes = 0;
            self.conn.canceller().cancel();
        }
        self.ready.notify_all();
    }
}

/// What [`PipeHub::send`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Queued {
    /// Queued; the queue now holds this many frames and bytes.
    Queued {
        /// Frames queued.
        frames: u32,
        /// Bytes queued.
        bytes: u64,
    },
    /// The hub's hard bound was reached; the connection was cancelled.
    Overflow,
    /// No such client (gone, or closing).
    Unknown,
}

/// Most product connections the clients of one logon session may hold at
/// once in the installed service (module documentation, *Sessions share the
/// instances*): the window host needs one; the rest is room for `ctl` and
/// for a reconnect that overlaps the close of its predecessor.
pub const MAX_CONNECTIONS_PER_SESSION: usize = 4;
/// Instances of the installed product pipe: the listening one plus
/// [`MAX_CONNECTIONS_PER_SESSION`] for each of 15 sessions.
pub const INSTALLED_PRODUCT_INSTANCES: u32 = r13_winsec::pipe::LARGEST_MAX_INSTANCES;

/// The registered connections.
#[derive(Debug)]
pub struct PipeHub {
    slots: Mutex<BTreeMap<ClientId, Arc<Slot>>>,
    next: AtomicU64,
    /// Most connections per logon session.
    per_session: usize,
    /// Connections refused for that cap.
    refused: AtomicU64,
}

impl Default for PipeHub {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeHub {
    /// No connections; no cap per session (the developer console, whose
    /// pipe admits its own user only).
    pub fn new() -> Self {
        Self::with_session_cap(usize::MAX)
    }

    /// No connections; at most `per_session` per logon session.
    pub fn with_session_cap(per_session: usize) -> Self {
        Self { slots: Mutex::new(BTreeMap::new()), next: AtomicU64::new(1), per_session, refused: AtomicU64::new(0) }
    }

    /// Connections refused because their session held the cap already.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }

    fn slot(&self, client: ClientId) -> Option<Arc<Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner).get(&client).cloned()
    }

    /// Connections registered.
    pub fn len(&self) -> usize {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Whether no connection is registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Queues one encoded frame for a client.
    pub fn send(&self, client: ClientId, frame: Vec<u8>) -> Queued {
        let Some(slot) = self.slot(client) else { return Queued::Unknown };
        let mut queue = slot.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.closing.is_some() {
            return Queued::Unknown;
        }
        let Some((frames, bytes)) = queue.push(frame) else {
            drop(queue);
            slot.close(Duration::ZERO);
            return Queued::Overflow;
        };
        drop(queue);
        slot.ready.notify_all();
        Queued::Queued { frames, bytes }
    }

    /// Closes a client's connection: flushes for [`FLUSH_ON_CLOSE`], or not
    /// at all when `slow`.
    pub fn disconnect(&self, client: ClientId, slow: bool) {
        if let Some(slot) = self.slot(client) {
            slot.close(if slow { Duration::ZERO } else { FLUSH_ON_CLOSE });
        }
    }

    /// Closes every connection (service stop).
    pub fn close_all(&self) {
        let slots: Vec<Arc<Slot>> =
            self.slots.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        for slot in slots {
            slot.close(FLUSH_ON_CLOSE);
        }
    }

    /// Registers a connection of a client in `session`; `None` (and one more
    /// refusal) when that session holds the cap already.
    fn register(&self, conn: &Arc<PipeConnection>, session: u32) -> Option<(ClientId, Arc<Slot>)> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if !session_has_room(slots.values().map(|slot| slot.session), session, self.per_session) {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let id = ClientId(self.next.fetch_add(1, Ordering::SeqCst));
        let slot = Arc::new(Slot {
            conn: Arc::clone(conn),
            session,
            queue: Mutex::new(OutQueue::default()),
            ready: Condvar::new(),
        });
        slots.insert(id, Arc::clone(&slot));
        Some((id, slot))
    }

    fn unregister(&self, client: ClientId) {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner).remove(&client);
    }
}

/// Whether one more connection of `session` fits beside the connections of
/// the sessions `held` (module documentation, *Sessions share the
/// instances*). Pure.
pub fn session_has_room(held: impl Iterator<Item = u32>, session: u32, per_session: usize) -> bool {
    held.filter(|held| *held == session).count() < per_session
}

/// The writer thread of one connection (module documentation).
fn writer(slot: &Slot) {
    loop {
        let frame = {
            let mut queue = slot.queue.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(deadline) = queue.closing
                    && (queue.frames.is_empty() || Instant::now() >= deadline)
                {
                    drop(queue);
                    slot.conn.canceller().cancel();
                    return;
                }
                if let Some(frame) = queue.pop() {
                    break frame;
                }
                if slot.conn.is_cancelled() {
                    return;
                }
                queue = slot.ready.wait_timeout(queue, WRITER_WAIT).unwrap_or_else(PoisonError::into_inner).0;
            }
        };
        if slot.conn.send(&[&frame], SEND_TIMEOUT).is_err() {
            // The pipe crate cancelled the connection; the reader ends.
            return;
        }
    }
}

/// The handler of one product connection (module documentation).
fn serve_connection(conn: &Arc<PipeConnection>, hub: &PipeHub, tx: &SyncSender<Input>, access: ProductAccess) {
    let Ok(info) = conn.client() else { return };
    if product_refusal(&info.token, access).is_some() {
        return;
    }
    let Some((client, slot)) = hub.register(conn, info.token.session) else {
        let refused = hub.refused();
        if log_this_failure(u32::try_from(refused).unwrap_or(u32::MAX)) {
            diag!(
                "radar13-service: a product connection of session {} was refused: the session holds {} already \
                 ({refused} refused so far)",
                info.token.session,
                hub.per_session
            );
        }
        return;
    };
    let writer_slot = Arc::clone(&slot);
    let writer_thread: JoinHandle<()> =
        match std::thread::Builder::new().name("r13-pipe-writer".into()).spawn(move || writer(&writer_slot)) {
            Ok(handle) => handle,
            Err(_) => {
                hub.unregister(client);
                return;
            }
        };
    if tx.send(Input::ClientConnected { client, token: info.token }).is_ok() {
        let mut reader: &PipeConnection = conn;
        while let Ok(Some(body)) = read_frame(&mut reader) {
            if tx.send(Input::ClientMessage { client, body }).is_err() {
                break;
            }
        }
    }
    slot.close(Duration::ZERO);
    let _ = writer_thread.join();
    hub.unregister(client);
    let _ = tx.send(Input::ClientGone { client });
}

/// Admission before a product connection is registered or any frame is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductAccess {
    /// The developer descriptor names its user; core policy controls commands.
    Developer,
    /// Installed descriptor admits SYSTEM and elevated Administrators only.
    Administrators,
}

/// A token gate in addition to the installed pipe's DACL.
pub fn product_refusal(client: &TokenInfo, access: ProductAccess) -> Option<&'static str> {
    match access {
        ProductAccess::Developer => None,
        ProductAccess::Administrators => control_refusal(client, &ControlAccess::Administrators),
    }
}

/// The descriptors of the two pipes (module documentation, *Descriptors*).
#[derive(Clone, Debug)]
pub struct PipePolicies {
    /// The product pipe's.
    pub product: PipePolicy,
    /// The control pipe's.
    pub control: PipePolicy,
}

impl PipePolicies {
    /// The developer console's: both pipes for the current user.
    ///
    /// # Errors
    ///
    /// The current user's SID cannot be read.
    pub fn developer() -> Result<Self, String> {
        let policy = PipePolicy::developer_for_current_user().map_err(|error| format!("pipe policy: {error}"))?;
        Ok(Self { product: policy.clone(), control: policy })
    }

    /// The installed service's: `INSTALLED_SDDL` with
    /// [`INSTALLED_PRODUCT_INSTANCES`] instances, and
    /// [`INSTALLED_CONTROL_SDDL`] with the default cap.
    pub fn installed() -> Self {
        let product = PipePolicy::installed();
        // The constant is within the accepted range (a unit test checks it); the default cap is the fallback.
        let product = product.clone().with_max_instances(INSTALLED_PRODUCT_INSTANCES).unwrap_or(product);
        Self { product, control: PipePolicy::from_sddl(INSTALLED_CONTROL_SDDL) }
    }
}

/// First wait before the installed service tries again to create a pipe
/// (module documentation, *When a name is taken*).
pub const PIPE_RETRY_FIRST: Duration = Duration::from_secs(1);
/// Longest wait between two attempts to create a pipe: long enough that a
/// held name costs nothing measurable, short enough that the product works
/// within half a minute of the holder letting go.
pub const PIPE_RETRY_MAX: Duration = Duration::from_secs(30);
/// Slice in which a waiting retry thread looks at the stop flag, so a stop
/// waits for it at most this long.
pub const PIPE_RETRY_SLICE: Duration = Duration::from_millis(100);

/// The wait after the `failures`-th failed attempt: [`PIPE_RETRY_FIRST`]
/// doubled per failure (1, 2, 4, 8, 16 s), at most [`PIPE_RETRY_MAX`].
pub fn pipe_retry_delay(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(5);
    PIPE_RETRY_FIRST.saturating_mul(1 << doublings).min(PIPE_RETRY_MAX)
}

/// Whether the `failures`-th failure is written to the service log: the
/// 1st, 2nd, 4th, 8th, ... (powers of two).
pub fn log_this_failure(failures: u32) -> bool {
    failures.is_power_of_two()
}

/// Tries `attempt` until it succeeds. `failures_before` failures happened
/// already (the first attempt of the start); before every attempt after a
/// failure, `wait(pipe_retry_delay(failures))` runs and a `false` from it (a
/// stop) ends the loop with `None`. Every failure is passed to `failed` with
/// its number.
pub fn retry_with_backoff<T>(
    failures_before: u32,
    mut attempt: impl FnMut() -> Result<T, String>,
    mut failed: impl FnMut(u32, &str),
    mut wait: impl FnMut(Duration) -> bool,
) -> Option<T> {
    let mut failures = failures_before;
    loop {
        if failures > 0 && !wait(pipe_retry_delay(failures)) {
            return None;
        }
        match attempt() {
            Ok(value) => return Some(value),
            Err(error) => {
                failures = failures.saturating_add(1);
                failed(failures, &error);
            }
        }
    }
}

/// What a client open of the pipe `name` tells about whoever holds it, for
/// the service log: owner SID of the pipe object, server PID and image, or
/// why that could not be read. Opens the pipe once with identification-level
/// impersonation (the holder can read this process's identity, not act as
/// it), sends nothing and closes it.
pub fn pipe_holder(name: &str) -> String {
    match r13_winsec::pipe::client::PipeClient::connect(name, Duration::ZERO) {
        Err(error) => format!("unknown ({error})"),
        Ok(client) => match client.server() {
            Ok(info) => format!(
                "owner {}, process {}, image {}",
                info.owner_sid,
                info.process.pid,
                info.image.as_deref().unwrap_or("unknown")
            ),
            Err(error) => format!("unknown ({error})"),
        },
    }
}

/// Starts a thread that creates a pipe the installed service could not
/// create at start (module documentation, *When a name is taken*): calls
/// `start` after the backoff until it succeeds, then puts the handle into
/// `served`; ends without one when `stop` is set.
///
/// # Errors
///
/// The thread cannot be spawned.
pub fn spawn_pipe_retry(
    name: String,
    stop: Arc<std::sync::atomic::AtomicBool>,
    served: Arc<Mutex<Vec<ServeHandle>>>,
    mut start: impl FnMut() -> Result<ServeHandle, String> + Send + 'static,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name("r13-pipe-retry".into()).spawn(move || {
        let wait = |delay: Duration| {
            let until = Instant::now() + delay;
            loop {
                if stop.load(Ordering::SeqCst) {
                    return false;
                }
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return true;
                }
                std::thread::sleep(left.min(PIPE_RETRY_SLICE));
            }
        };
        let failed = |failures: u32, error: &str| {
            if log_this_failure(failures) {
                diag!(
                    "radar13-service: pipe {name} still cannot be created (attempt {failures}): {error}; held by {}",
                    pipe_holder(&name)
                );
            }
        };
        if let Some(handle) = retry_with_backoff(1, &mut start, failed, wait) {
            diag!("radar13-service: pipe {name} is served now");
            super::emit("pipe_served", serde_json::json!({ "pipe": name }));
            served.lock().unwrap_or_else(PoisonError::into_inner).push(handle);
        }
    })
}

/// Starts serving the product pipe with `policy`.
pub fn start_product_pipe(
    name: &str,
    policy: &PipePolicy,
    hub: Arc<PipeHub>,
    tx: SyncSender<Input>,
    access: ProductAccess,
) -> Result<ServeHandle, String> {
    let server = Arc::new(PipeServer::create(name, policy).map_err(|error| format!("pipe {name}: {error}"))?);
    server.serve(move |conn| serve_connection(conn, &hub, &tx, access)).map_err(|error| format!("pipe {name}: {error}"))
}

/// A request on the control pipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlRequest {
    /// Stop the service in order.
    Shutdown,
    /// Read or change bit `0x20` of the engine's net-event keywords.
    ScanEvents {
        /// What to do.
        action: ScanEventsAction,
    },
    /// Delete every filtering-platform object of the installed set and
    /// withdraw enforcement until the next start (installed service only).
    WfpPurge,
}

/// The answer on the control pipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlReply {
    /// Whether the request was accepted (for `scan_events` and `wfp_purge`:
    /// whether it succeeded).
    pub ok: bool,
    /// Why not, when refused or failed.
    pub reason: Option<String>,
    /// More about a failure (a WFP reason code; never a path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The answer to a `scan_events` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_events: Option<ScanEventsReport>,
    /// The answer to a successful `wfp_purge` request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wfp_purge: Option<WfpPurgeReport>,
}

impl ControlReply {
    /// Accepted, nothing more to say.
    pub fn accepted() -> Self {
        Self { ok: true, reason: None, detail: None, scan_events: None, wfp_purge: None }
    }

    /// A refusal with a reason code.
    pub fn refused(reason: &str) -> Self {
        Self { ok: false, reason: Some(reason.to_string()), detail: None, scan_events: None, wfp_purge: None }
    }
}

/// The JSON form of the core's [`ScanEventsReply`]: values as `0x` and
/// eight hex digits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanEventsReport {
    /// `status`, `enable` or `disable`.
    pub action: Option<ScanEventsAction>,
    /// The outcome when the request succeeded.
    pub outcome: Option<ScanEventsOutcome>,
    /// The error code when it did not.
    pub error: Option<String>,
    /// More about the error (a WFP reason code, the values of a mismatch, a
    /// file problem; never a path).
    pub detail: Option<String>,
    /// The newest keywords known.
    pub keywords: Option<String>,
    /// Whether bit `0x20` is set in them.
    pub port_scan_bit: Option<bool>,
    /// The saved original after the request.
    pub saved_original: Option<String>,
    /// Why the saved file could not be used.
    pub saved_problem: Option<String>,
    /// The value before a change this request made.
    pub before: Option<String>,
    /// The value after it.
    pub after: Option<String>,
    /// Sequence number of the `SystemSettingChanged` record.
    pub journal_seq: Option<u64>,
    /// State of the source `wfp_inbound`.
    pub wfp_inbound_state: Option<String>,
    /// Its reason code.
    pub wfp_inbound_reason: Option<String>,
}

impl ScanEventsReport {
    /// The report of `reply`.
    pub fn of(reply: &ScanEventsReply) -> Self {
        let (outcome, error, detail) = match &reply.result {
            Ok(outcome) => (Some(*outcome), None, None),
            Err(error) => {
                let detail = match error {
                    SettingError::ReadFailed { code } | SettingError::WriteFailed { code } => Some(code.clone()),
                    SettingError::SavedUnreadable { detail }
                    | SettingError::SaveFailed { detail }
                    | SettingError::RemoveFailed { detail } => Some(detail.clone()),
                    SettingError::ReadBackMismatch { expected, found } => Some(format!(
                        "written {} but read back {}",
                        setting_value_hex(*expected),
                        setting_value_hex(*found)
                    )),
                    SettingError::ReadBackFailed { written, code } => Some(format!(
                        "the engine accepted {} but reading it back failed ({code}); it is journaled when a \
                         later read confirms it",
                        setting_value_hex(*written)
                    )),
                    SettingError::NoSavedOriginal | SettingError::NotSetByRadar13 | SettingError::NotJournaled => None,
                };
                (None, Some(error.code().to_string()), detail)
            }
        };
        let state = reply.wfp_inbound.as_ref().and_then(|health| {
            serde_json::to_value(health.state).ok().and_then(|value| value.as_str().map(str::to_string))
        });
        Self {
            action: Some(reply.action),
            outcome,
            error,
            detail,
            keywords: reply.keywords.map(setting_value_hex),
            port_scan_bit: reply.keywords.map(|keywords| keywords & PORT_SCAN_BIT != 0),
            saved_original: reply.saved_original.map(setting_value_hex),
            saved_problem: reply.saved_problem.clone(),
            before: reply.change.map(|(before, _)| setting_value_hex(before)),
            after: reply.change.map(|(_, after)| setting_value_hex(after)),
            journal_seq: reply.journal_seq,
            wfp_inbound_state: state,
            wfp_inbound_reason: reply.wfp_inbound.as_ref().map(|health| health.reason.clone()),
        }
    }

    /// The control reply carrying this report.
    pub fn into_reply(self) -> ControlReply {
        ControlReply {
            ok: self.error.is_none(),
            reason: self.error.clone(),
            detail: None,
            scan_events: Some(self),
            wfp_purge: None,
        }
    }
}

/// Control requests waiting for the core's answer (module documentation).
#[derive(Debug)]
pub struct ControlHub {
    waiters: Mutex<BTreeMap<ControlId, SyncSender<ScanEventsReply>>>,
    next: AtomicU64,
}

impl Default for ControlHub {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlHub {
    /// Nothing waiting.
    pub fn new() -> Self {
        Self { waiters: Mutex::new(BTreeMap::new()), next: AtomicU64::new(1) }
    }

    /// Registers a new request; `None` when [`MAX_CONTROL_WAITERS`] wait already.
    pub fn register(&self) -> Option<(ControlId, Receiver<ScanEventsReply>)> {
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        if waiters.len() >= MAX_CONTROL_WAITERS {
            return None;
        }
        let id = ControlId(self.next.fetch_add(1, Ordering::SeqCst));
        let (tx, rx) = sync_channel(1);
        waiters.insert(id, tx);
        Some((id, rx))
    }

    /// Forgets a request.
    pub fn unregister(&self, id: ControlId) {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
    }

    /// Hands the core's answer to the waiting connection; `false` when it
    /// no longer waits.
    pub fn deliver(&self, id: ControlId, reply: ScanEventsReply) -> bool {
        let waiter = self.waiters.lock().unwrap_or_else(PoisonError::into_inner).remove(&id);
        waiter.is_some_and(|tx| tx.try_send(reply).is_ok())
    }

    /// Releases every waiting connection (service stop): they answer
    /// `service_stopping`.
    pub fn close_all(&self) {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// Requests waiting.
    pub fn len(&self) -> usize {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    /// Whether none is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Serves one `scan_events` request (module documentation).
fn serve_scan_events(
    action: ScanEventsAction,
    token: &r13_winsec::TokenInfo,
    tx: &SyncSender<Input>,
    hub: &ControlHub,
) -> ControlReply {
    let Some((control, rx)) = hub.register() else { return ControlReply::refused("busy") };
    let request = SettingRequest { control, actor: token.to_actor(), action };
    let reply = if tx.send(Input::ScanEvents { request }).is_err() {
        ControlReply::refused("service_stopping")
    } else {
        match rx.recv_timeout(CONTROL_REPLY_TIMEOUT) {
            Ok(reply) => ScanEventsReport::of(&reply).into_reply(),
            Err(RecvTimeoutError::Timeout) => ControlReply::refused("timeout"),
            Err(RecvTimeoutError::Disconnected) => ControlReply::refused("service_stopping"),
        }
    };
    hub.unregister(control);
    reply
}

/// Who may use the control pipe (module documentation, *Control pipe*,
/// step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAccess {
    /// Developer console: the user the service runs as, elevated.
    SameUser {
        /// SID of that user.
        service_user_sid: String,
    },
    /// Installed service: any elevated client of any session (the
    /// descriptor admits only `SYSTEM` and Administrators).
    Administrators,
}

/// Why a control client is refused, from its token (`None`: admitted).
/// Codes: `app_container`, `other_user` (developer console only),
/// `not_elevated`. A `SYSTEM` client counts as elevated. Pure.
pub fn control_refusal(client: &TokenInfo, access: &ControlAccess) -> Option<&'static str> {
    let elevated = client.elevated || client.is_system;
    if client.is_app_container {
        return Some("app_container");
    }
    if let ControlAccess::SameUser { service_user_sid } = access
        && client.user_sid != *service_user_sid
    {
        return Some("other_user");
    }
    if elevated { None } else { Some("not_elevated") }
}

/// Time left before `deadline` at `now`; `None` once it has passed. Pure.
pub fn deadline_left(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline.checked_duration_since(now).filter(|left| !left.is_zero())
}

/// A reader of one connection under one absolute deadline: every read is
/// limited to the time left, and a read after the deadline fails with
/// `TimedOut` without touching the pipe.
struct DeadlineReader<'a> {
    conn: &'a PipeConnection,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let Some(left) = deadline_left(self.deadline, Instant::now()) else {
            return Err(std::io::ErrorKind::TimedOut.into());
        };
        self.conn.set_read_timeout(Some(left));
        let mut conn = self.conn;
        conn.read(buffer)
    }
}

/// What `wfp_purge` acts on in the installed service.
#[derive(Clone, Debug)]
pub struct WfpControl {
    /// The block requests and their gate.
    pub requests: Arc<BlockRequests>,
    /// The sensor board.
    pub board: Arc<Board>,
}

/// What the control pipe's handlers share.
#[derive(Clone, Debug)]
pub struct ControlContext {
    /// Who may use the pipe.
    pub access: ControlAccess,
    /// The coordinator's input channel.
    pub tx: SyncSender<Input>,
    /// Requests waiting for the core.
    pub hub: Arc<ControlHub>,
    /// `Some` in the installed service; `None` in the developer console,
    /// where `wfp_purge` is answered `dev_mode`.
    pub wfp: Option<WfpControl>,
}

/// Serves one `wfp_purge` request (module documentation).
fn serve_wfp_purge(context: &ControlContext) -> ControlReply {
    let Some(wfp) = context.wfp.as_ref() else { return ControlReply::refused("dev_mode") };
    match purge_installed(&wfp.requests, &wfp.board, &context.tx) {
        Ok(report) => ControlReply { wfp_purge: Some(report), ..ControlReply::accepted() },
        Err((code, text)) => {
            diag!("radar13-service: ctl wfp purge failed: {text}");
            ControlReply { detail: Some(code), ..ControlReply::refused("wfp_purge_failed") }
        }
    }
}

/// One control connection, in the order of the module documentation:
/// `refusal` (from the client's token) answers without calling `read`;
/// otherwise `read` gives the request (`None`: `bad_request`) and `serve`
/// answers it.
pub fn answer_control(
    refusal: Option<&'static str>,
    read: impl FnOnce() -> Option<ControlRequest>,
    serve: impl FnOnce(ControlRequest) -> ControlReply,
) -> ControlReply {
    if let Some(refusal) = refusal {
        return ControlReply::refused(refusal);
    }
    match read() {
        Some(request) => serve(request),
        None => ControlReply::refused("bad_request"),
    }
}

fn serve_control(conn: &Arc<PipeConnection>, context: &ControlContext) {
    let Ok(info) = conn.client() else { return };
    let refusal = control_refusal(&info.token, &context.access);
    let read = || {
        let mut reader = DeadlineReader { conn, deadline: Instant::now() + CONTROL_READ_TIMEOUT };
        match read_frame(&mut reader) {
            Ok(Some(body)) => r13_policy::frame::decode::<ControlRequest>(&body).ok(),
            _ => None,
        }
    };
    let reply = answer_control(refusal, read, |request| match request {
        ControlRequest::Shutdown => {
            request_stop(StopCause::ControlPipe);
            ControlReply::accepted()
        }
        ControlRequest::ScanEvents { action } => serve_scan_events(action, &info.token, &context.tx, &context.hub),
        ControlRequest::WfpPurge => serve_wfp_purge(context),
    });
    if let Ok(frame) = r13_policy::frame::encode(&reply) {
        let _ = conn.send(&[&frame], SEND_TIMEOUT);
    }
}

/// Starts serving the control pipe with `policy`.
pub fn start_control_pipe(name: &str, policy: &PipePolicy, context: ControlContext) -> Result<ServeHandle, String> {
    let server = Arc::new(PipeServer::create(name, policy).map_err(|error| format!("pipe {name}: {error}"))?);
    server.serve(move |conn| serve_control(conn, &context)).map_err(|error| format!("pipe {name}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(user: &str, elevated: bool, app_container: bool) -> TokenInfo {
        TokenInfo {
            user_sid: user.into(),
            logon_sid: None,
            session: 1,
            elevated,
            integrity_rid: 0x3000,
            is_system: false,
            is_app_container: app_container,
        }
    }

    #[test]
    fn a_taken_pipe_name_is_tried_again_with_a_doubling_wait_up_to_thirty_seconds() {
        let waits: Vec<u64> = (1..=8).map(|failures| pipe_retry_delay(failures).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(pipe_retry_delay(u32::MAX), PIPE_RETRY_MAX);
        let logged: Vec<u32> = (1..=20).filter(|failures| log_this_failure(*failures)).collect();
        assert_eq!(logged, [1, 2, 4, 8, 16]);
    }

    #[test]
    fn the_retry_waits_before_every_attempt_after_a_failure_and_ends_at_success_or_stop() {
        // The start failed once; the name is free at the third retry.
        let mut attempts = 0;
        let mut waited = Vec::new();
        let mut failures = Vec::new();
        let got = retry_with_backoff(
            1,
            || {
                attempts += 1;
                if attempts < 3 { Err(format!("taken {attempts}")) } else { Ok("served") }
            },
            |n, error| failures.push((n, error.to_string())),
            |delay| {
                waited.push(delay.as_secs());
                true
            },
        );
        assert_eq!(got, Some("served"));
        assert_eq!(waited, [1, 2, 4]);
        assert_eq!(failures, [(2, "taken 1".to_string()), (3, "taken 2".to_string())]);

        // A stop during the second wait ends the loop without another attempt.
        let attempts = std::cell::Cell::new(0);
        let mut waits = 0;
        let got: Option<()> = retry_with_backoff(
            1,
            || {
                attempts.set(attempts.get() + 1);
                Err("taken".into())
            },
            |_, _| {},
            |_| {
                waits += 1;
                waits < 2
            },
        );
        assert_eq!((got, attempts.get(), waits), (None, 1, 2));
    }

    #[test]
    fn a_refused_client_is_answered_without_reading_its_request() {
        let ok = ControlReply::accepted();
        let refused = answer_control(Some("not_elevated"), || panic!("nothing is read"), |_| panic!("not served"));
        assert_eq!((refused.ok, refused.reason.as_deref()), (false, Some("not_elevated")));
        let bad = answer_control(None, || None, |_| panic!("not served"));
        assert_eq!(bad.reason.as_deref(), Some("bad_request"));
        let served = answer_control(
            None,
            || Some(ControlRequest::Shutdown),
            |request| {
                assert!(matches!(request, ControlRequest::Shutdown));
                ok.clone()
            },
        );
        assert!(served.ok);
    }

    #[test]
    fn only_the_same_elevated_user_may_stop_the_developer_console() {
        let me = "S-1-5-21-1-2-3-1001";
        let access = ControlAccess::SameUser { service_user_sid: me.into() };
        assert_eq!(control_refusal(&token(me, true, false), &access), None);
        assert_eq!(control_refusal(&token(me, false, false), &access), Some("not_elevated"));
        assert_eq!(control_refusal(&token("S-1-5-21-1-2-3-1002", true, false), &access), Some("other_user"));
        assert_eq!(control_refusal(&token(me, true, true), &access), Some("app_container"));
    }

    #[test]
    fn the_installed_control_pipe_admits_elevated_clients_of_any_user_and_session() {
        let access = ControlAccess::Administrators;
        let mut other_session = token("S-1-5-21-1-2-3-1002", true, false);
        other_session.session = 3;
        assert_eq!(control_refusal(&other_session, &access), None, "another administrator, another session");
        assert_eq!(control_refusal(&token("S-1-5-21-1-2-3-1001", false, false), &access), Some("not_elevated"));
        assert_eq!(control_refusal(&token("S-1-5-21-1-2-3-1001", true, true), &access), Some("app_container"));
        let mut system = token("S-1-5-18", false, false);
        system.is_system = true;
        assert_eq!(control_refusal(&system, &access), None, "SYSTEM counts as elevated");
    }

    #[test]
    fn the_installed_control_descriptor_admits_only_system_and_administrators() {
        assert!(INSTALLED_CONTROL_SDDL.starts_with("O:SYD:P(D;;GA;;;NU)"), "owner SYSTEM, network denied first");
        let policy = PipePolicies::installed();
        assert_eq!(policy.control.sddl(), INSTALLED_CONTROL_SDDL);
        assert_eq!(policy.product.sddl(), r13_winsec::pipe::INSTALLED_SDDL);
        let creators = policy.control.instance_creators().expect("parses");
        assert_eq!(creators, vec!["S-1-5-18".to_string(), "S-1-5-32-544".to_string()]);
        // No access entry for interactive users (IU) or anyone else.
        assert!(!INSTALLED_CONTROL_SDDL.contains(";;;IU") && !INSTALLED_CONTROL_SDDL.contains(";;;WD"));
        assert_eq!(INSTALLED_CONTROL_SDDL.matches("(A;").count(), 2);
        assert_eq!(policy.product.sddl(), INSTALLED_CONTROL_SDDL);
    }

    #[test]
    fn installed_product_rechecks_the_token_before_registration() {
        let sid = "S-1-5-21-1-2-3-1001";
        for (elevated, sandboxed, expected) in [
            (true, false, None),
            (false, false, Some("not_elevated")),
            (true, true, Some("app_container")),
            (false, true, Some("app_container")),
        ] {
            let client = token(sid, elevated, sandboxed);
            assert_eq!(product_refusal(&client, ProductAccess::Administrators), expected);
            assert_eq!(product_refusal(&client, ProductAccess::Developer), None);
        }
        let mut system = token("S-1-5-18", false, false);
        system.is_system = true;
        assert_eq!(product_refusal(&system, ProductAccess::Administrators), None);
    }

    #[test]
    fn the_control_read_deadline_is_absolute() {
        let start = Instant::now();
        let deadline = start + CONTROL_READ_TIMEOUT;
        assert_eq!(deadline_left(deadline, start), Some(CONTROL_READ_TIMEOUT));
        assert_eq!(deadline_left(deadline, start + Duration::from_secs(4)), Some(Duration::from_secs(1)));
        assert_eq!(deadline_left(deadline, deadline), None, "at the deadline nothing is left");
        assert_eq!(deadline_left(deadline, deadline + Duration::from_millis(1)), None);
        assert!(CONTROL_READ_TIMEOUT.as_millis() <= u128::from(HELLO_TIMEOUT_MS));
    }

    #[test]
    fn control_requests_have_a_fixed_json_shape() {
        let frame = r13_policy::frame::encode(&ControlRequest::Shutdown).expect("encodes");
        let body = frame.get(r13_policy::frame::LENGTH_PREFIX_BYTES..).expect("prefix");
        assert_eq!(body, br#"{"type":"shutdown"}"#);
        assert!(r13_policy::frame::decode::<ControlRequest>(br#"{"type":"reboot"}"#).is_err());
        let frame = r13_policy::frame::encode(&ControlRequest::ScanEvents { action: ScanEventsAction::Enable })
            .expect("encodes");
        let body = frame.get(r13_policy::frame::LENGTH_PREFIX_BYTES..).expect("prefix");
        assert_eq!(body, br#"{"type":"scan_events","action":"enable"}"#);
        assert!(r13_policy::frame::decode::<ControlRequest>(br#"{"type":"scan_events","action":"toggle"}"#).is_err());
        let frame = r13_policy::frame::encode(&ControlRequest::WfpPurge).expect("encodes");
        let body = frame.get(r13_policy::frame::LENGTH_PREFIX_BYTES..).expect("prefix");
        assert_eq!(body, br#"{"type":"wfp_purge"}"#);
        let shutdown = ControlReply::accepted();
        assert_eq!(serde_json::to_string(&shutdown).expect("json"), r#"{"ok":true,"reason":null}"#);
        let failed =
            ControlReply { detail: Some("wfp.access_denied".into()), ..ControlReply::refused("wfp_purge_failed") };
        assert_eq!(
            serde_json::to_string(&failed).expect("json"),
            r#"{"ok":false,"reason":"wfp_purge_failed","detail":"wfp.access_denied"}"#
        );
        let purged = ControlReply {
            wfp_purge: Some(WfpPurgeReport {
                filters_deleted: 4,
                filters_vanished: 0,
                sublayer: "deleted".into(),
                provider: "deleted".into(),
                foreign_filters_in_sublayer: 0,
                nothing_left: true,
                enforcement_withdrawn: true,
            }),
            ..ControlReply::accepted()
        };
        let json = serde_json::to_string(&purged).expect("json");
        assert!(json.starts_with(r#"{"ok":true,"reason":null,"wfp_purge":{"filters_deleted":4,"#), "{json}");
        let back: ControlReply = serde_json::from_str(&json).expect("decodes");
        assert_eq!(back, purged);
    }

    #[test]
    fn the_developer_console_answers_a_purge_with_dev_mode() {
        let (tx, _rx) = sync_channel(1);
        let context = ControlContext {
            access: ControlAccess::SameUser { service_user_sid: "S-1-5-21-1-2-3-1001".into() },
            tx,
            hub: Arc::new(ControlHub::new()),
            wfp: None,
        };
        assert_eq!(serve_wfp_purge(&context), ControlReply::refused("dev_mode"));
    }

    fn reply(result: Result<ScanEventsOutcome, SettingError>) -> ScanEventsReply {
        ScanEventsReply {
            action: ScanEventsAction::Enable,
            result,
            keywords: Some(0x22),
            saved_original: Some(0x02),
            saved_problem: None,
            change: Some((0x02, 0x22)),
            journal_seq: Some(41),
            wfp_inbound: Some(r13_model::SourceHealth {
                source: r13_model::SourceId::WfpInbound,
                state: r13_model::SourceState::Working,
                since_utc_ms: 0,
                last_event_utc_ms: None,
                last_selftest_utc_ms: None,
                lost_events: 0,
                reason: "ok".into(),
            }),
        }
    }

    #[test]
    fn scan_event_replies_carry_hex_values_and_typed_errors() {
        let report = ScanEventsReport::of(&reply(Ok(ScanEventsOutcome::Enabled)));
        assert_eq!(report.keywords.as_deref(), Some("0x00000022"));
        assert_eq!(report.port_scan_bit, Some(true));
        assert_eq!((report.before.as_deref(), report.after.as_deref()), (Some("0x00000002"), Some("0x00000022")));
        assert_eq!(report.saved_original.as_deref(), Some("0x00000002"));
        assert_eq!(report.wfp_inbound_state.as_deref(), Some("working"));
        let control = report.into_reply();
        assert!(control.ok && control.reason.is_none());

        let mismatch = ScanEventsReport::of(&reply(Err(SettingError::ReadBackMismatch { expected: 0x20, found: 0 })));
        assert_eq!(mismatch.error.as_deref(), Some("read_back_mismatch"));
        assert_eq!(mismatch.detail.as_deref(), Some("written 0x00000020 but read back 0x00000000"));
        let control = mismatch.into_reply();
        assert!(!control.ok);
        assert_eq!(control.reason.as_deref(), Some("read_back_mismatch"));
        let json = serde_json::to_string(&control).expect("json");
        let back: ControlReply = serde_json::from_str(&json).expect("decodes");
        assert_eq!(back, control);
    }

    #[test]
    fn the_control_hub_is_bounded_and_delivers_once() {
        let hub = ControlHub::new();
        let mut held = Vec::new();
        for _ in 0..MAX_CONTROL_WAITERS {
            held.push(hub.register().expect("room"));
        }
        assert!(hub.register().is_none(), "at the cap");
        let (id, rx) = held.remove(0);
        assert!(hub.deliver(id, reply(Ok(ScanEventsOutcome::Status))));
        assert!(rx.try_recv().is_ok());
        assert!(!hub.deliver(id, reply(Ok(ScanEventsOutcome::Status))), "delivered once");
        hub.close_all();
        assert!(hub.is_empty());
        let (_, rx) = held.remove(0);
        assert!(matches!(rx.recv_timeout(Duration::from_millis(10)), Err(RecvTimeoutError::Disconnected)));
    }

    #[test]
    fn the_outbound_queue_refuses_frames_at_its_hard_bounds() {
        let mut queue = OutQueue::default();
        for n in 1..=HARD_MAX_FRAMES {
            assert_eq!(queue.push(vec![0; 2]).map(|(frames, _)| frames as usize), Some(n));
        }
        assert_eq!(queue.push(vec![0; 2]), None, "frame cap");
        assert_eq!(queue.frames.len(), HARD_MAX_FRAMES);
        assert_eq!(queue.pop().map(|f| f.len()), Some(2));
        assert_eq!(queue.bytes, 2 * (HARD_MAX_FRAMES as u64 - 1));

        let mut queue = OutQueue::default();
        let big = usize::try_from(HARD_MAX_BYTES / 2).expect("fits");
        assert!(queue.push(vec![0; big]).is_some());
        assert!(queue.push(vec![0; big]).is_some(), "exactly at the byte cap");
        assert_eq!(queue.push(vec![0; 1]), None, "byte cap");
        assert_eq!(queue.bytes, HARD_MAX_BYTES);
    }

    #[test]
    fn an_unknown_client_is_reported_not_queued() {
        let hub = PipeHub::new();
        assert_eq!(hub.send(ClientId(1), vec![0; 4]), Queued::Unknown);
        assert!(hub.is_empty());
    }

    /// One session's clients cannot take every instance of the installed
    /// product pipe: beyond the cap a connection of that session is refused,
    /// while other sessions still have room.
    #[test]
    fn a_session_holds_at_most_its_share_of_the_instances() {
        let cap = MAX_CONNECTIONS_PER_SESSION;
        let full = vec![1u32; cap];
        assert!(session_has_room(full[..cap - 1].iter().copied(), 1, cap));
        assert!(!session_has_room(full.iter().copied(), 1, cap), "the session's own connection beyond the cap");
        assert!(session_has_room(full.iter().copied(), 2, cap), "another session is not affected");
        assert!(session_has_room(std::iter::empty(), 0, cap));
        assert!(session_has_room(vec![1; 1_000].into_iter(), 1, usize::MAX), "the developer console has no cap");
        let sessions = (INSTALLED_PRODUCT_INSTANCES as usize - 1) / cap;
        assert!(sessions >= 15, "{sessions} sessions fit with their full share");
        let policy = PipePolicies::installed();
        assert_eq!(policy.product.max_instances(), INSTALLED_PRODUCT_INSTANCES, "the constant is accepted");
        assert_eq!(policy.control.max_instances(), r13_winsec::pipe::DEFAULT_MAX_INSTANCES);
        let hub = PipeHub::with_session_cap(cap);
        assert_eq!((hub.refused(), hub.per_session), (0, cap));
    }
}
