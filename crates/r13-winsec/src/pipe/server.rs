//! The server end of the control pipe.
//!
//! # Creating the server ([`PipeServer::create`])
//!
//! 1. The name is validated ([`super::validate_pipe_name`]) and the policy's
//!    SDDL is turned into a security descriptor.
//! 2. The first instance is created with
//!    `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE`,
//!    `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS`,
//!    the policy's instance cap, 64 KiB buffers, and that descriptor.
//!    `FILE_FLAG_FIRST_PIPE_INSTANCE` makes the call fail with
//!    `ERROR_ACCESS_DENIED` when a pipe of that name already exists, whoever
//!    owns it: this is the anti-squatting check, reported as
//!    [`WinError::PipeNameTaken`].
//!
//! # The name is never released
//!
//! A pipe name exists as long as at least one instance of it is open. If the
//! server ever let the last instance go, anybody could create the name anew
//! with a descriptor of their choosing. The server therefore keeps **one
//! unconnected (listening) instance open at all times**:
//!
//! * [`PipeServer::accept`] waits for a client on the listening instance;
//! * when a client has connected, a *new* instance is created first, and only
//!   then is the connected one handed to the caller;
//! * if the new instance cannot be created, the client is disconnected, the
//!   same instance keeps listening and the error is returned.
//!
//! Further instances are created without `FILE_FLAG_FIRST_PIPE_INSTANCE` but
//! with the same descriptor; they join the pipe the first instance created,
//! which is ours because that first creation succeeded and the name has not
//! been free since.
//!
//! # Bounding
//!
//! With an instance cap of `n`, one instance listens and at most `n - 1`
//! connections exist. While all `n - 1` are in use, `accept` does not take
//! another client: it blocks until a [`PipeConnection`] is dropped (or until
//! shutdown). One further client may complete its open against the listening
//! instance and will be served when a slot frees; clients beyond that get
//! `ERROR_PIPE_BUSY` and wait in `WaitNamedPipeW`.
//!
//! # Identifying the client ([`PipeConnection::client`])
//!
//! 1. `ImpersonateNamedPipeClient`, `OpenThreadToken(TOKEN_QUERY,
//!    OpenAsSelf = TRUE)`, `RevertToSelf`. The revert is performed by a guard
//!    that runs on every path. **If `RevertToSelf` fails the process is
//!    aborted**: the thread would otherwise keep running under the client's
//!    identity, and every later access check, file creation and object
//!    ownership on that thread would be the client's. No error value can
//!    make the callers of this crate handle that safely, so the process
//!    stops instead (this is also Microsoft's guidance for the API).
//! 2. The token is read into a [`TokenInfo`]. **The token is the authority**
//!    for every decision about the client: it is captured by the kernel when
//!    the client opens the pipe and cannot be chosen by the client.
//! 3. `GetNamedPipeClientProcessId` gives the PID that opened the client end;
//!    `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` pins it. The handle is
//!    kept for the life of the connection so that the PID cannot be reused
//!    while the connection exists. Through the handle: creation time, image
//!    path, and (when its token can be opened) the process's user SID.
//!    `GetNamedPipeClientSessionId` gives the session the pipe recorded.
//!
//! The PID-derived facts are **supporting evidence only**. A client can open
//! the pipe and hand the handle to another process, or exit and let another
//! process reuse its PID before the server looks. [`ClientInfo`] therefore
//! carries cross-checks ([`ClientInfo::process_matches_token`]), and nothing
//! should be *granted* because of the image path.
//!
//! The result is computed once per connection and cached: a later call
//! returns the same facts even if the client has since changed its own
//! impersonation state.
//!
//! # Who may send commands
//!
//! The DACL decides who may *connect*; it cannot tell a program the user
//! trusts from a sandboxed one running as the same user. After
//! [`PipeConnection::client`] the service applies
//! [`ClientInfo::command_refusal`] (see [`crate::token`], "Who may send
//! commands") and serves a refused client nothing but its own status.
//!
//! # Shutting down
//!
//! Two levels, both permanent, both callable from any thread, on the server
//! or on a [`PipeShutdown`] handle:
//!
//! * [`PipeServer::shutdown`] stops `accept`. Connections that exist stay
//!   usable: a service may finish its conversations.
//! * [`PipeServer::shutdown_all`] stops `accept` **and cancels every
//!   connection** this server handed out and has not dropped yet, as
//!   [`PipeCanceller::cancel`] would: the read, write or send in progress on
//!   each fails at once and so does every later one. A connection that
//!   `accept` is handing out at that very moment is cancelled too (`accept`
//!   returns [`WinError::Cancelled`] instead of it).
//!
//! To do the second, the server keeps one canceller per live connection. The
//! list is bounded by the instance cap: a connection is registered only while
//! it holds one of the `n - 1` slots and is removed when it is dropped (at
//! most [`super::LARGEST_MAX_INSTANCES`]` - 1` = 63 entries).
//!
//! [`PipeServer::serve`] (module [`super::serve`]) builds the usual service
//! loop on these pieces: one accepting thread, one reader thread per
//! connection, [`PipeConnection::send`] for answers from any thread.
//!
//! # Limits
//!
//! * A client that connects with `SECURITY_ANONYMOUS` cannot be identified;
//!   `client()` fails and the connection should be dropped.
//! * Same-user malware is a valid client as far as this module can tell.
//! * Not exercised under LocalSystem by this crate's tests (they run as an
//!   elevated administrator).
//! * `shutdown_all` cancels pipe I/O only. A thread that holds a connection
//!   and is blocked in something else is not woken by it.

use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use r13_model::{Actor, ProcessKey};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeClientSessionId,
    ImpersonateNamedPipeClient, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::PCWSTR;

use super::io::{PipeCanceller, PipeIo, read_error, run_overlapped, write_error};
use super::{PIPE_BUFFER_BYTES, PipePolicy, is_signalled, validate_pipe_name};
use crate::error::WinError;
use crate::handle::{Event, OwnedHandle};
use crate::process::{creation_time, image_path, open_limited};
use crate::security::SecurityDescriptor;
use crate::token::{CommandRefusal, TokenInfo, process_token};
use crate::util::{filetime_to_u64, to_wide};

/// Verified facts about the client of one connection.
///
/// See the [module documentation](self) for how they are obtained. In short:
/// `token` is the authority; everything else is supporting evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    /// The security context the client had when it opened the pipe. Authority.
    pub token: TokenInfo,
    /// Instance key of the process that opened the client end. Evidence.
    pub process: ProcessKey,
    /// Full Win32 image path of that process. Evidence.
    pub image: String,
    /// Session id the pipe recorded for the client (`GetNamedPipeClientSessionId`).
    pub pipe_session: u32,
    /// User SID of that process's primary token; `None` when the process
    /// token could not be opened (not a contradiction, just unknown).
    pub process_user_sid: Option<String>,
    /// The process was created no later than the moment the connection was
    /// accepted. `false` means the PID was reused after the client connected
    /// and `process`/`image` describe an unrelated program.
    pub process_predates_connection: bool,
}

impl ClientInfo {
    /// The principal to record for actions requested over this connection.
    /// Built from the token only.
    pub fn to_actor(&self) -> Actor {
        self.token.to_actor()
    }

    /// Whether the process evidence is fully consistent with the token: the
    /// process predates the connection, its user is known and equals the
    /// token user, and the pipe's session equals the token's session.
    ///
    /// `false` does not prove an attack (a client may legitimately
    /// impersonate, and `process_user_sid` may simply be unknown); it means
    /// the image path must not be shown or logged as "the program that asked".
    /// `true` does not prove the image is the origin of the requests either:
    /// handles can be shared between processes of one user.
    pub fn process_matches_token(&self) -> bool {
        self.process_predates_connection
            && self.pipe_session == self.token.session
            && self.process_user_sid.as_deref() == Some(self.token.user_sid.as_str())
    }

    /// Why this client must not be served anything but its own status, or
    /// `None` when it may send commands. Decided by the token alone: see
    /// [`TokenInfo::command_refusal`].
    pub fn command_refusal(&self) -> Option<CommandRefusal> {
        self.token.command_refusal()
    }

    /// `true` when [`ClientInfo::command_refusal`] is `None`.
    pub fn may_send_commands(&self) -> bool {
        self.token.may_send_commands()
    }
}

/// Stops a [`PipeServer`] from any thread.
///
/// [`PipeShutdown::shutdown`] stops `accept` and leaves existing connections
/// alone; [`PipeShutdown::shutdown_all`] also cancels every connection. See
/// "Shutting down" in the [module documentation](self). Both are permanent
/// and may be called any number of times. The handle may outlive the server.
#[derive(Clone, Debug)]
pub struct PipeShutdown {
    shared: Arc<Shared>,
}

impl PipeShutdown {
    /// Makes all current and future `accept` calls return [`WinError::Cancelled`].
    pub fn shutdown(&self) {
        self.shared.shut_down();
    }

    /// As [`PipeShutdown::shutdown`], and cancels the I/O of every connection
    /// the server handed out and that has not been dropped yet.
    pub fn shutdown_all(&self) {
        self.shared.abort_all();
    }

    /// Whether the server has been shut down (by either call).
    pub fn is_shut_down(&self) -> bool {
        self.shared.is_shut_down()
    }
}

/// State shared by the server, its shutdown handles and its connections.
#[derive(Debug)]
struct Shared {
    /// Signalled on shutdown; wakes an `accept` blocked in the kernel.
    shutdown_event: Event,
    slots: Mutex<Slots>,
    /// Signalled when a slot frees or on shutdown; wakes an `accept` waiting for a slot.
    changed: Condvar,
    capacity: usize,
}

#[derive(Debug, Default)]
struct Slots {
    in_use: usize,
    shutdown: bool,
    /// Set by `shutdown_all`: a connection registered from now on is cancelled at once.
    abort_all: bool,
    /// Cancellers of the live connections by registration id. An entry exists
    /// only while its connection holds a slot, so there are never more than
    /// `capacity` of them.
    live: Vec<(u64, PipeCanceller)>,
    /// The id the next registration gets. Starts at 0 and only grows.
    next_id: u64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Slots> {
        // Every update of `Slots` is completed under the lock without a call
        // that can panic in between; a poisoned lock cannot hold a
        // half-updated state.
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn shut_down(&self) {
        self.lock().shutdown = true;
        self.changed.notify_all();
        // Setting an event we own cannot fail short of handle-table corruption.
        let _ = self.shutdown_event.set();
    }

    /// Shutdown plus cancellation of every registered connection.
    fn abort_all(&self) {
        let mut slots = self.lock();
        slots.shutdown = true;
        slots.abort_all = true;
        for (_, canceller) in &slots.live {
            canceller.cancel();
        }
        drop(slots);
        self.changed.notify_all();
        // Setting an event we own cannot fail short of handle-table corruption.
        let _ = self.shutdown_event.set();
    }

    fn is_shut_down(&self) -> bool {
        self.lock().shutdown
    }

    /// Waits until shutdown for at most `timeout`; returns whether the server is shut down.
    pub(crate) fn wait_shutdown(&self, timeout: Duration) -> bool {
        let slots = self.lock();
        let (slots, _) = self
            .changed
            .wait_timeout_while(slots, timeout, |slots| !slots.shutdown)
            .unwrap_or_else(PoisonError::into_inner);
        slots.shutdown
    }

    /// Blocks until a connection slot is free and takes it.
    fn acquire(&self) -> Result<(), WinError> {
        let mut slots = self.lock();
        loop {
            if slots.shutdown {
                return Err(WinError::Cancelled);
            }
            if slots.in_use < self.capacity {
                slots.in_use += 1;
                return Ok(());
            }
            slots = self.changed.wait(slots).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Records the canceller of a connection that holds a slot. Returns the
    /// registration id, or `None` when `shutdown_all` has already run: the
    /// canceller has then been used and the connection must not be handed out.
    fn register(&self, canceller: PipeCanceller) -> Option<u64> {
        let mut slots = self.lock();
        if slots.abort_all {
            canceller.cancel();
            return None;
        }
        let id = slots.next_id;
        slots.next_id = slots.next_id.wrapping_add(1);
        slots.live.push((id, canceller));
        Some(id)
    }

    /// Gives a slot back and forgets the canceller registered for it, if any.
    fn release(&self, registration: Option<u64>) {
        let mut slots = self.lock();
        if let Some(id) = registration {
            slots.live.retain(|(live, _)| *live != id);
        }
        slots.in_use = slots.in_use.saturating_sub(1);
        drop(slots);
        self.changed.notify_all();
    }

    /// Connections handed out and not dropped: exactly the registered ones.
    /// A slot reserved by an `accept` that is still waiting for its client is
    /// in use but not counted.
    fn handed_out(&self) -> usize {
        self.lock().live.len()
    }
}

/// Returns its slot (and the connection's registration) when dropped.
#[derive(Debug)]
struct SlotGuard {
    shared: Arc<Shared>,
    /// Id under which the connection's canceller is registered, once it is.
    registration: Option<u64>,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.shared.release(self.registration);
    }
}

/// The listening instance and the event that completes `ConnectNamedPipe` on it.
#[derive(Debug)]
struct Listener {
    handle: OwnedHandle,
    event: Event,
}

/// A named pipe server. See the [module documentation](self).
#[derive(Debug)]
pub struct PipeServer {
    name: String,
    wide_name: Vec<u16>,
    max_instances: u32,
    descriptor: SecurityDescriptor,
    /// Held for the whole of `accept`, which serialises concurrent callers.
    listener: Mutex<Listener>,
    shared: Arc<Shared>,
}

impl PipeServer {
    /// Creates the pipe `name` (must be `\\.\pipe\<leaf>`) under `policy` and
    /// starts listening.
    ///
    /// Errors:
    /// * [`WinError::InvalidArgument`]: bad name;
    /// * [`WinError::PipeNameTaken`]: a pipe of that name already exists. If
    ///   the caller did not expect another server of its own, this is a
    ///   squatting attempt and must be reported, not retried under another name;
    /// * [`WinError::Api`] with `ERROR_INVALID_OWNER` (1307): the policy sets
    ///   an owner the calling token may not assign, i.e. a built-in policy
    ///   was used by a process that is neither LocalSystem nor elevated;
    /// * other [`WinError::Api`] values from SDDL parsing or pipe creation.
    pub fn create(name: &str, policy: &PipePolicy) -> Result<Self, WinError> {
        validate_pipe_name(name)?;
        let wide_name = to_wide(name)?;
        let descriptor = SecurityDescriptor::from_sddl(policy.sddl())?;
        let max_instances = policy.max_instances();
        let first = create_instance(&wide_name, &descriptor, max_instances, true)?;
        let capacity = usize::try_from(max_instances.saturating_sub(1)).unwrap_or(1).max(1);
        Ok(Self {
            name: name.to_string(),
            wide_name,
            max_instances,
            descriptor,
            listener: Mutex::new(Listener { handle: first, event: Event::new_manual(false)? }),
            shared: Arc::new(Shared {
                shutdown_event: Event::new_manual(false)?,
                slots: Mutex::new(Slots::default()),
                changed: Condvar::new(),
                capacity,
            }),
        })
    }

    /// The pipe name this server listens on.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Number of connections handed out by `accept` and not yet dropped. A
    /// slot that an `accept` in progress has reserved for its next client is
    /// not counted, so a server under [`PipeServer::serve`] reports 0 when no
    /// client is connected.
    pub fn connections(&self) -> usize {
        self.shared.handed_out()
    }

    /// The largest number of connections that can exist at the same time:
    /// the policy's instance cap minus the listening instance.
    pub fn capacity(&self) -> usize {
        self.shared.capacity
    }

    /// A handle that shuts this server down from another thread.
    pub fn shutdown_handle(&self) -> PipeShutdown {
        PipeShutdown { shared: Arc::clone(&self.shared) }
    }

    /// Same as [`PipeShutdown::shutdown`] on a handle of this server.
    pub fn shutdown(&self) {
        self.shared.shut_down();
    }

    /// Same as [`PipeShutdown::shutdown_all`] on a handle of this server.
    pub fn shutdown_all(&self) {
        self.shared.abort_all();
    }

    /// Whether the server has been shut down (by either call).
    pub fn is_shut_down(&self) -> bool {
        self.shared.is_shut_down()
    }

    /// Waits until the server is shut down, for at most `timeout`. Returns
    /// whether it is. Used by the accepting thread to pause after an error
    /// without delaying shutdown.
    pub(crate) fn wait_shutdown(&self, timeout: Duration) -> bool {
        self.shared.wait_shutdown(timeout)
    }

    /// Waits for the next client and returns its connection.
    ///
    /// Blocks until a client connects *and* a connection slot is free (see
    /// "Bounding" in the module documentation), or until shutdown. Concurrent
    /// callers are served one at a time.
    ///
    /// Errors:
    /// * [`WinError::Cancelled`]: the server was shut down (also when
    ///   `shutdown_all` ran while a client was being accepted: that client is
    ///   dropped);
    /// * any other error concerns one connection attempt only (for example
    ///   the replacement instance could not be created and that client was
    ///   disconnected). The server keeps listening and `accept` may be
    ///   called again.
    ///
    /// The connection is returned without having identified the client; call
    /// [`PipeConnection::client`] before trusting anything it sends.
    pub fn accept(&self) -> Result<PipeConnection, WinError> {
        let mut listener = self.listener.lock().unwrap_or_else(PoisonError::into_inner);
        self.shared.acquire()?;
        // From here the slot is ours; the guard returns it on every error path.
        let mut slot = SlotGuard { shared: Arc::clone(&self.shared), registration: None };

        self.wait_for_client(&listener)?;
        // SAFETY: plain query without arguments.
        let accepted_at = filetime_to_u64(unsafe { GetSystemTimeAsFileTime() });

        // The replacement must exist before the connected instance leaves our
        // hands: the pipe must never be without a listening instance of ours.
        let replacement = match create_instance(&self.wide_name, &self.descriptor, self.max_instances, false) {
            Ok(handle) => handle,
            Err(error) => {
                // Keep the name: drop this client and listen again on the same instance.
                // SAFETY: the listener handle is a valid server end owned by us.
                let _ = unsafe { DisconnectNamedPipe(listener.handle.as_raw()) };
                return Err(error);
            }
        };
        let connected = std::mem::replace(&mut listener.handle, replacement);
        drop(listener);

        let io = PipeIo::new(connected)?;
        // From here `shutdown_all` reaches this connection. If it has already
        // run, the connection is not handed out at all.
        slot.registration = self.shared.register(io.canceller());
        if slot.registration.is_none() {
            return Err(WinError::Cancelled);
        }
        Ok(PipeConnection { io, accepted_at, client: Mutex::new(None), _slot: slot })
    }

    /// Blocks until a client is connected to the listening instance.
    fn wait_for_client(&self, listener: &Listener) -> Result<(), WinError> {
        let handle = listener.handle.as_raw();
        let shutdown = self.shared.shutdown_event.raw();
        loop {
            // SAFETY: the closure starts exactly one ConnectNamedPipe on
            // `handle` with the given OVERLAPPED and captures no buffer; the
            // handles are owned by `self` and alive for the call.
            let outcome = unsafe {
                run_overlapped("ConnectNamedPipe", handle, &listener.event, shutdown, 0, |overlapped| {
                    ConnectNamedPipe(handle, Some(std::ptr::from_mut(overlapped)))
                })
            };
            match outcome {
                Ok(_) => return Ok(()),
                // The client connected between instance creation and this call.
                Err(error) if error.is_win32(ERROR_PIPE_CONNECTED) => return Ok(()),
                // A client connected and already left: recycle the instance and keep listening.
                Err(error) if error.is_win32(ERROR_NO_DATA) => {
                    // SAFETY: the listener handle is a valid server end owned by us.
                    unsafe { DisconnectNamedPipe(handle) }
                        .map_err(|error| WinError::from_win("DisconnectNamedPipe", &error))?;
                    if is_signalled(shutdown) {
                        return Err(WinError::Cancelled);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Creates one server instance of the pipe.
fn create_instance(
    wide_name: &[u16],
    descriptor: &SecurityDescriptor,
    max_instances: u32,
    first: bool,
) -> Result<OwnedHandle, WinError> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: false.into(),
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: `wide_name` is NUL-terminated (built by `to_wide`) and
    // `attributes` points to a descriptor that outlives the call.
    let raw: HANDLE = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide_name.as_ptr()),
            open_mode,
            pipe_mode,
            max_instances,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            Some(&attributes),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.0.is_null() {
        let error = WinError::last("CreateNamedPipeW");
        // With FILE_FLAG_FIRST_PIPE_INSTANCE an existing name is reported as access denied.
        if first && error.is_win32(ERROR_ACCESS_DENIED) {
            return Err(WinError::PipeNameTaken);
        }
        return Err(error);
    }
    // SAFETY: CreateNamedPipeW succeeded, so `raw` is a fresh handle we own.
    unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "CreateNamedPipeW", what: "invalid handle on success" })
}

/// Reverts the calling thread to the process identity when dropped.
///
/// Aborts the process if the revert fails; see the module documentation.
struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: RevertToSelf takes no arguments and only affects the calling thread.
        if unsafe { RevertToSelf() }.is_err() {
            // Continuing would leave this thread running as the pipe client.
            std::process::abort();
        }
    }
}

/// Captures the client's token of a connected server end.
///
/// The thread impersonates the client only for the single `OpenThreadToken`
/// call between the two statements below.
fn capture_client_token(pipe: HANDLE) -> Result<OwnedHandle, WinError> {
    // SAFETY: `pipe` is a connected server end owned by the caller.
    unsafe { ImpersonateNamedPipeClient(pipe) }
        .map_err(|error| WinError::from_win("ImpersonateNamedPipeClient", &error))?;
    let revert = RevertGuard;
    let mut token = HANDLE::default();
    // OpenAsSelf = TRUE: the access check for opening the thread token is
    // made as the process, which is required at identification level.
    // SAFETY: GetCurrentThread returns a pseudo-handle; `token` is valid for writes.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
    drop(revert);
    opened.map_err(|error| WinError::from_win("OpenThreadToken", &error))?;
    // SAFETY: OpenThreadToken succeeded, so `token` is a fresh handle we own.
    unsafe { OwnedHandle::from_raw(token) }
        .ok_or(WinError::Unexpected { api: "OpenThreadToken", what: "null handle on success" })
}

/// What is cached per connection once the client has been identified.
#[derive(Debug)]
struct IdentifiedClient {
    info: ClientInfo,
    /// Keeps the client's PID from being reused while the connection lives.
    _process: OwnedHandle,
}

/// One accepted connection: the server end of one pipe instance.
///
/// Implements [`Read`] and [`Write`] (also for `&PipeConnection`, so one
/// thread can read while another writes). Reads return `Ok(0)` when the
/// client has closed its end. Dropping the connection closes the instance;
/// data already written stays readable by the client.
#[derive(Debug)]
pub struct PipeConnection {
    io: PipeIo,
    /// Wall-clock FILETIME at which `accept` saw the client connected.
    accepted_at: u64,
    client: Mutex<Option<IdentifiedClient>>,
    _slot: SlotGuard,
}

impl PipeConnection {
    /// Identifies the client. See "Identifying the client" in the module documentation.
    ///
    /// The first successful call does the work; later calls return the cached
    /// result. Fails when the client cannot be impersonated or its token
    /// cannot be opened (anonymous client, client already gone) or when the
    /// client process cannot be opened and described; in all those cases the
    /// connection should be dropped. Nothing is cached on failure.
    pub fn client(&self) -> Result<ClientInfo, WinError> {
        let mut cached = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(identified) = cached.as_ref() {
            return Ok(identified.info.clone());
        }
        let identified = self.identify()?;
        let info = identified.info.clone();
        *cached = Some(identified);
        Ok(info)
    }

    fn identify(&self) -> Result<IdentifiedClient, WinError> {
        let pipe = self.io.raw();
        let token = TokenInfo::from_token(&capture_client_token(pipe)?)?;

        let mut pid = 0u32;
        // SAFETY: `pipe` is a server end owned by `self`; `pid` is valid for writes.
        unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }
            .map_err(|error| WinError::from_win("GetNamedPipeClientProcessId", &error))?;
        let mut pipe_session = 0u32;
        // SAFETY: as above.
        unsafe { GetNamedPipeClientSessionId(pipe, &mut pipe_session) }
            .map_err(|error| WinError::from_win("GetNamedPipeClientSessionId", &error))?;

        let process = open_limited(pid)?;
        let created = creation_time(&process)?;
        let image = image_path(&process)?;
        let process_user_sid = process_token(&process)
            .ok()
            .and_then(|token| TokenInfo::from_token(&token).ok())
            .map(|token| token.user_sid);

        Ok(IdentifiedClient {
            info: ClientInfo {
                token,
                process: ProcessKey::new(pid, created),
                image,
                pipe_session,
                process_user_sid,
                process_predates_connection: created <= self.accepted_at,
            },
            _process: process,
        })
    }

    /// Limits how long one `read` may block. `None` (the default) means no limit.
    /// A zero duration is treated as 1 ms. On expiry the read fails with
    /// [`std::io::ErrorKind::TimedOut`] and no data is lost.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) {
        self.io.set_read_timeout(timeout);
    }

    /// Limits how long one `write` may block. `None` (the default) means no limit.
    /// After a write timeout the stream position is unknown: close the connection.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) {
        self.io.set_write_timeout(timeout);
    }

    /// The current read timeout.
    pub fn read_timeout(&self) -> Option<Duration> {
        self.io.read_timeout()
    }

    /// The current write timeout.
    pub fn write_timeout(&self) -> Option<Duration> {
        self.io.write_timeout()
    }

    /// A handle that aborts this connection's I/O from another thread.
    pub fn canceller(&self) -> PipeCanceller {
        self.io.canceller()
    }

    /// Whether this connection has been cancelled: through a
    /// [`PipeCanceller`], by a `send` that failed half-way, or by the
    /// server's `shutdown_all`. A cancelled connection can only be dropped.
    pub fn is_cancelled(&self) -> bool {
        self.io.is_cancelled()
    }

    /// Writes `parts`, in order, as one message within `timeout`, from any
    /// thread. See "Sending a whole message under one deadline" in
    /// [`super::io`] for the algorithm; in short:
    ///
    /// * the parts together may be at most [`super::MAX_SEND_BYTES`]
    ///   ([`WinError::InvalidArgument`] otherwise, nothing written);
    /// * concurrent `send` calls on one connection take turns and are never
    ///   interleaved; a call that runs out of time while waiting for its turn
    ///   fails with [`WinError::TimedOut`], nothing written, connection intact;
    /// * if the message cannot be written completely in time (a client that
    ///   does not read), or the write fails, the error is returned **and the
    ///   connection is cancelled**: its reader wakes with
    ///   [`std::io::ErrorKind::ConnectionAborted`] and the owner drops it;
    /// * on a cancelled connection the call fails with [`WinError::Cancelled`].
    ///
    /// It does not wait for a reader on this side and is not delayed by one.
    /// Do not mix it with [`Write::write`] on the same connection.
    pub fn send(&self, parts: &[&[u8]], timeout: Duration) -> Result<(), WinError> {
        self.io.send(parts, timeout)
    }

    /// Disconnects the client at once (`DisconnectNamedPipe`).
    ///
    /// Unlike dropping the connection this discards data the client has not
    /// read yet. The client's next read reports end of stream and its next
    /// write fails. Use it to get rid of a misbehaving client.
    pub fn disconnect(&self) -> Result<(), WinError> {
        // SAFETY: the handle is a server end owned by `self`.
        unsafe { DisconnectNamedPipe(self.io.raw()) }.map_err(|error| WinError::from_win("DisconnectNamedPipe", &error))
    }
}

impl Read for &PipeConnection {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.io.read(buffer).map_err(read_error)
    }
}

impl Write for &PipeConnection {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.io.write(buffer).map_err(write_error)
    }

    /// Does nothing: a completed write is already in the kernel's pipe buffer.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for PipeConnection {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Write for PipeConnection {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        (&*self).write(buffer)
    }

    /// Does nothing: a completed write is already in the kernel's pipe buffer.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_shared(capacity: usize) -> Shared {
        Shared {
            shutdown_event: Event::new_manual(false).unwrap(),
            slots: Mutex::new(Slots::default()),
            changed: Condvar::new(),
            capacity,
        }
    }

    #[test]
    fn abort_all_cancels_exactly_the_registered_connections() {
        let shared = new_shared(2);
        shared.acquire().unwrap();
        shared.acquire().unwrap();
        // Reserved slots are not connections until they are handed out.
        assert_eq!(shared.handed_out(), 0);
        let first = PipeCanceller::detached().unwrap();
        let second = PipeCanceller::detached().unwrap();
        let first_id = shared.register(first.clone()).unwrap();
        let second_id = shared.register(second.clone()).unwrap();
        assert_ne!(first_id, second_id);
        assert_eq!(shared.handed_out(), 2);

        // A released connection is forgotten: the abort no longer reaches it.
        shared.release(Some(first_id));
        assert_eq!(shared.lock().live.len(), 1);
        assert_eq!(shared.lock().in_use, 1);
        shared.abort_all();
        assert!(!first.is_cancelled());
        assert!(second.is_cancelled());
        assert!(shared.is_shut_down());
        assert!(is_signalled(shared.shutdown_event.raw()));

        // Too late: a connection registered after the abort is cancelled at
        // once and must not be handed out; no slot can be taken any more.
        let late = PipeCanceller::detached().unwrap();
        assert_eq!(shared.register(late.clone()), None);
        assert!(late.is_cancelled());
        assert_eq!(shared.lock().live.len(), 1);
        assert_eq!(shared.acquire(), Err(WinError::Cancelled));

        shared.release(Some(second_id));
        assert_eq!(shared.lock().in_use, 0);
        assert!(shared.lock().live.is_empty());
    }

    #[test]
    fn plain_shutdown_cancels_no_connection_and_release_without_registration_frees_the_slot() {
        let shared = new_shared(1);
        shared.acquire().unwrap();
        let live = PipeCanceller::detached().unwrap();
        let id = shared.register(live.clone()).unwrap();
        shared.shut_down();
        assert!(shared.is_shut_down());
        assert!(!live.is_cancelled());
        // Existing connections stay registered, so a later shutdown_all still reaches them.
        assert_eq!(shared.lock().live.len(), 1);
        shared.abort_all();
        assert!(live.is_cancelled());
        shared.release(Some(id));

        // A connection that failed before it was registered gives its slot back too.
        let fresh = new_shared(1);
        fresh.acquire().unwrap();
        fresh.release(None);
        assert_eq!(fresh.lock().in_use, 0);
        assert!(fresh.lock().live.is_empty());
        // Registration ids keep growing and are never reused; the list holds
        // one entry per slot in use, here never more than one.
        let mut ids = Vec::new();
        for _ in 0..3 {
            fresh.acquire().unwrap();
            let id = fresh.register(PipeCanceller::detached().unwrap()).unwrap();
            assert_eq!(fresh.lock().live.len(), 1);
            fresh.release(Some(id));
            ids.push(id);
        }
        assert_eq!(ids, vec![0, 1, 2]);
        assert!(fresh.lock().live.is_empty());
    }
}
