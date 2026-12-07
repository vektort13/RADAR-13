//! The client end of the control pipe.
//!
//! # Connecting ([`PipeClient::connect`])
//!
//! 1. The name is validated ([`super::validate_pipe_name`]): only
//!    `\\.\pipe\<leaf>` is accepted, so the client can never be pointed at
//!    another machine.
//! 2. `CreateFileW` with desired access [`super::CLIENT_DESIRED_ACCESS`]
//!    (`FILE_GENERIC_READ | FILE_WRITE_DATA`: exactly what the built-in
//!    policies grant a client, see [`crate::pipe`]), no sharing, `OPEN_EXISTING`, and
//!    `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
//!    The last two limit what the server can do with the client's identity:
//!    it can *read* the client token, it cannot *act* as the client. Context
//!    tracking is static: the server sees the identity the client had at
//!    this moment.
//! 3. `ERROR_PIPE_BUSY` (all instances taken): `WaitNamedPipeW` for the time
//!    left, then retry. `ERROR_FILE_NOT_FOUND` (no server yet): sleep 50 ms
//!    (or the time left, if shorter) and retry. Both loops end at the
//!    deadline `now + timeout`; with a zero timeout exactly one attempt is made.
//! 4. The opened object must be a pipe (`GetFileType`).
//!
//! # Verifying the server ([`PipeClient::verify_server`])
//!
//! Connecting proves nothing about who answers: any process can create a
//! pipe under a free name. The client therefore checks the **owner SID of the
//! pipe object** (`GetSecurityInfo(SE_KERNEL_OBJECT,
//! OWNER_SECURITY_INFORMATION)` on its own handle):
//!
//! * the owner of a pipe is fixed when its first instance is created and is
//!   chosen from what the creator's token may assign: the token user, or a
//!   group the token holds with the owner attribute. `BUILTIN\Administrators`
//!   is such a group only in LocalSystem and elevated tokens;
//! * so an owner of `S-1-5-18` or `S-1-5-32-544` means the pipe was created
//!   by LocalSystem or by an elevated administrator, and a pipe created by an
//!   ordinary process (including one of an administrator who is not
//!   elevated) is owned by that user and is rejected.
//!
//! Optionally the image path of the server process is compared with an
//! expected path. The server PID comes from `GetNamedPipeServerProcessId`;
//! the process is opened with `PROCESS_QUERY_LIMITED_INFORMATION` and the
//! handle is kept for the life of the client so the PID cannot be reused
//! under it.
//!
//! # Limits
//!
//! * The owner check authenticates a *class* of principals (system or
//!   elevated administrator), not this product's binary. Any elevated program
//!   can create a pipe that passes it. Elevated malware is outside what a
//!   user-mode client can defend against.
//! * The image check is supporting evidence: an unelevated client usually
//!   cannot open a LocalSystem service process at all, in which case the
//!   image is unknown and an expectation that names an image is **rejected**
//!   (fail closed) rather than waved through.
//! * A process of the same user can redirect the client's view of
//!   `\\.\pipe` (per-logon-session DOS device names). The owner check still
//!   applies to whatever pipe is reached, but that pipe could be another
//!   system service's. This is not detected.
//! * How this was exercised: in one process, as an elevated administrator.
//!   The unelevated side (a squatter's pipe is owned by the user and
//!   rejected; the built-in policies cannot be instantiated without
//!   administrator rights) was played by a thread impersonating a limited
//!   token made in the test (LUA-filtered, medium integrity; its
//!   Administrators attributes, elevation flag and integrity level equal
//!   those of the logon's real limited token). Not exercised: a second,
//!   really unelevated process; a standard (non-administrator) account; a
//!   server running as LocalSystem.

use std::io::{Read, Write};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use r13_model::{AppKey, ProcessKey};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, FILE_TYPE_PIPE, GetFileType, OPEN_EXISTING,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows::core::PCWSTR;

use super::io::{PipeCanceller, PipeIo, read_error, write_error};
use super::{CLIENT_DESIRED_ACCESS, validate_pipe_name};
use crate::error::WinError;
use crate::handle::OwnedHandle;
use crate::process::{creation_time, image_path, open_limited};
use crate::security::{SID_BUILTIN_ADMINISTRATORS, SID_LOCAL_SYSTEM, free_local, sid_to_string};
use crate::util::to_wide;

/// How long the connect loop sleeps between attempts while the pipe does not exist yet.
const NOT_FOUND_RETRY: Duration = Duration::from_millis(50);

/// Longest single `WaitNamedPipeW` wait; the loop re-checks its deadline after each.
const MAX_WAIT_SLICE_MS: u32 = 60_000;

/// Facts about the server of a connected pipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    /// String SID of the owner of the pipe object. This is what
    /// [`PipeClient::verify_server`] bases its decision on.
    pub owner_sid: String,
    /// The server process: exact when the process could be opened, otherwise
    /// a weak key carrying only the PID the pipe reported.
    pub process: ProcessKey,
    /// Full Win32 image path of the server process, when it could be opened.
    pub image: Option<String>,
}

/// What a client requires of a server before it trusts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerExpectation {
    /// Acceptable owners of the pipe object, as string SIDs. An empty list rejects every server.
    pub allowed_owner_sids: Vec<String>,
    /// When set, the server's image path must equal this path (compared
    /// after [`AppKey::from_path`] normalisation: case, slashes, `\\?\` prefix).
    pub expected_image: Option<String>,
}

impl ServerExpectation {
    /// The expectation for the RADAR-13 service in both of its forms: the
    /// pipe is owned by LocalSystem (`S-1-5-18`) or by
    /// `BUILTIN\Administrators` (`S-1-5-32-544`). No image requirement.
    pub fn privileged_service() -> Self {
        Self {
            allowed_owner_sids: vec![SID_LOCAL_SYSTEM.to_string(), SID_BUILTIN_ADMINISTRATORS.to_string()],
            expected_image: None,
        }
    }

    /// Adds an image requirement.
    pub fn with_image(mut self, image: &str) -> Self {
        self.expected_image = Some(image.to_string());
        self
    }
}

/// Why [`PipeClient::verify_server`] refused a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerRejected {
    /// The facts about the server could not be obtained at all.
    Unverifiable(WinError),
    /// The pipe object is owned by a principal that is not on the allow list.
    OwnerNotAllowed {
        /// The actual owner.
        owner_sid: String,
    },
    /// An image was expected but the server process could not be opened, so its image is unknown.
    ImageUnknown,
    /// The server process runs a different image than expected.
    ImageMismatch {
        /// The image the server process actually runs.
        actual: String,
    },
}

impl std::fmt::Display for ServerRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerRejected::Unverifiable(error) => write!(f, "the pipe server could not be verified: {error}"),
            ServerRejected::OwnerNotAllowed { owner_sid } => {
                write!(f, "the pipe is owned by {owner_sid}, which is not an accepted owner")
            }
            ServerRejected::ImageUnknown => f.write_str("the image of the pipe server process could not be determined"),
            ServerRejected::ImageMismatch { actual } => write!(f, "the pipe server runs an unexpected image: {actual}"),
        }
    }
}

impl std::error::Error for ServerRejected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ServerRejected::Unverifiable(error) => Some(error),
            _ => None,
        }
    }
}

/// Pure decision of [`PipeClient::verify_server`].
fn check_expectation(info: &ServerInfo, expectation: &ServerExpectation) -> Result<(), ServerRejected> {
    if !expectation.allowed_owner_sids.iter().any(|allowed| allowed == &info.owner_sid) {
        return Err(ServerRejected::OwnerNotAllowed { owner_sid: info.owner_sid.clone() });
    }
    if let Some(expected) = &expectation.expected_image {
        match &info.image {
            None => return Err(ServerRejected::ImageUnknown),
            Some(actual) if AppKey::from_path(actual) != AppKey::from_path(expected) => {
                return Err(ServerRejected::ImageMismatch { actual: actual.clone() });
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// What is cached once the server has been looked at.
#[derive(Debug)]
struct KnownServer {
    info: ServerInfo,
    /// Keeps the server's PID from being reused while the client lives.
    _process: Option<OwnedHandle>,
}

/// A connected client end. See the [module documentation](self).
///
/// Implements [`Read`] and [`Write`] (also for `&PipeClient`). Reads return
/// `Ok(0)` when the server has closed or disconnected its end.
#[derive(Debug)]
pub struct PipeClient {
    io: PipeIo,
    server: Mutex<Option<KnownServer>>,
}

impl PipeClient {
    /// Connects to the pipe `name`, retrying until `timeout` has passed.
    ///
    /// Errors:
    /// * [`WinError::InvalidArgument`]: the name is not `\\.\pipe\<leaf>`;
    /// * [`WinError::TimedOut`]: the pipe exists but stayed busy until the deadline;
    /// * [`WinError::Api`] with `ERROR_FILE_NOT_FOUND`: no such pipe by the deadline;
    /// * [`WinError::Api`] with `ERROR_ACCESS_DENIED`: the pipe's DACL does not admit the caller;
    /// * [`WinError::Unexpected`]: the name resolved to something that is not a pipe.
    ///
    /// A successful connect says nothing about who the server is; call
    /// [`PipeClient::verify_server`] before sending or believing anything.
    pub fn connect(name: &str, timeout: Duration) -> Result<Self, WinError> {
        validate_pipe_name(name)?;
        let wide_name = to_wide(name)?;
        let deadline = Instant::now().checked_add(timeout);
        let remaining = || match deadline {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()),
            None => Duration::MAX,
        };
        let handle = loop {
            match open_client_end(&wide_name) {
                Ok(handle) => break handle,
                Err(error) if error.is_win32(ERROR_PIPE_BUSY) => {
                    let left = remaining();
                    if left.is_zero() {
                        return Err(WinError::TimedOut { api: "WaitNamedPipeW" });
                    }
                    wait_for_instance(&wide_name, left)?;
                }
                Err(error) if error.is_win32(ERROR_FILE_NOT_FOUND) => {
                    let left = remaining();
                    if left.is_zero() {
                        return Err(error);
                    }
                    std::thread::sleep(left.min(NOT_FOUND_RETRY));
                }
                Err(error) => return Err(error),
            }
        };
        // SAFETY: the handle is valid and owned by us.
        if unsafe { GetFileType(handle.as_raw()) } != FILE_TYPE_PIPE {
            return Err(WinError::Unexpected { api: "CreateFileW", what: "the name did not open a pipe" });
        }
        Ok(Self { io: PipeIo::new(handle)?, server: Mutex::new(None) })
    }

    /// Reads the facts about the server: owner of the pipe object, server
    /// process key and image.
    ///
    /// Fails only when the owner or the server PID cannot be read. A server
    /// process that cannot be opened is not an error: `process` is then weak
    /// and `image` is `None`. The result of the first successful call is
    /// cached for the life of the client.
    pub fn server(&self) -> Result<ServerInfo, WinError> {
        let mut cached = self.server.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(known) = cached.as_ref() {
            return Ok(known.info.clone());
        }
        let known = self.inspect_server()?;
        let info = known.info.clone();
        *cached = Some(known);
        Ok(info)
    }

    fn inspect_server(&self) -> Result<KnownServer, WinError> {
        let pipe = self.io.raw();
        let owner_sid = pipe_owner_sid(pipe)?;
        let mut pid = 0u32;
        // SAFETY: `pipe` is a client end owned by `self`; `pid` is valid for writes.
        unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }
            .map_err(|error| WinError::from_win("GetNamedPipeServerProcessId", &error))?;

        let opened = open_limited(pid).ok().and_then(|process| {
            let created = creation_time(&process).ok()?;
            Some((process, created))
        });
        let (process, key, image) = match opened {
            Some((process, created)) => {
                let image = image_path(&process).ok();
                (Some(process), ProcessKey::new(pid, created), image)
            }
            None => (None, ProcessKey::weak(pid), None),
        };
        Ok(KnownServer { info: ServerInfo { owner_sid, process: key, image }, _process: process })
    }

    /// Checks the server against `expectation` and returns its facts when it passes.
    ///
    /// Order of checks: the facts must be obtainable
    /// ([`ServerRejected::Unverifiable`] otherwise); the owner SID must be on
    /// the allow list; if an image is expected, the server image must be
    /// known and equal. See the module documentation for what passing does
    /// and does not prove.
    pub fn verify_server(&self, expectation: &ServerExpectation) -> Result<ServerInfo, ServerRejected> {
        let info = self.server().map_err(ServerRejected::Unverifiable)?;
        check_expectation(&info, expectation)?;
        Ok(info)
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

    /// A handle that aborts this client's I/O from another thread.
    pub fn canceller(&self) -> PipeCanceller {
        self.io.canceller()
    }

    /// Whether this client end has been cancelled: through a
    /// [`PipeCanceller`] or by a `send` that failed half-way.
    pub fn is_cancelled(&self) -> bool {
        self.io.is_cancelled()
    }

    /// Writes `parts`, in order, as one message within `timeout`, from any
    /// thread: the client-side twin of
    /// [`PipeConnection::send`](super::server::PipeConnection::send), with
    /// the same rules (at most [`super::MAX_SEND_BYTES`]; senders take turns;
    /// a message that cannot be completed in time cancels this end).
    pub fn send(&self, parts: &[&[u8]], timeout: Duration) -> Result<(), WinError> {
        self.io.send(parts, timeout)
    }
}

/// One `CreateFileW` attempt on the pipe.
fn open_client_end(wide_name: &[u16]) -> Result<OwnedHandle, WinError> {
    // SAFETY: `wide_name` is NUL-terminated (built by `to_wide`) and outlives the call.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(wide_name.as_ptr()),
            CLIENT_DESIRED_ACCESS,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    }
    .map_err(|error| WinError::from_win("CreateFileW", &error))?;
    // SAFETY: CreateFileW succeeded, so `raw` is a fresh handle we own.
    unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "CreateFileW", what: "invalid handle on success" })
}

/// Waits until an instance of the pipe may be free, for at most `left`.
///
/// Returns `Ok` when the caller should try to open again: an instance became
/// available, the slice timed out (the caller re-checks its deadline), or the
/// pipe vanished (the caller's open then reports that).
fn wait_for_instance(wide_name: &[u16], left: Duration) -> Result<(), WinError> {
    let slice = u32::try_from(left.as_millis()).unwrap_or(MAX_WAIT_SLICE_MS).clamp(1, MAX_WAIT_SLICE_MS);
    // SAFETY: `wide_name` is NUL-terminated and outlives the call.
    if unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), slice) }.as_bool() {
        return Ok(());
    }
    let error = WinError::last("WaitNamedPipeW");
    if error.is_win32(ERROR_SEM_TIMEOUT) || error.is_win32(ERROR_FILE_NOT_FOUND) { Ok(()) } else { Err(error) }
}

/// Reads the owner SID of the kernel object behind `pipe`.
fn pipe_owner_sid(pipe: HANDLE) -> Result<String, WinError> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `pipe` is a valid handle with READ_CONTROL; the out pointers
    // are valid for writes. On success `descriptor` is a LocalAlloc block
    // that `owner` points into.
    let status = unsafe {
        GetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(WinError::win32("GetSecurityInfo", status));
    }
    // SAFETY: `owner` points into the block `descriptor`, which is released
    // only after the conversion below; sid_to_string rejects a null SID.
    let text = unsafe { sid_to_string(owner) };
    free_local(descriptor.0);
    text
}

impl Read for &PipeClient {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.io.read(buffer).map_err(read_error)
    }
}

impl Write for &PipeClient {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.io.write(buffer).map_err(write_error)
    }

    /// Does nothing: a completed write is already in the kernel's pipe buffer.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for PipeClient {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        (&*self).read(buffer)
    }
}

impl Write for PipeClient {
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

    fn info(owner: &str, image: Option<&str>) -> ServerInfo {
        ServerInfo { owner_sid: owner.to_string(), process: ProcessKey::new(100, 5), image: image.map(str::to_string) }
    }

    #[test]
    fn expectation_table() {
        let service = ServerExpectation::privileged_service();
        assert_eq!(check_expectation(&info(SID_LOCAL_SYSTEM, None), &service), Ok(()));
        assert_eq!(check_expectation(&info(SID_BUILTIN_ADMINISTRATORS, None), &service), Ok(()));
        // An ordinary user's pipe.
        assert_eq!(
            check_expectation(&info("S-1-5-21-1-2-3-1001", None), &service),
            Err(ServerRejected::OwnerNotAllowed { owner_sid: "S-1-5-21-1-2-3-1001".to_string() })
        );
        // Prefix or case tricks do not pass: SIDs are compared exactly.
        assert!(check_expectation(&info("S-1-5-180", None), &service).is_err());
        assert!(check_expectation(&info("s-1-5-18", None), &service).is_err());
        assert!(check_expectation(&info("", None), &service).is_err());
    }

    #[test]
    fn empty_allow_list_rejects_everything() {
        let nothing = ServerExpectation { allowed_owner_sids: Vec::new(), expected_image: None };
        assert!(check_expectation(&info(SID_LOCAL_SYSTEM, None), &nothing).is_err());
    }

    #[test]
    fn image_expectation() {
        let expectation =
            ServerExpectation::privileged_service().with_image(r"C:\Program Files\RADAR-13\r13-service.exe");
        // Same file, different spelling.
        assert_eq!(
            check_expectation(
                &info(SID_LOCAL_SYSTEM, Some(r"\\?\c:\program files\radar-13\R13-SERVICE.EXE")),
                &expectation
            ),
            Ok(())
        );
        assert_eq!(
            check_expectation(&info(SID_LOCAL_SYSTEM, Some(r"C:\Users\x\r13-service.exe")), &expectation),
            Err(ServerRejected::ImageMismatch { actual: r"C:\Users\x\r13-service.exe".to_string() })
        );
        // Unknown image is not good enough when one is expected.
        assert_eq!(check_expectation(&info(SID_LOCAL_SYSTEM, None), &expectation), Err(ServerRejected::ImageUnknown));
        // The owner is checked first.
        assert!(matches!(
            check_expectation(
                &info("S-1-5-21-1-2-3-1001", Some(r"C:\Program Files\RADAR-13\r13-service.exe")),
                &expectation
            ),
            Err(ServerRejected::OwnerNotAllowed { .. })
        ));
    }

    #[test]
    fn rejection_messages() {
        assert_eq!(
            ServerRejected::OwnerNotAllowed { owner_sid: "S-1-5-21-1".to_string() }.to_string(),
            "the pipe is owned by S-1-5-21-1, which is not an accepted owner"
        );
        let unverifiable = ServerRejected::Unverifiable(WinError::Api { api: "GetSecurityInfo", code: 5 });
        assert!(unverifiable.to_string().contains("GetSecurityInfo"));
        assert!(std::error::Error::source(&unverifiable).is_some());
        assert!(std::error::Error::source(&ServerRejected::ImageUnknown).is_none());
    }

    #[test]
    fn connect_rejects_remote_and_malformed_names_without_touching_the_network() {
        for bad in [r"\\server\pipe\radar13-v1", r"\\.\pipe\", "radar13", r"\\.\pipe\a\b"] {
            assert!(matches!(PipeClient::connect(bad, Duration::ZERO), Err(WinError::InvalidArgument { .. })), "{bad}");
        }
    }

    #[test]
    fn connect_to_a_missing_pipe_fails_at_once_with_zero_timeout() {
        let name = crate::pipe::testing::unique_name();
        let error = PipeClient::connect(&name, Duration::ZERO).unwrap_err();
        assert!(error.is_win32(ERROR_FILE_NOT_FOUND), "{error}");
    }
}
