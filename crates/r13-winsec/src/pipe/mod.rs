//! The local control channel: a named pipe between the privileged service
//! and the per-user UI process.
//!
//! This module provides a *secured byte stream* and *verified facts about the
//! peer*. Framing and message semantics belong to the protocol crate.
//!
//! # Threats and what answers each
//!
//! | threat | answer | where |
//! |--------|--------|-------|
//! | a fake client: other user, remote user | the pipe DACL ([`PipePolicy`]) admits only the intended local principals; network logons are denied explicitly and `PIPE_REJECT_REMOTE_CLIENTS` refuses SMB transport | [`server`] |
//! | a fake client: malware running as the same user | **not preventable here**: it has the same token as the real UI. The server learns exactly *which token* connected ([`server::ClientInfo::token`]) and the service must limit what that token may do | [`server`] |
//! | a fake server squatting on the name before the service starts | the server creates its first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`, which fails ([`WinError::PipeNameTaken`]) if the name exists, so it never serves *beside* a squatter; the client checks the *owner SID of the pipe object* ([`client::PipeClient::verify_server`]), which an unprivileged squatter cannot forge, so it never *talks to* one. **Not prevented**: that the squatter holds the name. Any process can create a pipe under a free name, and the real server then has none; what the service does about that is its own business (the installed RADAR-13 service starts without the pipe and tries again) | [`server`], [`client`] |
//! | a fake server adding instances to the real pipe | ordinary clients are not granted `FILE_CREATE_PIPE_INSTANCE` (see below), and the real server always keeps one instance open so the name never becomes free | [`PipePolicy`], [`server`] |
//! | PID reuse | the process handle of the peer is opened once and kept for the life of the connection; identity is `(pid, creation time)` | [`server`], [`client`] |
//! | a server abusing impersonation of the client | the client connects with `SECURITY_SQOS_PRESENT \| SECURITY_IDENTIFICATION`: the server can read the client token but cannot act as the client | [`client`] |
//! | a silent or flooding peer | every read and write is bounded by an optional timeout and can be cancelled; I/O is chunked to 64 KiB; instances are capped | [`server`], [`client`] |
//!
//! # The access-mask trap this policy avoids
//!
//! A named pipe is a file object, so `GENERIC_WRITE` maps to
//! `FILE_GENERIC_WRITE`, and `FILE_GENERIC_WRITE` contains bit `0x4`. On a
//! file that bit is `FILE_APPEND_DATA`; on a pipe it is
//! `FILE_CREATE_PIPE_INSTANCE`. An ACE written as `(A;;GRGW;;;IU)` therefore
//! lets every interactive user create further *server* instances of the pipe
//! and answer clients in the service's place. The policies below grant
//! interactive users the explicit mask [`CLIENT_ACE_MASK`] = `0x12019B`
//! (`FILE_GENERIC_READ | FILE_GENERIC_WRITE` without bit `0x4`) instead, and
//! [`client::PipeClient`] opens the pipe with [`CLIENT_DESIRED_ACCESS`] =
//! `FILE_GENERIC_READ | FILE_WRITE_DATA`, which asks for nothing outside
//! that mask.
//!
//! Both halves were checked live on Windows 11 build 26200 from a thread
//! impersonating the user's limited (unelevated) identity: under the
//! built-in policies `CreateNamedPipeW` on the existing name fails with
//! `ERROR_ACCESS_DENIED`, under the `GRGW` variant it succeeds.
//!
//! One observation from the same run, which nothing here relies on: a
//! *client* open that asks for `GENERIC_WRITE` succeeds against the built-in
//! policies as well, so the pipe file system evidently ignores the
//! create-instance bit in a client's request. The bit decides who may be a
//! server, not who may connect.
//!
//! # Reading and writing
//!
//! [`server::PipeConnection`] and [`client::PipeClient`] implement
//! [`std::io::Read`] and [`std::io::Write`], also for shared references, so
//! one thread can read while another writes. Both ends behave the same:
//!
//! * One `read` or `write` call moves at most [`PIPE_BUFFER_BYTES`] (64 KiB).
//!   `read_exact` and `write_all` loop as usual.
//! * `read` returns `Ok(0)` when the peer has closed its end (after any data
//!   it wrote before closing has been read) or was disconnected. `write` to
//!   a pipe whose peer is gone fails with [`std::io::ErrorKind::BrokenPipe`].
//! * A read or write timeout bounds *one* call, not a whole `read_exact` or
//!   `write_all`. On expiry the call fails with
//!   [`std::io::ErrorKind::TimedOut`]. After a read timeout nothing is lost
//!   and the pipe stays usable. After a **write** timeout part of the buffer
//!   may already be in the pipe: the stream position is unknown and the
//!   connection should be closed.
//! * [`PipeCanceller::cancel`] makes the call in progress and every later
//!   call on that end fail with [`std::io::ErrorKind::ConnectionAborted`]
//!   (deliberately not `Interrupted`, which `read_exact` would retry).
//! * If data arrives at the very moment a timeout expires or a cancel is
//!   issued, the data wins: bytes that left the pipe are never dropped.
//! * No call returns while the kernel still refers to the caller's buffer:
//!   an operation that is abandoned is cancelled (`CancelIoEx`) and its end
//!   awaited first.
//! * `flush` does nothing: a completed write is already in the kernel's pipe
//!   buffer. (`FlushFileBuffers` would block until the peer has read
//!   everything, which a silent peer could use to pin the caller.)
//!
//! # A service with several clients
//!
//! What a multi-client service needs on top of the byte stream:
//!
//! | need | answer | where |
//! |------|--------|-------|
//! | accept clients on one thread, read each on its own | [`server::PipeServer::serve`]: one accepting thread, one reader thread per connection, never more threads than the instance cap allows | [`serve`] |
//! | answer and notify from threads other than the reader, without ever being pinned by a client that does not read | [`server::PipeConnection::send`]: a whole message under one deadline, senders take turns, a message that cannot be completed costs the client its connection | [`io`] |
//! | stop everything at shutdown | [`server::PipeServer::shutdown_all`] cancels `accept` and every connection; [`serve::ServeHandle::stop`] then waits, bounded, for the reader threads | [`server`], [`serve`] |
//! | decide who may send commands | [`server::ClientInfo::command_refusal`]: AppContainer tokens and integrity below medium are refused | [`crate::token`] |
//!
//! The threading contract is written out in [`serve`].

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::WaitForSingleObject;

use crate::error::WinError;
use crate::security::{
    FILE_CREATE_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_WRITE_DATA, SecurityDescriptor,
    is_sid_string,
};
use crate::token::TokenInfo;

pub mod client;
pub mod io;
#[cfg(test)]
mod live_tests;
pub mod serve;
pub mod server;

pub use io::{MAX_SEND_BYTES, PipeCanceller};

/// The only accepted prefix of a pipe name: the local machine's pipe namespace.
pub const PIPE_PREFIX: &str = r"\\.\pipe\";

/// Longest accepted pipe leaf name (the part after [`PIPE_PREFIX`]), in characters.
pub const MAX_PIPE_LEAF_CHARS: usize = 128;

/// Size of the kernel input and output buffer of each pipe instance, and the
/// largest number of bytes passed to one `ReadFile`/`WriteFile` call.
pub const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// Default cap on simultaneously existing instances of the pipe.
pub const DEFAULT_MAX_INSTANCES: u32 = 8;

/// Smallest accepted instance cap: one listening instance plus one client.
pub const SMALLEST_MAX_INSTANCES: u32 = 2;

/// Largest accepted instance cap.
pub const LARGEST_MAX_INSTANCES: u32 = 64;

/// Access mask granted to ordinary clients by the built-in policies:
/// `FILE_GENERIC_READ | FILE_GENERIC_WRITE` **without**
/// `FILE_CREATE_PIPE_INSTANCE` (`0x12019B`).
pub const CLIENT_ACE_MASK: u32 = (FILE_GENERIC_READ | FILE_GENERIC_WRITE) & !FILE_CREATE_PIPE_INSTANCE;

/// Access mask [`client::PipeClient`] requests when it opens the pipe:
/// `FILE_GENERIC_READ | FILE_WRITE_DATA` (`0x12008B`). A subset of
/// [`CLIENT_ACE_MASK`]; includes `READ_CONTROL`, needed to read the pipe's owner.
pub const CLIENT_DESIRED_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

/// SDDL of the installed service's pipe.
///
/// ```text
/// O:SY                    owner: LocalSystem
/// D:P                     protected DACL (nothing inherited), in this order:
///   (D;;GA;;;NU)          deny everything to network logons
///   (A;;GA;;;SY)          full access for LocalSystem
///   (A;;GA;;;BA)          full access for Administrators (elevated tokens only)
/// ```
///
/// The owner is set explicitly instead of relying on the creator's default
/// owner, so the owner the client later verifies does not depend on local
/// policy settings, and so that an ordinary process cannot instantiate this
/// descriptor at all: the system refuses to assign an owner the creator's
/// token may not use (`ERROR_INVALID_OWNER`, 1307). The token of a LocalSystem
/// process may use `SYSTEM` as owner; an administrator's token may not (it
/// does not contain that SID) while `SeRestorePrivilege` is disabled, which
/// is its default state. With that privilege **enabled** a token may assign
/// any owner, and an elevated administrator holds it and may enable it (some
/// shells enable it for every process they start): the owner keeps out
/// processes that are not elevated administrators or LocalSystem, not an
/// administrator, who controls the computer anyway. Once the service holds
/// the name, further instances need `FILE_CREATE_PIPE_INSTANCE`, which the
/// DACL grants to `SYSTEM` and Administrators only.
///
/// What was observed on Windows 11 build 26200 with the earlier owner
/// `BUILTIN\Administrators` (`O:BA`), creating a pipe while impersonating
/// variants of an elevated administrator's token, still describes who may
/// create *further* instances through the DACL:
///
/// * the limited token, as the system issues it to unelevated processes of
///   the same user (Administrators deny-only, administrative privileges
///   removed, medium integrity): **refused**;
/// * Administrators deny-only, with the privileges removed *or* the
///   integrity lowered to medium: **refused**;
/// * Administrators deny-only, but all privileges of the elevated token kept
///   at high integrity: **allowed**. Holding the administrative privileges is
///   therefore enough even without the group; such a token is an
///   administrator's in all but name.
///
/// Observed with `O:SY` on the same build (the ignored live test
/// `installed_policy_is_created_by_an_administrator_only_with_the_restore_privilege`):
/// an elevated administrator's process gets `ERROR_INVALID_OWNER` with
/// `SeRestorePrivilege` disabled, and creates the pipe with it enabled. Not
/// observed: a server running as LocalSystem (only the installed service runs
/// so), and a standard (non-administrator) account.
///
/// Ordinary interactive users have no access. The service also checks the
/// connected client's elevation and AppContainer state before reading a
/// request; the installed window runs elevated.
pub const INSTALLED_SDDL: &str = "O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)";

/// Who may connect to a pipe server and how many instances may exist.
///
/// The policy is the complete security descriptor of the pipe, written in
/// SDDL, plus the instance cap. Two policies are built in:
///
/// * [`PipePolicy::installed`] for the service running as LocalSystem;
/// * [`PipePolicy::developer`] for the developer mode, where the "service" is
///   an elevated console process: an additional client ACE names its user.
///
/// The installed policy requires the *server* to be LocalSystem (owner
/// `SYSTEM`; or a token with `SeRestorePrivilege` enabled, see
/// [`INSTALLED_SDDL`]); the developer policy requires LocalSystem or an
/// elevated administrator (owner `BUILTIN\Administrators`). A server that may not
/// assign the owner cannot create the descriptor's first instance, so misuse
/// fails at [`server::PipeServer::create`]; further instances are created
/// only by `SYSTEM` and Administrators (the DACL).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipePolicy {
    sddl: String,
    max_instances: u32,
}

impl PipePolicy {
    /// The policy of the installed service: [`INSTALLED_SDDL`], [`DEFAULT_MAX_INSTANCES`].
    pub fn installed() -> Self {
        Self { sddl: INSTALLED_SDDL.to_string(), max_instances: DEFAULT_MAX_INSTANCES }
    }

    /// The developer-mode policy: as [`INSTALLED_SDDL`], but the client ACE
    /// grants [`CLIENT_ACE_MASK`] to `user_sid` only.
    ///
    /// Fails with [`WinError::InvalidArgument`] unless `user_sid` passes
    /// [`is_sid_string`]; the strict syntax check is what makes it safe to
    /// place the value inside SDDL.
    pub fn developer(user_sid: &str) -> Result<Self, WinError> {
        if !is_sid_string(user_sid) {
            return Err(WinError::InvalidArgument { what: "user SID is not a string SID" });
        }
        let sddl = format!("O:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x{CLIENT_ACE_MASK:x};;;{user_sid})");
        Ok(Self { sddl, max_instances: DEFAULT_MAX_INSTANCES })
    }

    /// [`PipePolicy::developer`] for the user of the calling process.
    pub fn developer_for_current_user() -> Result<Self, WinError> {
        Self::developer(&TokenInfo::current_process()?.user_sid)
    }

    /// A policy from arbitrary SDDL. The text is validated by the system when
    /// the server is created, not here.
    ///
    /// Use only for tests and experiments: nothing checks that the descriptor
    /// is safe. Inspect it with [`PipePolicy::instance_creators`].
    pub fn from_sddl(sddl: &str) -> Self {
        Self { sddl: sddl.to_string(), max_instances: DEFAULT_MAX_INSTANCES }
    }

    /// Replaces the instance cap. Accepts [`SMALLEST_MAX_INSTANCES`]..=[`LARGEST_MAX_INSTANCES`].
    ///
    /// One instance is always the listener, so a cap of `n` serves at most
    /// `n - 1` clients at the same time.
    pub fn with_max_instances(mut self, max_instances: u32) -> Result<Self, WinError> {
        if !(SMALLEST_MAX_INSTANCES..=LARGEST_MAX_INSTANCES).contains(&max_instances) {
            return Err(WinError::InvalidArgument { what: "max_instances must be between 2 and 64" });
        }
        self.max_instances = max_instances;
        Ok(self)
    }

    /// The SDDL text of the security descriptor.
    pub fn sddl(&self) -> &str {
        &self.sddl
    }

    /// The cap on simultaneously existing pipe instances.
    pub fn max_instances(&self) -> u32 {
        self.max_instances
    }

    /// String SIDs that the DACL allows to create further instances of the
    /// pipe, i.e. to act as a server on this name.
    ///
    /// A SID is listed when an access-allowed ACE for it contains
    /// `FILE_CREATE_PIPE_INSTANCE` after the generic mapping (so `GA` and `GW`
    /// count). Deny ACEs are not evaluated: the list is an upper bound, which
    /// is the safe direction for an audit. For both built-in policies the
    /// result is exactly LocalSystem and Administrators.
    pub fn instance_creators(&self) -> Result<Vec<String>, WinError> {
        let descriptor = SecurityDescriptor::from_sddl(&self.sddl)?;
        let mut creators = Vec::new();
        for ace in descriptor.dacl()? {
            if ace.allow && ace.file_mask() & FILE_CREATE_PIPE_INSTANCE != 0 && !creators.contains(&ace.sid) {
                creators.push(ace.sid);
            }
        }
        Ok(creators)
    }
}

/// Checks that `name` is `\\.\pipe\<leaf>` with a conservative leaf.
///
/// Rules: the prefix must be exactly [`PIPE_PREFIX`] (compared without regard
/// to ASCII case), so a name can never point at another machine
/// (`\\server\pipe\…` would make the client authenticate to that server); the
/// leaf is 1..=[`MAX_PIPE_LEAF_CHARS`] characters from `A-Z a-z 0-9 . _ -`.
pub fn validate_pipe_name(name: &str) -> Result<(), WinError> {
    const ERROR: WinError =
        WinError::InvalidArgument { what: r"pipe name must be \\.\pipe\<leaf> with a leaf of [A-Za-z0-9._-]{1,128}" };
    let prefix = name.get(..PIPE_PREFIX.len()).ok_or(ERROR)?;
    if !prefix.eq_ignore_ascii_case(PIPE_PREFIX) {
        return Err(ERROR);
    }
    let leaf = name.get(PIPE_PREFIX.len()..).ok_or(ERROR)?;
    if leaf.is_empty() || leaf.len() > MAX_PIPE_LEAF_CHARS {
        return Err(ERROR);
    }
    if !leaf.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')) {
        return Err(ERROR);
    }
    Ok(())
}

/// Whether a manual-reset event is currently signalled. Never blocks.
pub(crate) fn is_signalled(event: HANDLE) -> bool {
    // SAFETY: callers pass a live event handle; a zero timeout never blocks.
    unsafe { WaitForSingleObject(event, 0) }.0 == 0
}

#[cfg(test)]
pub(crate) mod testing {
    //! Helpers shared by the pipe tests.

    use super::*;

    /// A unique pipe name for one test: `\\.\pipe\radar13-test-<16 random hex digits>`.
    pub(crate) fn unique_name() -> String {
        format!(r"{PIPE_PREFIX}radar13-test-{}", crate::random::nonce_hex(8).unwrap())
    }

    /// A policy that works for any caller, elevated or not: full access for
    /// the calling user, LocalSystem and Administrators, nothing for anyone
    /// else. For plumbing tests only; it lets same-user processes create
    /// instances, which the real policies forbid.
    pub(crate) fn same_user_policy() -> PipePolicy {
        let user = TokenInfo::current_process().unwrap().user_sid;
        PipePolicy::from_sddl(&format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;BA)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{
        AceSummary, GENERIC_ALL, SID_BUILTIN_ADMINISTRATORS, SID_INTERACTIVE, SID_LOCAL_SYSTEM, SID_NETWORK,
    };

    #[test]
    fn mask_constants() {
        assert_eq!(CLIENT_ACE_MASK, 0x0012_019B);
        assert_eq!(CLIENT_DESIRED_ACCESS, 0x0012_008B);
        assert_eq!(CLIENT_ACE_MASK & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(CLIENT_DESIRED_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        // The client asks for nothing the ACE does not grant.
        assert_eq!(CLIENT_DESIRED_ACCESS & !CLIENT_ACE_MASK, 0);
        // The ACE grants everything GENERIC_READ|GENERIC_WRITE would, minus the one bit.
        assert_eq!(CLIENT_ACE_MASK | FILE_CREATE_PIPE_INSTANCE, FILE_GENERIC_READ | FILE_GENERIC_WRITE);
    }

    #[test]
    fn installed_policy_dacl_is_exactly_as_documented() {
        let policy = PipePolicy::installed();
        assert_eq!(policy.sddl(), INSTALLED_SDDL);
        assert_eq!(policy.max_instances(), DEFAULT_MAX_INSTANCES);
        // Owner LocalSystem: an ordinary process cannot create the first instance.
        assert!(policy.sddl().starts_with("O:SYD:P"), "{}", policy.sddl());
        let dacl = SecurityDescriptor::from_sddl(policy.sddl()).unwrap().dacl().unwrap();
        assert_eq!(
            dacl,
            vec![
                AceSummary { allow: false, sid: SID_NETWORK.to_string(), mask: GENERIC_ALL },
                AceSummary { allow: true, sid: SID_LOCAL_SYSTEM.to_string(), mask: GENERIC_ALL },
                AceSummary { allow: true, sid: SID_BUILTIN_ADMINISTRATORS.to_string(), mask: GENERIC_ALL },
            ]
        );
    }

    #[test]
    fn only_system_and_administrators_may_create_instances() {
        let expected = vec![SID_LOCAL_SYSTEM.to_string(), SID_BUILTIN_ADMINISTRATORS.to_string()];
        assert_eq!(PipePolicy::installed().instance_creators().unwrap(), expected);
        assert_eq!(PipePolicy::developer("S-1-5-21-1-2-3-1001").unwrap().instance_creators().unwrap(), expected);
    }

    #[test]
    fn the_naive_sddl_would_let_interactive_users_create_instances() {
        // The descriptor as first drafted, with GRGW for interactive users.
        let naive = PipePolicy::from_sddl("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)");
        assert!(naive.instance_creators().unwrap().contains(&SID_INTERACTIVE.to_string()));
    }

    #[test]
    fn developer_policy_names_one_user() {
        let policy = PipePolicy::developer("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(policy.sddl(), "O:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;S-1-5-21-1-2-3-1001)");
        let dacl = SecurityDescriptor::from_sddl(policy.sddl()).unwrap().dacl().unwrap();
        assert_eq!(dacl.len(), 4);
        assert_eq!(dacl[3], AceSummary { allow: true, sid: "S-1-5-21-1-2-3-1001".to_string(), mask: CLIENT_ACE_MASK });
        assert!(!dacl.iter().any(|ace| ace.sid == SID_INTERACTIVE));
    }

    #[test]
    fn developer_policy_rejects_anything_but_a_sid() {
        for bad in ["", "IU", "WD", "S-1-5-18)(A;;GA;;;WD", "S-1-1-0;", "Everyone"] {
            assert!(matches!(PipePolicy::developer(bad), Err(WinError::InvalidArgument { .. })), "{bad:?}");
        }
        assert!(PipePolicy::developer_for_current_user().is_ok());
    }

    #[test]
    fn instance_cap_bounds() {
        let policy = PipePolicy::installed();
        assert!(policy.clone().with_max_instances(1).is_err());
        assert!(policy.clone().with_max_instances(0).is_err());
        assert!(policy.clone().with_max_instances(65).is_err());
        assert!(policy.clone().with_max_instances(u32::MAX).is_err());
        assert_eq!(policy.clone().with_max_instances(2).unwrap().max_instances(), 2);
        assert_eq!(policy.with_max_instances(64).unwrap().max_instances(), 64);
    }

    #[test]
    fn invalid_sddl_surfaces_from_the_audit() {
        assert!(PipePolicy::from_sddl("nonsense").instance_creators().is_err());
    }

    #[test]
    fn pipe_name_validation_table() {
        let longest = format!(r"\\.\pipe\{}", "a".repeat(MAX_PIPE_LEAF_CHARS));
        for good in
            [r"\\.\pipe\radar13-v1", r"\\.\PIPE\Radar13_v1.test", r"\\.\pipe\a", longest.as_str(), r13_model::PIPE_NAME]
        {
            assert!(validate_pipe_name(good).is_ok(), "{good}");
        }
        let too_long = format!(r"\\.\pipe\{}", "a".repeat(MAX_PIPE_LEAF_CHARS + 1));
        for bad in [
            "",
            r"\\.\pipe\",
            r"\\.\pipe",
            r"radar13-v1",
            r"\\server\pipe\radar13-v1",
            r"\\127.0.0.1\pipe\radar13-v1",
            r"\\?\pipe\radar13-v1",
            r"\\.\pipe\a\b",
            r"\\.\pipe\a/b",
            r"\\.\pipe\a b",
            r"\\.\pipe\a:b",
            r"\\.\pipe\a*",
            "\\\\.\\pipe\\a\0b",
            r"\\.\pipe\имя",
            r"//./pipe/radar13-v1",
            r"\\.\mailslot\x",
            too_long.as_str(),
        ] {
            assert!(matches!(validate_pipe_name(bad), Err(WinError::InvalidArgument { .. })), "{bad:?}");
        }
    }
}
