//! Facts read from an access token.
//!
//! # Algorithm
//!
//! [`TokenInfo::from_token`] issues one `GetTokenInformation` query per fact
//! against a token handle opened with `TOKEN_QUERY`:
//!
//! | field              | information class      | derivation |
//! |--------------------|------------------------|------------|
//! | `user_sid`         | `TokenUser`            | SID converted with `ConvertSidToStringSidW` |
//! | `logon_sid`        | `TokenLogonSid`        | first group; `ERROR_NOT_FOUND` means the token has none (`None`) |
//! | `session`          | `TokenSessionId`       | as is |
//! | `elevated`         | `TokenElevation`       | `TokenIsElevated != 0` |
//! | `integrity_rid`    | `TokenIntegrityLevel`  | last sub-authority of the label SID |
//! | `is_app_container` | `TokenIsAppContainer`  | value `!= 0` |
//! | `is_system`        | derived                | `user_sid == "S-1-5-18"` |
//!
//! Variable-size answers are fetched with the usual two calls (size probe,
//! then data) into an 8-byte-aligned buffer capped at 64 KiB. Any failure of
//! any query fails the whole read: a half-read token is never returned.
//!
//! # From a token to the model
//!
//! [`TokenInfo::to_actor`] builds the model's `Actor` (who made a policy
//! change): `sid` = `user_sid`, `session` = `session`, `elevated` =
//! `elevated`. All three come from the token the kernel attached to the
//! caller, never from anything the caller sent.
//!
//! # Who may send commands ([`TokenInfo::command_refusal`])
//!
//! The service's pipe admits more clients than may change anything: reading
//! one's own status is harmless, a command (allow, deny, change a rule,
//! start or stop a sensor) is not. Before the service accepts **anything but
//! a request to read the client's own status** from a pipe client, it must
//! apply this predicate to the client's token and refuse the request when
//! the predicate refuses:
//!
//! 1. the token is an AppContainer token (`is_app_container`):
//!    [`CommandRefusal::AppContainer`];
//! 2. otherwise, its integrity level is below medium
//!    (`integrity_rid < INTEGRITY_MEDIUM`, `0x2000`):
//!    [`CommandRefusal::LowIntegrity`];
//! 3. otherwise the predicate does not object (`None`).
//!
//! Why these two: an AppContainer process and a low-integrity process are
//! sandboxes (a browser's renderer, a packaged app, a document viewer). Code
//! running there is exactly the code the user did not choose to trust with
//! the machine; if it could tell the monitor to allow something, the
//! sandbox would have a way out through RADAR-13. The threshold is the
//! constant [`INTEGRITY_MEDIUM`]: the level of an ordinary program the user
//! started. The comparison is numeric, so levels between the named ones
//! (medium-plus `0x2100`) are admitted and anything under `0x2000`
//! (low `0x1000`, untrusted `0`) is refused.
//!
//! What the predicate does **not** prove:
//!
//! * It does not say the client is RADAR-13's own UI, nor that a person is
//!   behind it. Any program running as the user at medium integrity passes.
//!   Telling the UI apart needs other means (the pipe's access control
//!   list, the client's image and signature, a consent step on a secure
//!   desktop); the predicate is a floor, not the authorisation.
//! * It does not check the user, the session or elevation. Whether a
//!   command needs an administrator, or must come from the session it
//!   concerns, is the service's policy on top of this.
//! * It judges the token read when the client connected. The pipe server
//!   reads it once per connection, by impersonation.
//!
//! What the pipe itself lets in, before this predicate runs. Both built-in
//! policies ([`crate::pipe::PipePolicy::installed`] with
//! [`crate::pipe::INSTALLED_SDDL`], and [`crate::pipe::PipePolicy::developer`])
//! give ordinary clients one allow ACE (`IU`, or the developer's user SID)
//! with [`crate::pipe::CLIENT_ACE_MASK`] = `0x12019B` (read and write,
//! without create-instance), and their SDDL has no `S:` part: the pipe has
//! no mandatory label of its own, so Windows applies the default one,
//! medium integrity with no-write-up. Hence:
//!
//! * an **AppContainer** process cannot open the pipe at all: no ACE names
//!   a package SID or `ALL APPLICATION PACKAGES`;
//! * a **low-integrity** process whose token matches the allow ACE **can
//!   open the pipe for reading** (`FILE_GENERIC_READ`, `0x120089`): the
//!   label withholds the write rights, not the read rights. An open that asks
//!   for `FILE_WRITE_DATA`, such as [`crate::pipe::CLIENT_DESIRED_ACCESS`]
//!   (`0x12008B`), is refused, so such a client cannot write a request; it
//!   can still connect read-only, occupy a pipe instance and read whatever
//!   the server writes to that connection.
//!
//! The access control list therefore does not keep a low-integrity client
//! out; it keeps it from writing. This predicate is the check on the
//! service's side that does not depend on the label staying the default.
//!
//! What was run: the predicate's table is unit-tested for every combination
//! of the two inputs and for the boundary values of the integrity level; a
//! live test shows the test process's own (medium or high integrity,
//! non-AppContainer) token is admitted. The two bullets above follow from
//! the pipe's descriptor and the system's access rules; **no** real
//! low-integrity or AppContainer client was connected to a pipe in the lab,
//! and the predicate was exercised with constructed token facts only.
//!
//! # Limits
//!
//! * The facts describe the token at the moment of the call. A process can
//!   later adjust its own token within what the system allows (lower its
//!   integrity level, for instance).
//! * `elevated` is the system's `TokenIsElevated` flag. It is true for
//!   LocalSystem and for a full administrator token; it does not by itself say
//!   that the user is a member of `BUILTIN\Administrators`.
//! * Group membership other than the logon SID is not read.

use std::ffi::c_void;

use r13_model::Actor;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND, HANDLE};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, DuplicateToken, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, IsValidSid, PSID, SecurityIdentification, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenIntegrityLevel,
    TokenIsAppContainer, TokenLogonSid, TokenSessionId, TokenUser, WinBuiltinAdministratorsSid,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::error::WinError;
use crate::handle::OwnedHandle;
use crate::security::{SID_LOCAL_SYSTEM, sid_to_string};

/// Integrity RID of a low-integrity token (sandboxed processes).
pub const INTEGRITY_LOW: u32 = 0x1000;
/// Integrity RID of a medium-integrity token (ordinary user programs).
pub const INTEGRITY_MEDIUM: u32 = 0x2000;
/// Integrity RID of a high-integrity token (elevated administrator).
pub const INTEGRITY_HIGH: u32 = 0x3000;
/// Integrity RID of a system-integrity token (services running as LocalSystem).
pub const INTEGRITY_SYSTEM: u32 = 0x4000;

/// Largest variable-size token information block this crate will read.
const MAX_TOKEN_INFO_BYTES: u32 = 64 * 1024;

/// Security facts of one access token. See the [module documentation](self)
/// for how each field is obtained and what it does not prove.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenInfo {
    /// String SID of the token user, e.g. `S-1-5-21-…-1001`.
    pub user_sid: String,
    /// String SID of the logon session (`S-1-5-5-x-y`), when the token has one.
    /// Tokens of LocalSystem services have none.
    pub logon_sid: Option<String>,
    /// Terminal Services session id of the token.
    pub session: u32,
    /// The system's `TokenIsElevated` flag.
    pub elevated: bool,
    /// Mandatory integrity level as a RID; compare with the `INTEGRITY_*` constants.
    pub integrity_rid: u32,
    /// The token user is LocalSystem (`S-1-5-18`).
    pub is_system: bool,
    /// The token is an AppContainer (sandboxed, packaged) token.
    pub is_app_container: bool,
}

impl TokenInfo {
    /// Reads the facts of `token`, which must have been opened with at least `TOKEN_QUERY`.
    ///
    /// Works on primary tokens and on impersonation tokens of any level from
    /// identification upwards. Fails with [`WinError::Api`] when the handle is
    /// not a token or lacks `TOKEN_QUERY`.
    pub fn from_token(token: &OwnedHandle) -> Result<Self, WinError> {
        let raw = token.as_raw();
        let user_sid = read_user_sid(raw)?;
        let logon_sid = read_logon_sid(raw)?;
        let session = read_u32(raw, TokenSessionId, "GetTokenInformation(TokenSessionId)")?;
        let elevated = read_elevation(raw)?;
        let integrity_rid = read_integrity_rid(raw)?;
        let is_app_container = read_u32(raw, TokenIsAppContainer, "GetTokenInformation(TokenIsAppContainer)")? != 0;
        let is_system = user_sid == SID_LOCAL_SYSTEM;
        Ok(Self { user_sid, logon_sid, session, elevated, integrity_rid, is_system, is_app_container })
    }

    /// Reads the facts of the calling process's primary token.
    pub fn current_process() -> Result<Self, WinError> {
        Self::from_token(&current_process_token()?)
    }

    /// The principal as recorded in policy changes: user SID, session and
    /// elevation, all taken from the token (never from a message body).
    pub fn to_actor(&self) -> Actor {
        Actor { sid: self.user_sid.clone(), session: self.session, elevated: self.elevated }
    }

    /// Why a client with this token must not be allowed to send commands,
    /// or `None` when this predicate has no objection.
    ///
    /// The service applies it before accepting anything but a request to
    /// read the client's own status. It refuses AppContainer tokens and
    /// tokens below medium integrity; see "Who may send commands" in the
    /// [module documentation](self) for the reasons and for what a `None`
    /// does not prove (it is a floor, not an authorisation).
    pub fn command_refusal(&self) -> Option<CommandRefusal> {
        if self.is_app_container {
            Some(CommandRefusal::AppContainer)
        } else if self.integrity_rid < INTEGRITY_MEDIUM {
            Some(CommandRefusal::LowIntegrity)
        } else {
            None
        }
    }

    /// `true` when [`TokenInfo::command_refusal`] has no objection.
    pub fn may_send_commands(&self) -> bool {
        self.command_refusal().is_none()
    }
}

/// Why a pipe client may only read its own status. See
/// [`TokenInfo::command_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandRefusal {
    /// The client runs in an AppContainer (a packaged or sandboxed process).
    AppContainer,
    /// The client's integrity level is below medium (a low-integrity
    /// sandbox, or an untrusted token).
    LowIntegrity,
}

impl CommandRefusal {
    /// A stable machine-readable name for logs and replies:
    /// `"app_container"` or `"low_integrity"`. Not one of the reason codes
    /// of `r13_model::reason`, which describe sources and journals.
    pub const fn as_str(self) -> &'static str {
        match self {
            CommandRefusal::AppContainer => "app_container",
            CommandRefusal::LowIntegrity => "low_integrity",
        }
    }
}

impl std::fmt::Display for CommandRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CommandRefusal::AppContainer => "the client runs in an AppContainer",
            CommandRefusal::LowIntegrity => "the client's integrity level is below medium",
        })
    }
}

/// Opens the calling process's primary token for `TOKEN_QUERY`.
pub fn current_process_token() -> Result<OwnedHandle, WinError> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that is always valid
    // and must not be closed.
    open_token_of(unsafe { GetCurrentProcess() })
}

/// Whether this process runs as LocalSystem or an elevated administrator.
/// Checks the process token explicitly, including enabled group membership;
/// neither an impersonated caller nor the linked UAC token grants access.
pub fn is_privileged_process() -> Result<bool, WinError> {
    let mut raw = HANDLE::default();
    // SAFETY: current-process pseudo handle and a valid output pointer.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) }
        .map_err(|error| WinError::from_win("OpenProcessToken", &error))?;
    // SAFETY: OpenProcessToken returned an owned token handle.
    let token = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "OpenProcessToken", what: "null handle on success" })?;
    is_privileged_token(&token)
}

fn is_privileged_token(token: &OwnedHandle) -> Result<bool, WinError> {
    let info = TokenInfo::from_token(token)?;
    if info.is_app_container || info.integrity_rid < INTEGRITY_HIGH {
        return Ok(false);
    }
    if info.is_system {
        return Ok(true);
    }
    if !info.elevated {
        return Ok(false);
    }
    let mut duplicate = HANDLE::default();
    // SAFETY: live primary token; CheckTokenMembership requires an impersonation token.
    unsafe { DuplicateToken(token.as_raw(), SecurityIdentification, &mut duplicate) }
        .map_err(|error| WinError::from_win("DuplicateToken", &error))?;
    // SAFETY: DuplicateToken returned a fresh owned handle.
    let duplicate = unsafe { OwnedHandle::from_raw(duplicate) }
        .ok_or(WinError::Unexpected { api: "DuplicateToken", what: "null handle on success" })?;
    let mut sid = [0u32; 17]; // SECURITY_MAX_SID_SIZE = 68 bytes, aligned.
    let mut size = std::mem::size_of_val(&sid) as u32;
    let sid_pointer = PSID(sid.as_mut_ptr().cast());
    // SAFETY: buffer is aligned and writable for the stated size.
    unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid_pointer), &mut size) }
        .map_err(|error| WinError::from_win("CreateWellKnownSid", &error))?;
    let mut member = windows::core::BOOL::default();
    // SAFETY: both the SID and the impersonation token remain live throughout the call.
    unsafe { CheckTokenMembership(Some(duplicate.as_raw()), sid_pointer, &mut member) }
        .map_err(|error| WinError::from_win("CheckTokenMembership", &error))?;
    Ok(member.as_bool())
}

/// Opens the primary token of `process` for `TOKEN_QUERY`.
///
/// `process` must have been opened with at least
/// `PROCESS_QUERY_LIMITED_INFORMATION`. Fails with `ERROR_ACCESS_DENIED` when
/// the token's own ACL does not admit the caller, which is normal for an
/// administrator looking at another user's process and for protected processes.
pub fn process_token(process: &OwnedHandle) -> Result<OwnedHandle, WinError> {
    open_token_of(process.as_raw())
}

fn open_token_of(process: HANDLE) -> Result<OwnedHandle, WinError> {
    let mut token = HANDLE::default();
    // SAFETY: `process` is a valid process handle or pseudo-handle (callers'
    // contract); `token` is valid for writes.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .map_err(|error| WinError::from_win("OpenProcessToken", &error))?;
    // SAFETY: OpenProcessToken succeeded, so `token` is a fresh handle we own.
    unsafe { OwnedHandle::from_raw(token) }
        .ok_or(WinError::Unexpected { api: "OpenProcessToken", what: "null handle on success" })
}

/// Fetches a variable-size information class into an 8-byte-aligned buffer.
///
/// Returns the buffer and the number of valid bytes.
fn read_variable(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
    api: &'static str,
) -> Result<(Vec<u64>, usize), WinError> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size probe;
    // `needed` is valid for writes.
    let probe = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
    match probe {
        // A zero-length success would mean there is nothing to read.
        Ok(()) => return Err(WinError::Unexpected { api, what: "size probe succeeded with an empty buffer" }),
        Err(error) => {
            let error = WinError::from_win(api, &error);
            if !error.is_win32(ERROR_INSUFFICIENT_BUFFER) {
                return Err(error);
            }
        }
    }
    if needed == 0 || needed > MAX_TOKEN_INFO_BYTES {
        return Err(WinError::Unexpected { api, what: "implausible information size" });
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buffer = vec![0u64; words];
    let capacity = u32::try_from(words * std::mem::size_of::<u64>()).unwrap_or(MAX_TOKEN_INFO_BYTES);
    let mut written = 0u32;
    // SAFETY: `buffer` is writable for `capacity` bytes and outlives the call.
    unsafe { GetTokenInformation(token, class, Some(buffer.as_mut_ptr().cast::<c_void>()), capacity, &mut written) }
        .map_err(|error| WinError::from_win(api, &error))?;
    let written = written as usize;
    if written > capacity as usize {
        return Err(WinError::Unexpected { api, what: "reported more bytes than the buffer holds" });
    }
    Ok((buffer, written))
}

/// Fetches a fixed-size `u32` information class.
fn read_u32(token: HANDLE, class: TOKEN_INFORMATION_CLASS, api: &'static str) -> Result<u32, WinError> {
    let mut value = 0u32;
    let mut written = 0u32;
    // SAFETY: `value` is writable for 4 bytes, which is the size passed.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(std::ptr::addr_of_mut!(value).cast::<c_void>()),
            std::mem::size_of::<u32>() as u32,
            &mut written,
        )
    }
    .map_err(|error| WinError::from_win(api, &error))?;
    if written as usize != std::mem::size_of::<u32>() {
        return Err(WinError::Unexpected { api, what: "unexpected information size" });
    }
    Ok(value)
}

fn read_elevation(token: HANDLE) -> Result<bool, WinError> {
    const API: &str = "GetTokenInformation(TokenElevation)";
    let mut elevation = TOKEN_ELEVATION::default();
    let mut written = 0u32;
    // SAFETY: `elevation` is writable for its own size, which is the size passed.
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(std::ptr::addr_of_mut!(elevation).cast::<c_void>()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut written,
        )
    }
    .map_err(|error| WinError::from_win(API, &error))?;
    if written as usize != std::mem::size_of::<TOKEN_ELEVATION>() {
        return Err(WinError::Unexpected { api: API, what: "unexpected information size" });
    }
    Ok(elevation.TokenIsElevated != 0)
}

fn read_user_sid(token: HANDLE) -> Result<String, WinError> {
    const API: &str = "GetTokenInformation(TokenUser)";
    let (buffer, written) = read_variable(token, TokenUser, API)?;
    if written < std::mem::size_of::<TOKEN_USER>() {
        return Err(WinError::Unexpected { api: API, what: "block smaller than TOKEN_USER" });
    }
    // SAFETY: the buffer is 8-byte aligned, at least TOKEN_USER bytes were
    // written by the system, and TOKEN_USER is plain data.
    let user = unsafe { *buffer.as_ptr().cast::<TOKEN_USER>() };
    // SAFETY: the SID pointer refers into `buffer` (the system places the SID
    // after the structure), which is alive for the call; sid_to_string validates it.
    unsafe { sid_to_string(user.User.Sid) }
}

fn read_logon_sid(token: HANDLE) -> Result<Option<String>, WinError> {
    const API: &str = "GetTokenInformation(TokenLogonSid)";
    let (buffer, written) = match read_variable(token, TokenLogonSid, API) {
        Ok(found) => found,
        Err(error) if error.is_win32(ERROR_NOT_FOUND) => return Ok(None),
        Err(error) => return Err(error),
    };
    if written < std::mem::size_of::<TOKEN_GROUPS>() {
        return Err(WinError::Unexpected { api: API, what: "block smaller than TOKEN_GROUPS" });
    }
    // SAFETY: the buffer is 8-byte aligned, at least TOKEN_GROUPS bytes were
    // written by the system, and TOKEN_GROUPS is plain data.
    let groups = unsafe { *buffer.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount == 0 {
        return Ok(None);
    }
    let [first] = groups.Groups;
    // SAFETY: with GroupCount >= 1 the first entry is initialised and its SID
    // pointer refers into `buffer`, alive for the call.
    unsafe { sid_to_string(first.Sid) }.map(Some)
}

fn read_integrity_rid(token: HANDLE) -> Result<u32, WinError> {
    const API: &str = "GetTokenInformation(TokenIntegrityLevel)";
    let (buffer, written) = read_variable(token, TokenIntegrityLevel, API)?;
    if written < std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
        return Err(WinError::Unexpected { api: API, what: "block smaller than TOKEN_MANDATORY_LABEL" });
    }
    // SAFETY: the buffer is 8-byte aligned, at least TOKEN_MANDATORY_LABEL
    // bytes were written by the system, and the structure is plain data.
    let label = unsafe { *buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    // SAFETY: the SID pointer refers into `buffer`, alive for the call.
    unsafe { last_sub_authority(label.Label.Sid) }
        .ok_or(WinError::Unexpected { api: API, what: "label SID without sub-authorities" })
}

/// Reads the last sub-authority (the RID) of a SID.
///
/// # Safety
///
/// `sid` must be null or point to readable memory holding a SID for the
/// duration of the call.
unsafe fn last_sub_authority(sid: PSID) -> Option<u32> {
    if sid.0.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees `sid` points to readable SID memory.
    if !unsafe { IsValidSid(sid) }.as_bool() {
        return None;
    }
    // SAFETY: `sid` is a valid SID, so the count pointer is valid.
    let count_pointer = unsafe { GetSidSubAuthorityCount(sid) };
    if count_pointer.is_null() {
        return None;
    }
    // SAFETY: non-null pointer into the validated SID.
    let count = unsafe { *count_pointer };
    if count == 0 {
        return None;
    }
    // SAFETY: `count - 1` is a valid sub-authority index of the validated SID.
    let rid_pointer = unsafe { GetSidSubAuthority(sid, u32::from(count) - 1) };
    if rid_pointer.is_null() {
        return None;
    }
    // SAFETY: non-null pointer into the validated SID.
    Some(unsafe { *rid_pointer })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::Event;
    use crate::security::is_sid_string;
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::GetCurrentProcessId;

    #[test]
    fn launch_guard_checks_a_real_process_token_and_fails_closed() {
        let info = TokenInfo::current_process().unwrap();
        if is_privileged_process().unwrap() {
            assert!(!info.is_app_container);
            assert!(info.integrity_rid >= INTEGRITY_HIGH);
            assert!(info.is_system || info.elevated);
        }
        let event = Event::new_manual(false).unwrap();
        assert!(is_privileged_token(&duplicate_for_test(event.raw())).is_err());
    }

    #[test]
    #[ignore = "requires an elevated administrator; creates only an in-process restricted token"]
    fn launch_guard_rejects_a_filtered_administrator_token() {
        use windows::Win32::Security::{CreateRestrictedToken, LUA_TOKEN};
        assert!(is_privileged_process().unwrap());
        let mut raw = HANDLE::default();
        // SAFETY: current process pseudo handle and valid output.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) }.unwrap();
        // SAFETY: newly returned owned handle.
        let full = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
        let mut filtered = HANDLE::default();
        // SAFETY: creates a temporary filtered token without changing any account.
        unsafe { CreateRestrictedToken(full.as_raw(), LUA_TOKEN, None, None, None, &mut filtered) }.unwrap();
        // SAFETY: newly returned owned handle.
        let filtered = unsafe { OwnedHandle::from_raw(filtered) }.unwrap();
        assert!(!is_privileged_token(&filtered).unwrap());
    }

    #[test]
    fn current_process_token_is_coherent() {
        let info = TokenInfo::current_process().unwrap();
        assert!(is_sid_string(&info.user_sid), "{}", info.user_sid);
        if let Some(logon) = &info.logon_sid {
            assert!(logon.starts_with("S-1-5-5-"), "{logon}");
        }
        let mut session = u32::MAX;
        // SAFETY: plain query with a valid out pointer.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }.unwrap();
        assert_eq!(info.session, session);
        assert!((INTEGRITY_LOW..=INTEGRITY_SYSTEM).contains(&info.integrity_rid), "{:#x}", info.integrity_rid);
        assert_eq!(info.is_system, info.user_sid == SID_LOCAL_SYSTEM);
        // A test binary is never an AppContainer process.
        assert!(!info.is_app_container);
        // Elevation and integrity agree: elevated tokens are high or above.
        if info.elevated {
            assert!(info.integrity_rid >= INTEGRITY_HIGH);
        }
    }

    #[test]
    fn reading_twice_gives_the_same_facts() {
        assert_eq!(TokenInfo::current_process().unwrap(), TokenInfo::current_process().unwrap());
    }

    #[test]
    fn actor_comes_from_the_token() {
        let info = TokenInfo {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            logon_sid: None,
            session: 3,
            elevated: true,
            integrity_rid: INTEGRITY_HIGH,
            is_system: false,
            is_app_container: false,
        };
        assert_eq!(info.to_actor(), Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 3, elevated: true });
    }

    fn facts(integrity_rid: u32, is_app_container: bool) -> TokenInfo {
        TokenInfo {
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
            logon_sid: None,
            session: 1,
            elevated: integrity_rid >= INTEGRITY_HIGH,
            integrity_rid,
            is_system: false,
            is_app_container,
        }
    }

    #[test]
    fn command_predicate_refuses_app_containers_and_integrity_below_medium() {
        // (integrity, AppContainer) -> refusal
        let table = [
            (0, false, Some(CommandRefusal::LowIntegrity)), // untrusted
            (INTEGRITY_LOW, false, Some(CommandRefusal::LowIntegrity)),
            (INTEGRITY_MEDIUM - 1, false, Some(CommandRefusal::LowIntegrity)),
            (INTEGRITY_MEDIUM, false, None),
            (INTEGRITY_MEDIUM + 0x100, false, None), // medium-plus
            (INTEGRITY_HIGH, false, None),
            (INTEGRITY_SYSTEM, false, None),
            (u32::MAX, false, None),
            // An AppContainer is refused whatever its integrity level says.
            (INTEGRITY_LOW, true, Some(CommandRefusal::AppContainer)),
            (INTEGRITY_MEDIUM, true, Some(CommandRefusal::AppContainer)),
            (INTEGRITY_SYSTEM, true, Some(CommandRefusal::AppContainer)),
        ];
        for (integrity, app_container, expected) in table {
            let info = facts(integrity, app_container);
            assert_eq!(info.command_refusal(), expected, "{integrity:#x} {app_container}");
            assert_eq!(info.may_send_commands(), expected.is_none(), "{integrity:#x} {app_container}");
        }
    }

    #[test]
    fn command_predicate_ignores_user_session_and_elevation() {
        let mut info = facts(INTEGRITY_MEDIUM, false);
        for (sid, session, elevated, is_system) in
            [("S-1-5-18", 0, true, true), ("S-1-5-21-9-9-9-500", 7, false, false), ("S-1-5-19", 0, false, false)]
        {
            info.user_sid = sid.to_string();
            info.session = session;
            info.elevated = elevated;
            info.is_system = is_system;
            assert!(info.may_send_commands());
            info.integrity_rid = INTEGRITY_LOW;
            assert_eq!(info.command_refusal(), Some(CommandRefusal::LowIntegrity));
            info.integrity_rid = INTEGRITY_MEDIUM;
        }
    }

    #[test]
    fn command_refusal_names() {
        assert_eq!(CommandRefusal::AppContainer.as_str(), "app_container");
        assert_eq!(CommandRefusal::LowIntegrity.as_str(), "low_integrity");
        assert_eq!(serde_json::to_string(&CommandRefusal::LowIntegrity).unwrap(), "\"low_integrity\"");
        assert_eq!(serde_json::to_string(&CommandRefusal::AppContainer).unwrap(), "\"app_container\"");
        assert!(CommandRefusal::AppContainer.to_string().contains("AppContainer"));
        assert!(CommandRefusal::LowIntegrity.to_string().contains("below medium"));
    }

    #[test]
    fn the_test_process_itself_may_send_commands() {
        // An ordinary or elevated test run: medium integrity or above, no AppContainer.
        let info = TokenInfo::current_process().unwrap();
        assert_eq!(info.command_refusal(), None, "integrity {:#x}", info.integrity_rid);
        let actor = info.to_actor();
        assert_eq!(
            (actor.sid.as_str(), actor.session, actor.elevated),
            (info.user_sid.as_str(), info.session, info.elevated)
        );
    }

    #[test]
    fn a_handle_that_is_not_a_token_is_an_error() {
        let event = Event::new_manual(false).unwrap();
        // SAFETY: the event handle is valid; a duplicate keeps ownership rules simple.
        let duplicate = duplicate_for_test(event.raw());
        assert!(matches!(TokenInfo::from_token(&duplicate), Err(WinError::Api { .. })));
    }

    #[test]
    fn process_token_of_self_matches_current() {
        let process = crate::process::open_limited(std::process::id()).unwrap();
        let token = process_token(&process).unwrap();
        assert_eq!(TokenInfo::from_token(&token).unwrap(), TokenInfo::current_process().unwrap());
    }

    fn duplicate_for_test(source: HANDLE) -> OwnedHandle {
        use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
        let mut target = HANDLE::default();
        // SAFETY: both process handles are the current-process pseudo-handle,
        // `source` is a live handle and `target` is valid for writes.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                source,
                GetCurrentProcess(),
                &mut target,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
        }
        .unwrap();
        // SAFETY: DuplicateHandle succeeded, so `target` is a fresh handle we own.
        unsafe { OwnedHandle::from_raw(target) }.unwrap()
    }
}
