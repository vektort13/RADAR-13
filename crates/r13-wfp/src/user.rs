//! The user scope of a filter: a security identifier ([`UserSid`]) and the
//! security descriptor the engine matches it with.
//!
//! # What a user condition is
//!
//! Every filter of this crate names one application ([`crate::AppId`]). It
//! may in addition name one user; it then carries a second condition:
//!
//! | field | match | value |
//! |---|---|---|
//! | `FWPM_CONDITION_ALE_APP_ID` | `FWP_MATCH_EQUAL` | the application identifier (always, first) |
//! | `FWPM_CONDITION_ALE_USER_ID` | `FWP_MATCH_EQUAL` | `FWP_SECURITY_DESCRIPTOR_TYPE`: [`user_descriptor`] of the user |
//!
//! The engine evaluates the user condition as an **access check**: the token
//! of the process that owns the socket is checked against the descriptor,
//! and the condition holds when the check grants `FWP_ACTRL_MATCH_FILTER`
//! ([`MATCH_FILTER_RIGHT`], 1). Windows Firewall scopes its own rules to
//! users the same way (the "authorized users" of a rule). Consequences:
//!
//! * a filter scoped to a user matches every process whose token carries
//!   that user, in every session of that user, and no process of any other
//!   user;
//! * the SID is matched like any SID of an access check, so a **group** SID
//!   (for example `S-1-5-32-544`, Administrators) matches every process
//!   whose token holds the group enabled. The block set passes the SID of
//!   the user who asked; it never chooses a group by itself;
//! * measured on Windows 11 build 26200.9974 (`examples/wfp_deny_retry.rs`,
//!   phase I; `examples/wfp_persistent_lab.rs`, phase U): scoped to the
//!   running user, that user's processes are refused at all four layers;
//!   scoped to `S-1-5-19` (an account none of them has) they connect;
//!   scoped to `S-1-5-32-544` the elevated processes are refused again;
//! * not measured: processes with a restricted token or in an AppContainer.
//!   An access check of such a token also needs the restricting or package
//!   SIDs to be granted, which the descriptor does not grant, so a
//!   user-scoped filter may **not** match them (a machine-wide filter does).
//!
//! # The descriptor
//!
//! [`user_descriptor`] builds, in plain Rust and without a Windows call, the
//! self-relative security descriptor that the SDDL text
//! `O:LSD:(A;;CC;;;<SID>)` denotes, the form Windows Firewall stores for the
//! authorized users of a rule (`CC` is access bit 1):
//!
//! | offset | size | content |
//! |---|---|---|
//! | 0 | 1 | revision 1 |
//! | 1 | 1 | 0 |
//! | 2 | 2 | control `0x8004`: `SE_SELF_RELATIVE`, `SE_DACL_PRESENT` |
//! | 4 | 4 | offset of the owner |
//! | 8 | 4 | group: 0 (none) |
//! | 12 | 4 | SACL: 0 (none) |
//! | 16 | 4 | offset of the DACL: 20 |
//! | 20 | 8 | ACL header: revision 2, size, one ACE |
//! | 28 | 8 | `ACCESS_ALLOWED_ACE` header: type 0, flags 0, size; mask 1 |
//! | 36 | 8 + 4n | the user's SID |
//! | then | 12 | the owner, `S-1-5-19` (Local Service) |
//!
//! All integers are little-endian. A unit test compares the bytes with what
//! `ConvertStringSecurityDescriptorToSecurityDescriptorW` makes of the same
//! SDDL text.
//!
//! [`user_of_descriptor`] reads a descriptor back (from a filter the engine
//! returns) and recognises exactly this shape, wherever its parts lie: a
//! self-relative descriptor without SACL whose DACL holds exactly one ACE,
//! an access-allowed ACE without flags whose mask is exactly
//! [`MATCH_FILTER_RIGHT`]. The owner and the group are not looked at. Every
//! offset and size is checked against the buffer; anything else (a null or
//! empty DACL, a deny ACE, a second ACE, another mask, a SACL, a descriptor
//! longer than [`MAX_DESCRIPTOR_BYTES`]) is "not a user condition of this
//! crate", never a guess.
//!
//! # SID text
//!
//! [`UserSid::parse`] accepts the text form Windows produces
//! (`ConvertSidToStringSidW`): `S-1-`, the identifier authority, then up to
//! [`MAX_SUB_AUTHORITIES`] sub-authorities, each separated by `-`. The
//! authority is decimal, or `0x` with 1 to 12 hexadecimal digits; it must be
//! below 2^48. Sub-authorities are decimal and fit 32 bits. Numbers have no
//! sign and no leading zero; `s-` in lower case, spaces and an empty part
//! are refused. Input longer than [`MAX_SID_TEXT_CHARS`] is refused before it
//! is looked at. [`UserSid::as_str`] always gives the canonical text
//! (authority in decimal below 2^32, otherwise `0x` and 12 lower-case
//! hexadecimal digits, as Windows writes it), so two equal SIDs compare and
//! print equal.

use std::fmt;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::error::{SidProblem, WfpError, check};

/// Largest number of sub-authorities of a SID (`SID_MAX_SUB_AUTHORITIES`).
pub const MAX_SUB_AUTHORITIES: usize = 15;

/// Largest binary SID: 8 bytes of header and authority, 4 per sub-authority.
pub const MAX_SID_BYTES: usize = 8 + 4 * MAX_SUB_AUTHORITIES;

/// Longest SID text accepted: `S-1-` (4), an authority of at most 15 decimal
/// digits (2^48 - 1) and 15 sub-authorities of `-` and at most 10 digits.
pub const MAX_SID_TEXT_CHARS: usize = 4 + 15 + 11 * MAX_SUB_AUTHORITIES;

/// Largest security descriptor [`user_of_descriptor`] reads from a filter.
/// The descriptors this crate builds are at most 116 bytes; the cap only
/// bounds the copy of whatever another program stored.
pub const MAX_DESCRIPTOR_BYTES: usize = 4096;

/// The access right a user condition grants (`FWP_ACTRL_MATCH_FILTER`,
/// SDDL `CC`): the engine's access check asks for exactly this bit.
pub const MATCH_FILTER_RIGHT: u32 = 1;

/// Authorities of 2^48 and above do not fit the six bytes of a SID.
const AUTHORITY_LIMIT: u64 = 1 << 48;

const SD_REVISION: u8 = 1;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_SACL_PRESENT: u16 = 0x0010;
const SE_SELF_RELATIVE: u16 = 0x8000;
const SD_HEADER_BYTES: usize = 20;
const ACL_REVISION: u8 = 2;
const ACL_REVISION_DS: u8 = 4;
const ACL_HEADER_BYTES: usize = 8;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
/// ACE header (type, flags, size) and the access mask.
const ACE_FIXED_BYTES: usize = 8;
/// `S-1-5-19`, NT AUTHORITY\LOCAL SERVICE, binary: the owner (`O:LS`) Windows
/// Firewall gives the descriptors of its user conditions.
const OWNER_LOCAL_SERVICE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0];

/// Bytes of the buffer `TOKEN_USER` is read into: the structure (16 bytes)
/// plus the largest SID, rounded up generously.
const TOKEN_USER_BUFFER_WORDS: usize = 32;

/// A Windows security identifier, the user a filter can be scoped to.
///
/// It holds the binary form (what the descriptor carries) and the canonical
/// text (what the service, the journal and the policy store compare). Build
/// it with [`UserSid::parse`] from the text the pipe reports for a client,
/// with [`UserSid::from_bytes`], or with [`UserSid::of_current_process`].
/// Equal SIDs are equal values; the order is the order of the text.
///
/// Serialised as its text (`"S-1-5-21-…"`). A SID names a person's account
/// on this computer: whoever writes it into a report shared outside the
/// machine must leave it out or replace it.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UserSid {
    /// Canonical text; the first field, so that the derived order is the
    /// order of the text.
    text: String,
    /// Binary form: revision, count, authority, sub-authorities.
    bytes: Vec<u8>,
}

impl UserSid {
    /// Parses the text form of a SID. See *SID text* in the
    /// [module documentation](self) for the grammar.
    ///
    /// # Errors
    /// [`WfpError::InvalidSid`] with the [`SidProblem`].
    pub fn parse(text: &str) -> Result<UserSid, WfpError> {
        parse_text(text).map_err(|reason| WfpError::InvalidSid { reason })
    }

    /// Takes a binary SID: revision 1, a count of at most
    /// [`MAX_SUB_AUTHORITIES`], the six-byte authority and exactly `count`
    /// sub-authorities, nothing after them.
    ///
    /// # Errors
    /// [`WfpError::InvalidSid`] with [`SidProblem::Binary`] for any other
    /// shape, [`SidProblem::Revision`] for another revision and
    /// [`SidProblem::TooManySubAuthorities`] for a count above the cap.
    pub fn from_bytes(bytes: &[u8]) -> Result<UserSid, WfpError> {
        sid_from_bytes(bytes).map_err(|reason| WfpError::InvalidSid { reason })
    }

    /// The user of the token of the running process (`TokenUser`).
    ///
    /// # Errors
    /// [`WfpError::AccessDenied`] or [`WfpError::Api`] when the token cannot
    /// be opened or read (`OpenProcessToken`, `GetTokenInformation`);
    /// [`WfpError::MalformedReply`] when the answer holds no valid SID.
    pub fn of_current_process() -> Result<UserSid, WfpError> {
        const OPEN: &str = "OpenProcessToken";
        const QUERY: &str = "GetTokenInformation";
        let mut token = HANDLE::default();
        // SAFETY: `GetCurrentProcess` returns a pseudo handle that needs no
        // closing; `token` is a valid out-pointer.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|error| os_error(OPEN, &error))?;
        let token = TokenHandle(token);

        let mut buffer = [0u64; TOKEN_USER_BUFFER_WORDS];
        let mut needed = 0u32;
        let size = u32::try_from(std::mem::size_of_val(&buffer)).unwrap_or(u32::MAX);
        // SAFETY: the token is open with TOKEN_QUERY; `buffer` is writable
        // for `size` bytes and 8-byte aligned, enough for `TOKEN_USER`;
        // `needed` is a valid out-pointer.
        unsafe { GetTokenInformation(token.0, TokenUser, Some(buffer.as_mut_ptr().cast()), size, &mut needed) }
            .map_err(|error| os_error(QUERY, &error))?;
        // SAFETY: on success the buffer starts with a `TOKEN_USER`; the
        // buffer is aligned for it and large enough (checked by the call).
        let user: TOKEN_USER = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() };

        // The SID lies inside the same buffer; find it by offset and read it
        // from a copy of the buffer's bytes, so that no length reported by
        // the system is trusted.
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let offset = (user.User.Sid.0 as usize).checked_sub(buffer.as_ptr() as usize);
        let sid = offset
            .and_then(|offset| bytes.get(offset..))
            .and_then(|rest| {
                let count = usize::from(*rest.get(1)?);
                rest.get(..8 + 4 * count)
            })
            .ok_or(WfpError::MalformedReply { call: QUERY })?;
        sid_from_bytes(sid).map_err(|_| WfpError::MalformedReply { call: QUERY })
    }

    /// The canonical text, `S-1-…`.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The binary form, at most [`MAX_SID_BYTES`] bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for UserSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("UserSid").field(&self.text).finish()
    }
}

impl fmt::Display for UserSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl TryFrom<String> for UserSid {
    type Error = WfpError;

    fn try_from(text: String) -> Result<UserSid, WfpError> {
        UserSid::parse(&text)
    }
}

impl From<UserSid> for String {
    fn from(sid: UserSid) -> String {
        sid.text
    }
}

/// Closes a token handle when it goes out of scope.
struct TokenHandle(HANDLE);

impl Drop for TokenHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `OpenProcessToken` and is closed
        // exactly once, here. A failure leaves nothing to release.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// The crate's error for a failed Win32 call reported through
/// `windows::core::Error`: the Win32 code inside an `HRESULT_FROM_WIN32`,
/// mapped like every other raw code.
fn os_error(call: &'static str, error: &windows::core::Error) -> WfpError {
    let hresult = error.code().0 as u32;
    let raw = if hresult & 0xFFFF_0000 == 0x8007_0000 { hresult & 0xFFFF } else { hresult };
    match check(call, raw) {
        Err(error) => error,
        Ok(()) => WfpError::Api { call, code: raw },
    }
}

/// See *SID text* in the module documentation.
fn parse_text(text: &str) -> Result<UserSid, SidProblem> {
    if text.is_empty() {
        return Err(SidProblem::Empty);
    }
    if text.len() > MAX_SID_TEXT_CHARS {
        return Err(SidProblem::TooLong);
    }
    let rest = text.strip_prefix("S-").ok_or(SidProblem::Syntax)?;
    let mut parts = rest.split('-');
    let revision = parts.next().ok_or(SidProblem::Syntax)?;
    if revision != "1" {
        return Err(if decimal(revision, u64::from(u8::MAX)).is_ok() {
            SidProblem::Revision
        } else {
            SidProblem::Syntax
        });
    }
    let authority_text = parts.next().ok_or(SidProblem::Syntax)?;
    let authority = match authority_text.strip_prefix("0x").or_else(|| authority_text.strip_prefix("0X")) {
        Some(hex) => hexadecimal(hex)?,
        None => decimal(authority_text, AUTHORITY_LIMIT - 1)?,
    };
    let mut subs = Vec::new();
    for part in parts {
        if subs.len() == MAX_SUB_AUTHORITIES {
            return Err(SidProblem::TooManySubAuthorities);
        }
        let value = decimal(part, u64::from(u32::MAX))?;
        subs.push(u32::try_from(value).map_err(|_| SidProblem::OutOfRange)?);
    }
    Ok(build(authority, &subs))
}

/// A decimal number without sign or leading zero, at most `max`.
fn decimal(text: &str, max: u64) -> Result<u64, SidProblem> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
        return Err(SidProblem::Syntax);
    }
    // At most 20 digits can be summed without overflow checks failing late;
    // anything longer is out of range anyway.
    if text.len() > 20 {
        return Err(SidProblem::OutOfRange);
    }
    let mut value = 0u64;
    for digit in text.bytes() {
        value = value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(digit - b'0')))
            .ok_or(SidProblem::OutOfRange)?;
    }
    if value > max { Err(SidProblem::OutOfRange) } else { Ok(value) }
}

/// One to twelve hexadecimal digits (the part after `0x`).
fn hexadecimal(text: &str) -> Result<u64, SidProblem> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SidProblem::Syntax);
    }
    u64::from_str_radix(text, 16).map_err(|_| SidProblem::Syntax)
}

/// See [`UserSid::from_bytes`].
fn sid_from_bytes(bytes: &[u8]) -> Result<UserSid, SidProblem> {
    let (&revision, rest) = bytes.split_first().ok_or(SidProblem::Binary)?;
    let (&count, rest) = rest.split_first().ok_or(SidProblem::Binary)?;
    if revision != 1 {
        return Err(SidProblem::Revision);
    }
    let count = usize::from(count);
    if count > MAX_SUB_AUTHORITIES {
        return Err(SidProblem::TooManySubAuthorities);
    }
    let (authority, subs) = rest.split_at_checked(6).ok_or(SidProblem::Binary)?;
    if subs.len() != 4 * count {
        return Err(SidProblem::Binary);
    }
    let authority = authority.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    // The length is exactly 4 * count (checked above), so no remainder is dropped.
    let subs: Vec<u32> = subs.as_chunks::<4>().0.iter().map(|chunk| u32::from_le_bytes(*chunk)).collect();
    Ok(build(authority, &subs))
}

/// The value for an authority below 2^48 and at most 15 sub-authorities
/// (both checked by the callers).
fn build(authority: u64, subs: &[u32]) -> UserSid {
    let mut bytes = Vec::with_capacity(8 + 4 * subs.len());
    bytes.push(1);
    bytes.push(u8::try_from(subs.len()).unwrap_or(u8::MAX));
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in subs {
        bytes.extend_from_slice(&sub.to_le_bytes());
    }
    let mut text = if authority >> 32 == 0 { format!("S-1-{authority}") } else { format!("S-1-0x{authority:012x}") };
    for sub in subs {
        text.push('-');
        text.push_str(&sub.to_string());
    }
    UserSid { text, bytes }
}

/// The self-relative security descriptor of a user condition for `user`:
/// the binary form of `O:LSD:(A;;CC;;;<SID>)`. See *The descriptor* in the
/// [module documentation](self).
pub fn user_descriptor(user: &UserSid) -> Vec<u8> {
    let sid = user.as_bytes();
    // A `UserSid` holds at most `MAX_SID_BYTES` (68) bytes, so every size
    // below is far inside `u16`.
    let ace_size = ACE_FIXED_BYTES + sid.len();
    let acl_size = ACL_HEADER_BYTES + ace_size;
    let owner_offset = SD_HEADER_BYTES + acl_size;
    let as_u16 = |value: usize| u16::try_from(value).unwrap_or(u16::MAX);
    let as_u32 = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);

    let mut out = Vec::with_capacity(owner_offset + OWNER_LOCAL_SERVICE.len());
    out.extend_from_slice(&[SD_REVISION, 0]);
    out.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
    out.extend_from_slice(&as_u32(owner_offset).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // group
    out.extend_from_slice(&0u32.to_le_bytes()); // SACL
    out.extend_from_slice(&as_u32(SD_HEADER_BYTES).to_le_bytes()); // DACL
    out.extend_from_slice(&[ACL_REVISION, 0]);
    out.extend_from_slice(&as_u16(acl_size).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // one ACE
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&[ACCESS_ALLOWED_ACE_TYPE, 0]);
    out.extend_from_slice(&as_u16(ace_size).to_le_bytes());
    out.extend_from_slice(&MATCH_FILTER_RIGHT.to_le_bytes());
    out.extend_from_slice(sid);
    out.extend_from_slice(&OWNER_LOCAL_SERVICE);
    out
}

/// The user a descriptor read from a filter grants [`MATCH_FILTER_RIGHT`]
/// to, when it has the shape this crate gives user conditions; `None` for
/// anything else. See *The descriptor* in the [module documentation](self).
pub fn user_of_descriptor(bytes: &[u8]) -> Option<UserSid> {
    if bytes.len() > MAX_DESCRIPTOR_BYTES || bytes.len() < SD_HEADER_BYTES || bytes.first() != Some(&SD_REVISION) {
        return None;
    }
    let control = u16_at(bytes, 2)?;
    if control & SE_SELF_RELATIVE == 0 || control & SE_DACL_PRESENT == 0 {
        return None;
    }
    if control & SE_SACL_PRESENT != 0 || u32_at(bytes, 12)? != 0 {
        return None;
    }
    let dacl = usize::try_from(u32_at(bytes, 16)?).ok()?;
    if dacl < SD_HEADER_BYTES {
        return None; // a null DACL (offset 0) grants everyone everything
    }
    let acl = bytes.get(dacl..)?;
    if !matches!(acl.first(), Some(&ACL_REVISION | &ACL_REVISION_DS)) {
        return None;
    }
    let acl_size = usize::from(u16_at(acl, 2)?);
    let acl = acl.get(..acl_size)?;
    if u16_at(acl, 4)? != 1 {
        return None; // an empty DACL grants nothing; two ACEs are not ours
    }
    let ace = acl.get(ACL_HEADER_BYTES..)?;
    if ace.first() != Some(&ACCESS_ALLOWED_ACE_TYPE) || ace.get(1) != Some(&0) {
        return None;
    }
    let ace_size = usize::from(u16_at(ace, 2)?);
    let ace = ace.get(..ace_size)?;
    if u32_at(ace, 4)? != MATCH_FILTER_RIGHT {
        return None;
    }
    let sid = ace.get(ACE_FIXED_BYTES..)?;
    let count = usize::from(*sid.get(1)?);
    let sid = sid.get(..8 + 4 * count)?;
    sid_from_bytes(sid).ok()
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let raw = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([*raw.first()?, *raw.get(1)?]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([*raw.first()?, *raw.get(1)?, *raw.get(2)?, *raw.get(3)?]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made-up user SIDs of the shape Windows gives local accounts.
    const USER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const OTHER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1002";

    fn problem(text: &str) -> Option<SidProblem> {
        match UserSid::parse(text) {
            Err(WfpError::InvalidSid { reason }) => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn caps_have_the_documented_values() {
        assert_eq!(MAX_SUB_AUTHORITIES, 15);
        assert_eq!(MAX_SID_BYTES, 68);
        assert_eq!(MAX_SID_TEXT_CHARS, 184);
        assert_eq!(MATCH_FILTER_RIGHT, 1);
        let longest = format!("S-1-{}{}", AUTHORITY_LIMIT - 1, "-4294967295".repeat(MAX_SUB_AUTHORITIES));
        assert_eq!(longest.len(), MAX_SID_TEXT_CHARS);
        let sid = UserSid::parse(&longest).unwrap();
        assert_eq!(sid.as_bytes().len(), MAX_SID_BYTES);
        // The largest descriptor this crate builds stays far below the read cap.
        assert_eq!(user_descriptor(&sid).len(), 20 + 8 + 8 + MAX_SID_BYTES + 12);
        assert!(user_descriptor(&sid).len() == 116 && 116 < MAX_DESCRIPTOR_BYTES);
    }

    #[test]
    fn well_known_sids_parse_to_their_binary_form() {
        let system = UserSid::parse("S-1-5-18").unwrap();
        assert_eq!(system.as_bytes(), [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        assert_eq!(system.as_str(), "S-1-5-18");
        let everyone = UserSid::parse("S-1-1-0").unwrap();
        assert_eq!(everyone.as_bytes(), [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        let user = UserSid::parse(USER).unwrap();
        assert_eq!(user.as_str(), USER);
        assert_eq!(user.as_bytes().len(), 8 + 4 * 5);
        assert_eq!(&user.as_bytes()[8..12], &21u32.to_le_bytes());
        assert_eq!(&user.as_bytes()[24..28], &1001u32.to_le_bytes());
        // An authority with no sub-authority is a valid SID.
        assert_eq!(UserSid::parse("S-1-5").unwrap().as_bytes(), [1, 0, 0, 0, 0, 0, 0, 5]);
    }

    #[test]
    fn text_and_binary_round_trip() {
        for text in [USER, "S-1-5-18", "S-1-5-32-544", "S-1-16-12288", "S-1-0x0000ffffffff-1", "S-1-4294967295-0"] {
            let sid = UserSid::parse(text).unwrap();
            assert_eq!(UserSid::from_bytes(sid.as_bytes()).unwrap(), sid, "{text}");
            assert_eq!(UserSid::parse(sid.as_str()).unwrap(), sid, "{text}");
        }
        // Authorities of 2^32 and above are written in hexadecimal, as Windows does.
        assert_eq!(UserSid::parse("S-1-4294967296-7").unwrap().as_str(), "S-1-0x000100000000-7");
        assert_eq!(UserSid::parse("S-1-0X0000000000FF-7").unwrap().as_str(), "S-1-255-7");
        assert_eq!(UserSid::parse("S-1-0xABCDEF012345").unwrap().as_str(), "S-1-0xabcdef012345");
    }

    #[test]
    fn malformed_text_is_refused_with_its_reason() {
        assert_eq!(problem(""), Some(SidProblem::Empty));
        assert_eq!(problem(&format!("{USER}{}", "-1".repeat(80))), Some(SidProblem::TooLong));
        for syntax in [
            "s-1-5-18",
            "S1-5-18",
            "S-1",
            "S-1-",
            "S-1-5-",
            "S-1-5--18",
            "S-1-5-18-",
            "S-1-5-+18",
            "S-1-5- 18",
            "S-1-5-018",
            "S-1-05-18",
            "S-1-0x-18",
            "S-1-0x1234567890123-1",
            "S-1-5-1a",
            "S-x-5-18",
            "S-1-5-\u{0661}",
        ] {
            assert_eq!(problem(syntax), Some(SidProblem::Syntax), "{syntax:?}");
        }
        assert_eq!(problem("S-2-5-18"), Some(SidProblem::Revision));
        assert_eq!(problem("S-1-5-4294967296"), Some(SidProblem::OutOfRange));
        assert_eq!(problem("S-1-281474976710656-1"), Some(SidProblem::OutOfRange));
        assert_eq!(problem("S-1-5-99999999999999999999999"), Some(SidProblem::OutOfRange));
        let sixteen = format!("S-1-5{}", "-1".repeat(16));
        assert_eq!(problem(&sixteen), Some(SidProblem::TooManySubAuthorities));
        assert!(UserSid::parse(&format!("S-1-5{}", "-1".repeat(15))).is_ok());
        // Every refusal is a usage error, never an engine state.
        assert!(UserSid::parse("S-2-5").unwrap_err().is_usage_error());
    }

    #[test]
    fn malformed_binary_is_refused_with_its_reason() {
        let user = UserSid::parse(USER).unwrap();
        let bytes = user.as_bytes();
        let binary = |raw: &[u8]| match UserSid::from_bytes(raw) {
            Err(WfpError::InvalidSid { reason }) => Some(reason),
            _ => None,
        };
        assert_eq!(binary(&[]), Some(SidProblem::Binary));
        assert_eq!(binary(&[1]), Some(SidProblem::Binary));
        assert_eq!(binary(&bytes[..bytes.len() - 1]), Some(SidProblem::Binary));
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(binary(&longer), Some(SidProblem::Binary));
        let mut revision = bytes.to_vec();
        revision[0] = 2;
        assert_eq!(binary(&revision), Some(SidProblem::Revision));
        let mut count = vec![1, 16, 0, 0, 0, 0, 0, 5];
        count.extend(std::iter::repeat_n(0, 64));
        assert_eq!(binary(&count), Some(SidProblem::TooManySubAuthorities));
    }

    #[test]
    fn order_equality_and_serialisation_follow_the_text() {
        let user = UserSid::parse(USER).unwrap();
        let other = UserSid::parse(OTHER).unwrap();
        assert!(user < other);
        assert_ne!(user, other);
        assert_eq!(user, UserSid::from_bytes(user.as_bytes()).unwrap());
        assert_eq!(format!("{user}"), USER);
        assert_eq!(format!("{user:?}"), format!("UserSid({USER:?})"));
        assert_eq!(serde_json::to_value(&user).unwrap(), USER);
        assert_eq!(serde_json::from_value::<UserSid>(serde_json::json!(USER)).unwrap(), user);
        assert!(serde_json::from_value::<UserSid>(serde_json::json!("S-1-5-018")).is_err());
        assert_eq!(String::from(user), USER);
    }

    #[test]
    fn the_descriptor_has_the_documented_layout() {
        let user = UserSid::parse(USER).unwrap();
        let sd = user_descriptor(&user);
        let sid = user.as_bytes();
        assert_eq!(sd.len(), 20 + 8 + 8 + sid.len() + 12);
        assert_eq!(&sd[..4], &[1, 0, 0x04, 0x80], "revision 1, self-relative, DACL present");
        assert_eq!(u32_at(&sd, 4), Some(u32::try_from(20 + 8 + 8 + sid.len()).unwrap()), "owner after the DACL");
        assert_eq!((u32_at(&sd, 8), u32_at(&sd, 12), u32_at(&sd, 16)), (Some(0), Some(0), Some(20)));
        assert_eq!(&sd[20..24], &[2, 0, u8::try_from(16 + sid.len()).unwrap(), 0], "ACL revision 2 and size");
        assert_eq!(u16_at(&sd, 24), Some(1), "one ACE");
        assert_eq!(&sd[28..30], &[0, 0], "access allowed, no flags");
        assert_eq!(u16_at(&sd, 30), Some(u16::try_from(8 + sid.len()).unwrap()));
        assert_eq!(u32_at(&sd, 32), Some(MATCH_FILTER_RIGHT));
        assert_eq!(&sd[36..36 + sid.len()], sid);
        assert_eq!(&sd[36 + sid.len()..], &OWNER_LOCAL_SERVICE);
        assert_eq!(user_of_descriptor(&sd), Some(user));
    }

    /// The bytes equal Windows' own conversion of the SDDL text, so the
    /// engine receives exactly what Windows Firewall would give it.
    #[test]
    fn the_descriptor_equals_the_system_conversion_of_its_sddl() {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::PSECURITY_DESCRIPTOR;
        use windows::core::PCWSTR;

        // Not "S-1-5": Windows' SDDL parser refuses a SID without
        // sub-authorities (ERROR_INVALID_SID), although its binary form is valid.
        for text in [USER, "S-1-5-18", "S-1-5-32-544", "S-1-16-12288"] {
            let user = UserSid::parse(text).unwrap();
            let sddl = crate::ffi::to_wide_nul(&format!("O:LSD:(A;;CC;;;{text})"));
            let mut raw = PSECURITY_DESCRIPTOR::default();
            let mut size = 0u32;
            // SAFETY: `sddl` is NUL-terminated and outlives the call; both
            // out-pointers are valid.
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut raw,
                    Some(&mut size),
                )
            }
            .unwrap_or_else(|error| panic!("{text}: {error}"));
            let len = usize::try_from(size).unwrap();
            // SAFETY: on success `raw` points to a self-relative descriptor of
            // `size` bytes, alive until `LocalFree`.
            let system = unsafe { std::slice::from_raw_parts(raw.0.cast::<u8>(), len) }.to_vec();
            // SAFETY: `raw` was allocated by the conversion with LocalAlloc and is freed once.
            let _ = unsafe { LocalFree(Some(HLOCAL(raw.0))) };
            assert_eq!(user_descriptor(&user), system, "{text}");
            assert_eq!(user_of_descriptor(&system), Some(user), "{text}");
        }
    }

    #[test]
    fn foreign_descriptors_are_not_read_as_a_user_condition() {
        let user = UserSid::parse(USER).unwrap();
        let good = user_descriptor(&user);
        let spoiled = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut sd = good.clone();
            change(&mut sd);
            user_of_descriptor(&sd)
        };
        assert_eq!(spoiled(&|_| ()), Some(user.clone()));
        // Header.
        assert_eq!(spoiled(&|sd| sd[0] = 2), None, "revision");
        assert_eq!(spoiled(&|sd| sd[3] = 0), None, "not self-relative");
        assert_eq!(spoiled(&|sd| sd[2] = 0), None, "no DACL");
        assert_eq!(spoiled(&|sd| sd[2] |= 0x10), None, "SACL flag");
        assert_eq!(spoiled(&|sd| sd[12] = 20), None, "SACL offset");
        assert_eq!(spoiled(&|sd| sd[16..20].copy_from_slice(&0u32.to_le_bytes())), None, "null DACL");
        assert_eq!(spoiled(&|sd| sd[16..20].copy_from_slice(&5000u32.to_le_bytes())), None, "DACL outside");
        // ACL.
        assert_eq!(spoiled(&|sd| sd[20] = 3), None, "ACL revision");
        assert_eq!(spoiled(&|sd| sd[20] = 4), Some(user.clone()), "the DS revision is still one allowed ACE");
        assert_eq!(spoiled(&|sd| sd[24] = 0), None, "empty DACL");
        assert_eq!(spoiled(&|sd| sd[24] = 2), None, "two ACEs");
        assert_eq!(spoiled(&|sd| sd[22] = 200), None, "ACL larger than the buffer");
        assert_eq!(spoiled(&|sd| sd[22] = 12), None, "ACL too small for its ACE");
        // ACE.
        assert_eq!(spoiled(&|sd| sd[28] = 1), None, "deny ACE");
        assert_eq!(spoiled(&|sd| sd[29] = 0x02), None, "inheritance flags");
        assert_eq!(spoiled(&|sd| sd[32] = 3), None, "another mask");
        assert_eq!(spoiled(&|sd| sd[30] = 9), None, "ACE too small for its SID");
        assert_eq!(spoiled(&|sd| sd[37] = 15), None, "SID count beyond the ACE");
        // Owner and group are not looked at.
        assert_eq!(spoiled(&|sd| sd[4..8].copy_from_slice(&0u32.to_le_bytes())), Some(user.clone()));
        // Truncation at every length and oversize input.
        for len in 0..good.len() - 12 {
            assert_eq!(user_of_descriptor(&good[..len]), None, "truncated to {len}");
        }
        let mut huge = good.clone();
        huge.resize(MAX_DESCRIPTOR_BYTES + 1, 0);
        assert_eq!(user_of_descriptor(&huge), None, "beyond the cap");
        let mut padded = good;
        padded.resize(MAX_DESCRIPTOR_BYTES, 0);
        assert_eq!(user_of_descriptor(&padded), Some(user), "at the cap");
    }

    #[test]
    fn the_running_process_has_a_user() {
        let user = UserSid::of_current_process().unwrap();
        assert!(user.as_str().starts_with("S-1-"));
        assert_eq!(UserSid::parse(user.as_str()).unwrap(), user);
    }
}
