//! SIDs and security descriptors.
//!
//! # What is here
//!
//! * Text form of SIDs ([`is_sid_string`], well-known SID constants). A SID
//!   that came from the system is always carried as its string form
//!   (`S-1-5-18`); no raw `PSID` crosses this crate's public API.
//! * [`SecurityDescriptor`]: a self-relative security descriptor parsed from
//!   SDDL, owned (released with `LocalFree`), with a reader for its
//!   discretionary ACL.
//! * [`map_file_generic`]: the generic-to-specific access mapping the kernel
//!   applies to file objects, which named pipes are. It matters because for a
//!   pipe `GENERIC_WRITE` silently includes the right to create further
//!   instances of the pipe (see [`crate::pipe`]).

use std::ffi::c_void;

use windows::Win32::Foundation::HLOCAL;
use windows::Win32::Foundation::LocalFree;
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    SDDL_REVISION_1,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetSecurityDescriptorDacl, IsValidSid, LookupAccountSidW,
    PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::error::WinError;
use crate::handle::LocalMem;
use crate::util::{to_wide, wide_ptr_to_string};

/// `NT AUTHORITY\SYSTEM` (LocalSystem), the account of the installed service.
pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
/// `BUILTIN\Administrators`.
pub const SID_BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";
/// `NT AUTHORITY\INTERACTIVE`: present in tokens of interactive logons (console and RDP).
pub const SID_INTERACTIVE: &str = "S-1-5-4";
/// `NT AUTHORITY\NETWORK`: present in tokens of network logons.
pub const SID_NETWORK: &str = "S-1-5-2";

/// Resolves the token user's SID to DOMAIN\name. Never substitutes a file owner.
pub fn account_name(sid: &str) -> Option<String> {
    if !is_sid_string(sid) {
        return None;
    }
    let wide = to_wide(sid).ok()?;
    let mut raw = PSID::default();
    // SAFETY: `wide` is NUL-terminated, and the output is writable.
    unsafe { ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut raw) }.ok()?;
    // SAFETY: ConvertStringSidToSidW allocated this pointer using LocalAlloc.
    let _owned = unsafe { LocalMem::from_raw(raw.0) }?;
    let mut name_len = 0;
    let mut domain_len = 0;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: the SID is live, null output buffers request required lengths.
    let _ = unsafe { LookupAccountSidW(PCWSTR::null(), raw, None, &mut name_len, None, &mut domain_len, &mut kind) };
    if name_len == 0 || name_len > 1024 || domain_len > 1024 {
        return None;
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers are writable for their advertised lengths; SID is still alive.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            raw,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    }
    .ok()?;
    let name = crate::util::from_wide_until_nul(&name);
    let domain = crate::util::from_wide_until_nul(&domain);
    if name.is_empty() {
        None
    } else if domain.is_empty() {
        Some(name)
    } else {
        Some(format!("{domain}\\{name}"))
    }
}

#[cfg(test)]
mod account_tests {
    #[test]
    fn resolves_a_real_token_account_and_refuses_invalid_sids() {
        let token = crate::TokenInfo::current_process().unwrap();
        let name = super::account_name(&token.user_sid).expect("current process account is resolvable");
        assert!(!name.is_empty());
        assert!(!name.starts_with("S-1-"));
        assert_eq!(super::account_name("not a SID"), None);
    }
}

/// `GENERIC_READ`.
pub const GENERIC_READ: u32 = 0x8000_0000;
/// `GENERIC_WRITE`.
pub const GENERIC_WRITE: u32 = 0x4000_0000;
/// `GENERIC_EXECUTE`.
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
/// `GENERIC_ALL`.
pub const GENERIC_ALL: u32 = 0x1000_0000;
/// `FILE_GENERIC_READ`: what `GENERIC_READ` becomes on a file or pipe.
pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
/// `FILE_GENERIC_WRITE`: what `GENERIC_WRITE` becomes on a file or pipe.
/// Includes bit `0x4`, which on a pipe is [`FILE_CREATE_PIPE_INSTANCE`].
pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
/// `FILE_GENERIC_EXECUTE`.
pub const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
/// `FILE_ALL_ACCESS`.
pub const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
/// `FILE_WRITE_DATA`: the right a pipe client needs in order to write.
pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
/// `FILE_CREATE_PIPE_INSTANCE` (same bit as `FILE_APPEND_DATA`): the right to
/// create another server instance of an existing named pipe.
pub const FILE_CREATE_PIPE_INSTANCE: u32 = 0x0000_0004;

/// Most ACEs this crate will read from one ACL. An ACL is at most 64 KiB and
/// an ACE at least 16 bytes, so a valid ACL cannot hold more.
const MAX_ACES: u16 = 4096;

/// Applies the file-object generic mapping to an access mask.
///
/// Each generic bit is replaced by the specific rights the kernel substitutes
/// when the mask is used on a file or named pipe; all other bits are kept.
pub const fn map_file_generic(mask: u32) -> u32 {
    let mut mapped = mask & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if mask & GENERIC_READ != 0 {
        mapped |= FILE_GENERIC_READ;
    }
    if mask & GENERIC_WRITE != 0 {
        mapped |= FILE_GENERIC_WRITE;
    }
    if mask & GENERIC_EXECUTE != 0 {
        mapped |= FILE_GENERIC_EXECUTE;
    }
    if mask & GENERIC_ALL != 0 {
        mapped |= FILE_ALL_ACCESS;
    }
    mapped
}

/// Whether `text` has the syntax of a string SID: `S-1-` followed by the
/// identifier authority and 1 to 15 sub-authorities, all decimal.
///
/// This is a syntax check only (it does not ask the system whether the SID
/// exists). It is strict on purpose: a string that passes contains only
/// `S`, digits and `-`, so it can be embedded in SDDL without any risk of
/// injecting another ACE.
pub fn is_sid_string(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = 0usize;
    for part in rest.split('-') {
        // u32 sub-authorities have at most 10 digits; the authority may have up to 15.
        if part.is_empty() || part.len() > 15 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        parts += 1;
    }
    // identifier authority + 1..=15 sub-authorities
    (2..=16).contains(&parts)
}

/// Converts a SID owned by the system to its string form.
///
/// # Safety
///
/// `sid` must be null or point to memory that holds a SID and stays readable
/// for the duration of the call.
pub(crate) unsafe fn sid_to_string(sid: PSID) -> Result<String, WinError> {
    if sid.0.is_null() {
        return Err(WinError::Unexpected { api: "ConvertSidToStringSidW", what: "null SID" });
    }
    // SAFETY: the caller guarantees `sid` points to readable SID memory.
    if !unsafe { IsValidSid(sid) }.as_bool() {
        return Err(WinError::Unexpected { api: "IsValidSid", what: "malformed SID" });
    }
    let mut text = PWSTR::null();
    // SAFETY: `sid` was validated above; `text` receives a LocalAlloc block on success.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }
        .map_err(|error| WinError::from_win("ConvertSidToStringSidW", &error))?;
    // SAFETY: on success the system returns a LocalAlloc block that we now own.
    let block = unsafe { LocalMem::from_raw(text.0.cast::<c_void>()) }
        .ok_or(WinError::Unexpected { api: "ConvertSidToStringSidW", what: "null string on success" })?;
    // SAFETY: the block holds a NUL-terminated string and lives until `block` is dropped below.
    unsafe { wide_ptr_to_string(block.as_ptr().cast::<u16>()) }
        .ok_or(WinError::Unexpected { api: "ConvertSidToStringSidW", what: "unterminated string" })
}

/// One access-allowed or access-denied entry of a discretionary ACL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AceSummary {
    /// `true` for an access-allowed ACE, `false` for an access-denied ACE.
    pub allow: bool,
    /// The trustee, as a string SID.
    pub sid: String,
    /// The access mask exactly as stored (generic bits not yet mapped).
    pub mask: u32,
}

impl AceSummary {
    /// The mask after the file/pipe generic mapping ([`map_file_generic`]).
    pub fn file_mask(&self) -> u32 {
        map_file_generic(self.mask)
    }
}

/// A security descriptor parsed from SDDL, owned by this value.
///
/// Guarantees: the descriptor was accepted by the system's SDDL parser and is
/// released exactly once. Not guaranteed: that it expresses a sensible
/// policy; use [`SecurityDescriptor::dacl`] to inspect it.
#[derive(Debug)]
pub struct SecurityDescriptor {
    memory: LocalMem,
}

impl SecurityDescriptor {
    /// Parses SDDL (`ConvertStringSecurityDescriptorToSecurityDescriptorW`, revision 1).
    ///
    /// Fails with [`WinError::Api`] when the text is not valid SDDL or names
    /// an unknown account alias.
    pub fn from_sddl(sddl: &str) -> Result<Self, WinError> {
        let wide = to_wide(sddl)?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `wide` is NUL-terminated and outlives the call; `descriptor`
        // receives a LocalAlloc block on success.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|error| WinError::from_win("ConvertStringSecurityDescriptorToSecurityDescriptorW", &error))?;
        // SAFETY: on success the system returns a LocalAlloc block that we now own.
        let memory = unsafe { LocalMem::from_raw(descriptor.0) }.ok_or(WinError::Unexpected {
            api: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            what: "null descriptor on success",
        })?;
        Ok(Self { memory })
    }

    /// The raw descriptor, valid while `self` is alive.
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.memory.as_ptr()
    }

    /// Lists the entries of the discretionary ACL in order.
    ///
    /// Fails (rather than returning a partial list) when the descriptor has no
    /// DACL, a null DACL, or contains an ACE type other than plain
    /// access-allowed / access-denied: an audit of a policy must never be
    /// silently incomplete.
    pub fn dacl(&self) -> Result<Vec<AceSummary>, WinError> {
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut acl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is a valid block owned by `self`; the out
        // pointers are valid for writes.
        unsafe {
            GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR(self.as_ptr()), &mut present, &mut acl, &mut defaulted)
        }
        .map_err(|error| WinError::from_win("GetSecurityDescriptorDacl", &error))?;
        if !present.as_bool() || acl.is_null() {
            return Err(WinError::Unexpected {
                api: "GetSecurityDescriptorDacl",
                what: "no DACL (everyone would have full access)",
            });
        }
        // SAFETY: `acl` points into the descriptor owned by `self`, which the
        // system produced as a valid self-relative descriptor.
        let count = unsafe { (*acl).AceCount };
        if count > MAX_ACES {
            return Err(WinError::Unexpected { api: "GetSecurityDescriptorDacl", what: "implausible ACE count" });
        }
        let mut entries = Vec::with_capacity(usize::from(count));
        for index in 0..count {
            let mut ace: *mut c_void = std::ptr::null_mut();
            // SAFETY: `acl` is valid (see above) and `index` is below AceCount.
            unsafe { GetAce(acl, u32::from(index), &mut ace) }.map_err(|error| WinError::from_win("GetAce", &error))?;
            if ace.is_null() {
                return Err(WinError::Unexpected { api: "GetAce", what: "null ACE" });
            }
            // SAFETY: GetAce returned a pointer to an ACE inside the ACL; every ACE starts with an ACE_HEADER.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            let allow = match header.AceType {
                0 => true,
                1 => false,
                _ => return Err(WinError::Unexpected { api: "GetAce", what: "unsupported ACE type" }),
            };
            if usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                return Err(WinError::Unexpected { api: "GetAce", what: "ACE too small" });
            }
            let typed = ace.cast::<ACCESS_ALLOWED_ACE>();
            // SAFETY: the ACE is at least as large as ACCESS_ALLOWED_ACE (checked
            // above); allowed and denied ACEs share this layout.
            let mask = unsafe { (*typed).Mask };
            // SAFETY: the SID starts at the SidStart field, inside the ACE.
            let sid = PSID(unsafe { std::ptr::addr_of_mut!((*typed).SidStart) }.cast::<c_void>());
            // SAFETY: `sid` points into the ACE, alive while `self` is; sid_to_string validates it.
            let sid = unsafe { sid_to_string(sid) }?;
            entries.push(AceSummary { allow, sid, mask });
        }
        Ok(entries)
    }
}

/// Releases a block returned by `GetSecurityInfo` and similar APIs.
///
/// Kept separate from [`LocalMem`] construction so that the call site states
/// in one place that the block came from the system.
pub(crate) fn free_local(pointer: *mut c_void) {
    if !pointer.is_null() {
        // SAFETY: callers pass only blocks the system allocated with
        // LocalAlloc and handed to them for release.
        let _ = unsafe { LocalFree(Some(HLOCAL(pointer))) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_mapping_table() {
        assert_eq!(map_file_generic(0), 0);
        assert_eq!(map_file_generic(GENERIC_READ), FILE_GENERIC_READ);
        assert_eq!(map_file_generic(GENERIC_WRITE), FILE_GENERIC_WRITE);
        assert_eq!(map_file_generic(GENERIC_EXECUTE), FILE_GENERIC_EXECUTE);
        assert_eq!(map_file_generic(GENERIC_ALL), FILE_ALL_ACCESS);
        assert_eq!(map_file_generic(GENERIC_READ | GENERIC_WRITE), 0x0012_019F);
        // Specific bits pass through untouched.
        assert_eq!(map_file_generic(0x0012_019B), 0x0012_019B);
        assert_eq!(map_file_generic(GENERIC_READ | FILE_WRITE_DATA), 0x0012_008B);
    }

    #[test]
    fn generic_write_carries_the_create_instance_right() {
        // The trap this crate's pipe policy exists to avoid.
        assert_ne!(map_file_generic(GENERIC_WRITE) & FILE_CREATE_PIPE_INSTANCE, 0);
        assert_eq!(map_file_generic(GENERIC_READ) & FILE_CREATE_PIPE_INSTANCE, 0);
    }

    #[test]
    fn sid_syntax() {
        for good in
            ["S-1-5-18", "S-1-5-32-544", "S-1-5-21-1004336348-1177238915-682003330-1001", "S-1-16-12288", "S-1-1-0"]
        {
            assert!(is_sid_string(good), "{good}");
        }
        for bad in [
            "",
            "S-1-5",
            "S-1-",
            "S-1-5-",
            "S-2-5-18",
            "s-1-5-18",
            "S-1-5-18 ",
            " S-1-5-18",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5--18",
            "S-1-5-0x12",
            "S-1-5-1234567890123456",
            "BA",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
        ] {
            assert!(!is_sid_string(bad), "{bad:?}");
        }
        // Exactly 15 sub-authorities is the maximum.
        assert!(is_sid_string("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15"));
    }

    #[test]
    fn sddl_round_trip_and_dacl_walk() {
        let descriptor = SecurityDescriptor::from_sddl("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x12019b;;;IU)").unwrap();
        let dacl = descriptor.dacl().unwrap();
        assert_eq!(
            dacl,
            vec![
                AceSummary { allow: false, sid: SID_NETWORK.to_string(), mask: GENERIC_ALL },
                AceSummary { allow: true, sid: SID_LOCAL_SYSTEM.to_string(), mask: GENERIC_ALL },
                AceSummary { allow: true, sid: SID_INTERACTIVE.to_string(), mask: 0x0012_019B },
            ]
        );
        assert_eq!(dacl[1].file_mask(), FILE_ALL_ACCESS);
    }

    #[test]
    fn sddl_generic_write_is_stored_generic() {
        let descriptor = SecurityDescriptor::from_sddl("D:(A;;GRGW;;;IU)").unwrap();
        let dacl = descriptor.dacl().unwrap();
        assert_eq!(dacl.len(), 1);
        assert_eq!(dacl[0].mask, GENERIC_READ | GENERIC_WRITE);
        assert_ne!(dacl[0].file_mask() & FILE_CREATE_PIPE_INSTANCE, 0);
    }

    #[test]
    fn bad_sddl_is_an_error() {
        assert!(matches!(SecurityDescriptor::from_sddl("this is not sddl"), Err(WinError::Api { .. })));
        assert!(matches!(
            SecurityDescriptor::from_sddl("D:(A;;GA;;;S-1-5-18\0)"),
            Err(WinError::InvalidArgument { .. })
        ));
    }

    #[test]
    fn descriptor_without_dacl_is_refused() {
        let descriptor = SecurityDescriptor::from_sddl("O:SY").unwrap();
        assert!(matches!(descriptor.dacl(), Err(WinError::Unexpected { .. })));
    }

    #[test]
    fn null_sid_is_an_error() {
        // SAFETY: a null SID is explicitly allowed by the function contract.
        assert!(unsafe { sid_to_string(PSID(std::ptr::null_mut())) }.is_err());
    }
}
