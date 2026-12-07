//! Process-object access control and startup exploit mitigations.
//!
//! Call once, before worker threads and third-party components start. The
//! essential DACL is applied and read back; a failure is returned to the
//! caller. Mitigations have separate, explicit outcomes, including unsupported
//! operating-system policies. This changes only the calling process.
//!
//! SYSTEM retains full access. Administrators may query limited process facts,
//! read its descriptor and wait for exit. OWNER RIGHTS suppresses the owner's
//! implicit WRITE_DAC without a deny ACE that would also block SYSTEM. Handles
//! already issued before startup are not revoked. SeDebugPrivilege and kernel
//! access are outside the protection provided by this DACL.

use serde::Serialize;
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT, SetSecurityInfo};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
};
use windows::Win32::System::SystemServices::PROCESS_MITIGATION_DEP_POLICY;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_MITIGATION_POLICY,
    PROCESS_QUERY_INFORMATION, ProcessASLRPolicy, ProcessDEPPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, SetProcessMitigationPolicy,
};
use windows::core::BOOL;

use crate::security::{AceSummary, SecurityDescriptor, sid_to_string};
use crate::{OwnedHandle, WinError};

/// Query-limited, read-control and synchronize; no memory, injection or write rights.
pub const OBSERVER_PROCESS_ACCESS: u32 = 0x0012_1000;
/// OW is OWNER RIGHTS, not CREATOR OWNER. Its presence removes implicit WRITE_DAC.
pub const PROCESS_DACL_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00121000;;;BA)(A;;RC;;;OW)";
/// Safe for all kernel-object types: no object-specific bits whose meaning
/// could change between a process, thread, event or mutex.
pub const DEFAULT_DACL_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00120000;;;BA)(A;;RC;;;OW)";
/// Query + duplicate + read-control, without altering the primary token's state.
pub const TOKEN_DACL_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x0002000A;;;BA)(A;;RC;;;OW)";
/// SYSTEM's token must never become duplicable by an administrative observer.
pub const SERVICE_TOKEN_DACL_SDDL: &str = "D:P(A;;GA;;;SY)(A;;0x00020008;;;BA)(A;;RC;;;OW)";

fn token_sddl(is_system: bool) -> &'static str {
    if is_system { SERVICE_TOKEN_DACL_SDDL } else { TOKEN_DACL_SDDL }
}

/// The service has no JIT. UI and developer profiles preserve object defaults
/// needed by Windows child-process and shell initialization. A SYSTEM service
/// can use strict defaults without that compatibility issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Service,
    Ui,
    /// Elevated developer console: keep the token's ordinary object defaults so
    /// requireAdministrator canary children can acquire their startup token.
    /// Process, primary-token, existing-thread and service mitigations still apply.
    DeveloperService,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mitigation {
    Dep,
    Aslr,
    ExtensionPoints,
    ImageLoad,
    DynamicCode,
}

impl Mitigation {
    fn native(self) -> PROCESS_MITIGATION_POLICY {
        match self {
            Self::Dep => ProcessDEPPolicy,
            Self::Aslr => ProcessASLRPolicy,
            Self::ExtensionPoints => ProcessExtensionPointDisablePolicy,
            Self::ImageLoad => ProcessImageLoadPolicy,
            Self::DynamicCode => ProcessDynamicCodePolicy,
        }
    }

    fn required_flags(self) -> u32 {
        match self {
            Self::Dep | Self::ExtensionPoints | Self::DynamicCode => 1,
            // Bottom-up and forced relocation. High entropy is established by
            // the 64-bit PE's HIGH_ENTROPY_VA flag at process creation, not by a
            // setter after entry. Preserve any pre-existing stricter flags.
            Self::Aslr => 3,
            // No remote images, no low-integrity images, prefer System32.
            Self::ImageLoad => 7,
        }
    }

    fn forbidden_flags(self) -> u32 {
        match self {
            // No thread opt-out and no remote downgrade of ACG.
            Self::DynamicCode => 6,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationState {
    Applied,
    AlreadyEnabled,
    Unsupported,
    Failed,
    /// A read-only inspection observed the requested effective protection.
    Verified,
}

/// An operation failure, suitable for a structured startup diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyError {
    pub stage: &'static str,
    pub code: Option<u32>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MitigationReport {
    pub policy: Mitigation,
    pub requested_flags: u32,
    pub observed_flags: Option<u32>,
    pub state: MitigationState,
    pub error: Option<PolicyError>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProcessProtectionReport {
    pub profile: Profile,
    pub pid: u32,
    pub owner_sid: String,
    pub dacl_verified: bool,
    /// None when the UI/developer profile deliberately preserves object defaults.
    pub default_dacl_verified: Option<bool>,
    pub current_thread_dacl_verified: bool,
    pub token_dacl_verified: bool,
    pub mitigations: Vec<MitigationReport>,
}

impl ProcessProtectionReport {
    /// Every requested policy was read back, not merely accepted by a setter.
    pub fn fully_verified(&self) -> bool {
        let defaults_match_profile = match self.profile {
            Profile::Service => self.default_dacl_verified == Some(true),
            Profile::Ui | Profile::DeveloperService => self.default_dacl_verified.is_none(),
        };
        self.dacl_verified
            && defaults_match_profile
            && self.current_thread_dacl_verified
            && self.token_dacl_verified
            && self.mitigations.iter().all(|entry| {
                matches!(
                    entry.state,
                    MitigationState::Applied | MitigationState::AlreadyEnabled | MitigationState::Verified
                )
            })
    }
}

fn policies(profile: Profile) -> Vec<Mitigation> {
    let mut policies = vec![Mitigation::Dep, Mitigation::Aslr, Mitigation::ExtensionPoints, Mitigation::ImageLoad];
    if profile != Profile::Ui {
        policies.push(Mitigation::DynamicCode);
    }
    policies
}

/// Protects the calling process. A required DACL failure is always an error.
///
/// Does not impersonate, enable privileges, modify another process, or change
/// machine policy. Callers must enforce their startup elevation requirement.
pub fn apply_current(profile: Profile) -> Result<ProcessProtectionReport, WinError> {
    if !crate::token::is_privileged_process()? {
        return Err(WinError::Api { api: "self_protection::apply_current", code: 5 });
    }
    // SAFETY: GetCurrentProcess returns the calling process pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    threads::protect_current_and_future_threads(profile == Profile::Service)?;
    set_dacl(process, PROCESS_DACL_SDDL)?;
    let (owner_sid, dacl_verified) = read_dacl(process)?;
    if !dacl_verified {
        return Err(WinError::Unexpected { api: "GetSecurityInfo", what: "process protection DACL readback mismatch" });
    }
    let default_dacl_verified =
        if profile == Profile::Service { Some(threads::default_dacl_verified(process)?) } else { None };
    let current_thread_dacl_verified = threads::current_thread_verified()?;
    if default_dacl_verified == Some(false) || !current_thread_dacl_verified {
        return Err(WinError::Unexpected { api: "self_protection", what: "thread protection readback mismatch" });
    }
    threads::protect_primary_token()?;
    let token_dacl_verified = threads::token_dacl_verified(process)?;
    if !token_dacl_verified {
        return Err(WinError::Unexpected { api: "GetSecurityInfo", what: "primary token DACL readback mismatch" });
    }
    let mitigations = policies(profile).into_iter().map(|policy| apply_policy(process, policy)).collect();
    Ok(ProcessProtectionReport {
        profile,
        pid: std::process::id(),
        owner_sid,
        dacl_verified,
        default_dacl_verified,
        current_thread_dacl_verified,
        token_dacl_verified,
        mitigations,
    })
}

/// Reads the calling process's effective DACL and requested mitigation policies.
pub fn inspect_current(profile: Profile) -> Result<ProcessProtectionReport, WinError> {
    // SAFETY: current process pseudo handle, borrowed for the duration of this call.
    inspect_handle(unsafe { GetCurrentProcess() }, std::process::id(), profile)
}

/// Reads another process without memory access. GetProcessMitigationPolicy
/// requires QUERY_INFORMATION, so inspecting a protected process this way is
/// restricted to SYSTEM (or an independently authorized debug caller). Ordinary
/// administrators can still read its DACL using OBSERVER_PROCESS_ACCESS.
pub fn inspect_process(pid: u32, profile: Profile) -> Result<ProcessProtectionReport, WinError> {
    if pid & crate::process::PID_ALIAS_BITS != 0 {
        return Err(WinError::AliasedPid { pid });
    }
    // SAFETY: requests no memory, injection or mutation access, non-inheritable.
    let raw =
        unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(OBSERVER_PROCESS_ACCESS) | PROCESS_QUERY_INFORMATION, false, pid) }
            .map_err(|error| WinError::from_win("OpenProcess", &error))?;
    // SAFETY: OpenProcess returned a newly owned handle.
    let process = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "OpenProcess", what: "null handle on success" })?;
    inspect_handle(process.as_raw(), pid, profile)
}

fn inspect_handle(process: HANDLE, pid: u32, profile: Profile) -> Result<ProcessProtectionReport, WinError> {
    let (owner_sid, dacl_verified) = read_dacl(process)?;
    let mitigations = policies(profile)
        .into_iter()
        .map(|policy| match query_flags(process, policy) {
            Ok(flags) => report_readback(policy, flags, MitigationState::Verified),
            Err(error) => report_error(policy, "query", error, None),
        })
        .collect();
    let default_dacl_verified =
        if profile == Profile::Service { Some(threads::default_dacl_verified(process)?) } else { None };
    let token_dacl_verified = threads::token_dacl_verified(process)?;
    let current_thread_dacl_verified = if pid == std::process::id() {
        threads::current_thread_verified()?
    } else {
        // The remote caller does not know which thread was the startup thread.
        // Do not claim a current-thread check for another process.
        false
    };
    Ok(ProcessProtectionReport {
        profile,
        pid,
        owner_sid,
        dacl_verified,
        default_dacl_verified,
        current_thread_dacl_verified,
        token_dacl_verified,
        mitigations,
    })
}

fn set_dacl(process: HANDLE, sddl: &str) -> Result<(), WinError> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut acl = std::ptr::null_mut::<ACL>();
    // SAFETY: descriptor owns the parsed security descriptor; outputs are writable.
    unsafe {
        GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR(descriptor.as_ptr()), &mut present, &mut acl, &mut defaulted)
    }
    .map_err(|error| WinError::from_win("GetSecurityDescriptorDacl", &error))?;
    if !present.as_bool() || acl.is_null() {
        return Err(WinError::Unexpected { api: "GetSecurityDescriptorDacl", what: "missing process DACL" });
    }
    // SAFETY: borrowed pseudo handle for current process, valid ACL alive through
    // the call. Does not change owner, SACL, privileges or any other object.
    let status = unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(acl),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(WinError::win32("SetSecurityInfo", status));
    }
    Ok(())
}

fn read_dacl(process: HANDLE) -> Result<(String, bool), WinError> {
    read_dacl_as(process, PROCESS_DACL_SDDL, true)
}

fn read_dacl_as(process: HANDLE, sddl: &str, require_protected: bool) -> Result<(String, bool), WinError> {
    let mut owner = PSID::default();
    let mut raw = PSECURITY_DESCRIPTOR::default();
    // SAFETY: process has READ_CONTROL; system allocates the descriptor and
    // returns pointers into it. All output locations are writable.
    let status = unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut raw),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(WinError::win32("GetSecurityInfo", status));
    }
    // SAFETY: successful GetSecurityInfo returned a newly owned LocalAlloc block.
    let memory = unsafe { crate::handle::LocalMem::from_raw(raw.0) }
        .ok_or(WinError::Unexpected { api: "GetSecurityInfo", what: "null descriptor on success" })?;
    // SAFETY: owner points into memory, which remains alive throughout conversion.
    let owner = unsafe { sid_to_string(owner) }?;
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: security descriptor is valid; output locations are writable.
    unsafe { GetSecurityDescriptorControl(raw, &mut control, &mut revision) }
        .map_err(|error| WinError::from_win("GetSecurityDescriptorControl", &error))?;
    // Serialize through the system parser to reuse the strict bounded ACE reader.
    let dacl = descriptor_aces(raw)?;
    let expected = SecurityDescriptor::from_sddl(sddl)?.dacl()?;
    drop(memory);
    let generic_all =
        if sddl == TOKEN_DACL_SDDL || sddl == SERVICE_TOKEN_DACL_SDDL { 0x000F_01FF } else { 0x001F_FFFF };
    Ok((
        owner,
        (!require_protected || control & SE_DACL_PROTECTED.0 != 0) && exact_dacl_as(&dacl, &expected, generic_all),
    ))
}

fn descriptor_aces(raw: PSECURITY_DESCRIPTOR) -> Result<Vec<AceSummary>, WinError> {
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{ACE_HEADER, GetAce, IsValidAcl};
    use windows::core::PWSTR;
    let mut acl = std::ptr::null_mut::<ACL>();
    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    // SAFETY: raw is a valid live descriptor; all output locations are writable.
    unsafe { GetSecurityDescriptorDacl(raw, &mut present, &mut acl, &mut defaulted) }
        .map_err(|error| WinError::from_win("GetSecurityDescriptorDacl", &error))?;
    // SAFETY: null is checked first; ACL points into a valid descriptor.
    if !present.as_bool() || acl.is_null() || !unsafe { IsValidAcl(acl) }.as_bool() {
        return Err(WinError::Unexpected { api: "GetSecurityDescriptorDacl", what: "missing or invalid DACL" });
    }
    // SAFETY: validated ACL header remains alive through this function.
    let count = unsafe { (*acl).AceCount };
    if count > 4096 {
        return Err(WinError::Unexpected { api: "GetAce", what: "implausible ACE count" });
    }
    for index in 0..count {
        let mut ace = std::ptr::null_mut();
        // SAFETY: validated ACL and bounded index; writable output pointer.
        unsafe { GetAce(acl, u32::from(index), &mut ace) }.map_err(|error| WinError::from_win("GetAce", &error))?;
        if ace.is_null() {
            return Err(WinError::Unexpected { api: "GetAce", what: "null ACE" });
        }
        // SAFETY: GetAce returned an ACE with at least an ACE_HEADER.
        let header = unsafe { *ace.cast::<ACE_HEADER>() };
        if header.AceFlags != 0 {
            return Err(WinError::Unexpected { api: "GetAce", what: "unexpected process or thread ACE flags" });
        }
    }
    let mut text = PWSTR::null();
    // SAFETY: valid live descriptor and writable output pointer; system allocates text.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            raw,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(|error| WinError::from_win("ConvertSecurityDescriptorToStringSecurityDescriptorW", &error))?;
    // SAFETY: API returned a newly owned LocalAlloc text block.
    let memory = unsafe { crate::handle::LocalMem::from_raw(text.0.cast()) }.ok_or(WinError::Unexpected {
        api: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        what: "null string on success",
    })?;
    // SAFETY: string is NUL-terminated and valid while memory is alive.
    let text = unsafe { crate::util::wide_ptr_to_string(memory.as_ptr().cast()) }.ok_or(WinError::Unexpected {
        api: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        what: "invalid string",
    })?;
    SecurityDescriptor::from_sddl(&text)?.dacl()
}

fn exact_dacl(actual: &[AceSummary], expected: &[AceSummary]) -> bool {
    exact_dacl_as(actual, expected, 0x001F_FFFF)
}

fn exact_dacl_as(actual: &[AceSummary], expected: &[AceSummary], generic_all: u32) -> bool {
    // Kernel objects may expand GENERIC_ALL to PROCESS_ALL_ACCESS on assignment.
    actual.len() == expected.len()
        && actual.iter().zip(expected).all(|(a, b)| {
            let mapped = |mask| if mask == crate::security::GENERIC_ALL { generic_all } else { mask };
            a.allow == b.allow && a.sid == b.sid && mapped(a.mask) == mapped(b.mask)
        })
}

fn query_flags(process: HANDLE, policy: Mitigation) -> Result<u32, WinError> {
    if policy == Mitigation::Dep {
        let mut value = PROCESS_MITIGATION_DEP_POLICY::default();
        // SAFETY: exact DEP structure and size; process is the current pseudo
        // handle or a real handle explicitly opened with QUERY_INFORMATION.
        unsafe {
            GetProcessMitigationPolicy(process, policy.native(), (&raw mut value).cast(), std::mem::size_of_val(&value))
        }
        .map_err(|error| WinError::from_win("GetProcessMitigationPolicy", &error))?;
        // SAFETY: all union fields are representations of the same initialized DWORD.
        Ok(unsafe { value.Anonymous.Flags })
    } else {
        // These four native PROCESS_MITIGATION_* structures contain exactly one
        // DWORD Flags union, with the same size/alignment as this initialized u32.
        let mut flags = 0u32;
        // SAFETY: exact DWORD-sized buffer for these policies; writable and live.
        unsafe {
            GetProcessMitigationPolicy(process, policy.native(), (&raw mut flags).cast(), std::mem::size_of_val(&flags))
        }
        .map_err(|error| WinError::from_win("GetProcessMitigationPolicy", &error))?;
        Ok(flags)
    }
}

fn set_flags(policy: Mitigation, flags: u32) -> Result<(), WinError> {
    if policy == Mitigation::Dep {
        let mut value = PROCESS_MITIGATION_DEP_POLICY::default();
        value.Anonymous.Flags = flags;
        value.Permanent = true;
        // SAFETY: exact initialized DEP structure, size and lifetime.
        unsafe { SetProcessMitigationPolicy(policy.native(), (&raw const value).cast(), std::mem::size_of_val(&value)) }
            .map_err(|error| WinError::from_win("SetProcessMitigationPolicy", &error))
    } else {
        // SAFETY: exact DWORD flags buffer for ASLR, extension, image-load and ACG.
        unsafe { SetProcessMitigationPolicy(policy.native(), (&raw const flags).cast(), std::mem::size_of_val(&flags)) }
            .map_err(|error| WinError::from_win("SetProcessMitigationPolicy", &error))
    }
}

fn matches_policy(policy: Mitigation, flags: u32) -> bool {
    flags & policy.required_flags() == policy.required_flags() && flags & policy.forbidden_flags() == 0
}

fn apply_policy(process: HANDLE, policy: Mitigation) -> MitigationReport {
    let before = match query_flags(process, policy) {
        Ok(flags) => flags,
        Err(error) => return report_error(policy, "query_before", error, None),
    };
    if matches_policy(policy, before) {
        return report_readback(policy, before, MitigationState::AlreadyEnabled);
    }
    let requested = (before | policy.required_flags()) & !policy.forbidden_flags();
    if let Err(error) = set_flags(policy, requested) {
        return report_error(policy, "set", error, Some(before));
    }
    match query_flags(process, policy) {
        Ok(flags) => report_readback(policy, flags, MitigationState::Applied),
        Err(error) => report_error(policy, "query_after", error, None),
    }
}

fn report_readback(policy: Mitigation, flags: u32, state: MitigationState) -> MitigationReport {
    let error = (!matches_policy(policy, flags)).then(|| PolicyError {
        stage: "readback",
        code: None,
        detail: "effective policy does not contain all required protections".to_owned(),
    });
    MitigationReport {
        policy,
        requested_flags: policy.required_flags(),
        observed_flags: Some(flags),
        state: if error.is_some() { MitigationState::Failed } else { state },
        error,
    }
}

fn report_error(
    policy: Mitigation,
    stage: &'static str,
    error: WinError,
    observed_flags: Option<u32>,
) -> MitigationReport {
    let code = error.win32_code();
    // Unsupported API/policy is distinct from access denial or an actual failure.
    let state =
        if matches!(code, Some(50 | 87 | 120)) { MitigationState::Unsupported } else { MitigationState::Failed };
    MitigationReport {
        policy,
        requested_flags: policy.required_flags(),
        observed_flags,
        state,
        error: Some(PolicyError { stage, code, detail: error.to_string() }),
    }
}

#[cfg(test)]
mod tests;
mod threads;
