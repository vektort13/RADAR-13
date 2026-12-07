//! Default descriptors are private to this process's primary token. Set before
//! worker creation, then cover threads already created during native startup.
use super::*;
use windows::Win32::Security::{
    GetTokenInformation, InitializeSecurityDescriptor, SECURITY_DESCRIPTOR, SetSecurityDescriptorDacl,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TOKEN_QUERY, TokenDefaultDacl,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Threading::{
    GetCurrentThread, GetProcessIdOfThread, OpenProcessToken, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
};

fn token(process: HANDLE, adjust: bool) -> Result<OwnedHandle, WinError> {
    let mut raw = HANDLE::default();
    let access = if adjust { TOKEN_QUERY | TOKEN_ADJUST_DEFAULT } else { TOKEN_QUERY };
    // SAFETY: valid process handle and writable token output; non-inheritable.
    unsafe { OpenProcessToken(process, access, &mut raw) }
        .map_err(|error| WinError::from_win("OpenProcessToken", &error))?;
    // SAFETY: returned newly owned token handle.
    unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "OpenProcessToken", what: "null token on success" })
}

pub(super) fn protect_primary_token() -> Result<(), WinError> {
    // SAFETY: borrowed current process pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    if token_dacl_verified(process)? {
        return Ok(());
    }
    let token = token_with_control(process, true)?;
    let sddl = token_sddl(crate::TokenInfo::from_token(&token)?.is_system);
    set_dacl(token.as_raw(), sddl).map_err(|error| context(error, "SetSecurityInfo(primary token)"))?;
    if !read_dacl_as(token.as_raw(), sddl, true)?.1 {
        return Err(WinError::Unexpected { api: "GetSecurityInfo", what: "primary token DACL readback mismatch" });
    }
    Ok(())
}

pub(super) fn token_dacl_verified(process: HANDLE) -> Result<bool, WinError> {
    let token = token_with_control(process, false)?;
    let sddl = token_sddl(crate::TokenInfo::from_token(&token)?.is_system);
    read_dacl_as(token.as_raw(), sddl, true).map(|(_, verified)| verified)
}

fn token_with_control(process: HANDLE, writable: bool) -> Result<OwnedHandle, WinError> {
    use windows::Win32::Security::TOKEN_ACCESS_MASK;
    let mut raw = HANDLE::default();
    let mask = if writable { 0x60008 } else { 0x20008 };
    // SAFETY: exact query/read-control rights (and WRITE_DAC only at startup);
    // does not adjust token privileges, groups, session or owner.
    unsafe { OpenProcessToken(process, TOKEN_ACCESS_MASK(mask), &mut raw) }
        .map_err(|error| WinError::from_win("OpenProcessToken(security)", &error))?;
    // SAFETY: newly returned owned token handle.
    unsafe { OwnedHandle::from_raw(raw) }.ok_or(WinError::Unexpected { api: "OpenProcessToken", what: "null token" })
}

pub(super) fn protect_current_and_future_threads(protect_default: bool) -> Result<(), WinError> {
    // SAFETY: current process/thread pseudo handles are valid and borrowed.
    let process = unsafe { GetCurrentProcess() };
    // An idempotent second invocation need not reopen startup threads with
    // WRITE_DAC after their descriptors have already been restricted.
    if (!protect_default || default_dacl_verified(process)?) && current_thread_verified()? {
        return Ok(());
    }
    if protect_default {
        let descriptor = SecurityDescriptor::from_sddl(DEFAULT_DACL_SDDL)?;
        let mut present = BOOL(0);
        let mut defaulted = BOOL(0);
        let mut acl = std::ptr::null_mut();
        // SAFETY: descriptor is valid and all outputs are writable.
        unsafe {
            GetSecurityDescriptorDacl(PSECURITY_DESCRIPTOR(descriptor.as_ptr()), &mut present, &mut acl, &mut defaulted)
        }
        .map_err(|error| WinError::from_win("GetSecurityDescriptorDacl", &error))?;
        if !present.as_bool() || acl.is_null() {
            return Err(WinError::Unexpected { api: "GetSecurityDescriptorDacl", what: "missing default DACL" });
        }
        let token = token(process, true)?;
        let value = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
        // SAFETY: changes only this process's primary-token default ACL. System
        // copies the validated live ACL; privileges, groups and owner are unchanged.
        unsafe {
            SetTokenInformation(
                token.as_raw(),
                TokenDefaultDacl,
                (&raw const value).cast(),
                std::mem::size_of_val(&value) as u32,
            )
        }
        .map_err(|error| WinError::from_win("SetTokenInformation(TokenDefaultDacl)", &error))?;
        if !default_dacl_verified(process)? {
            return Err(WinError::Unexpected { api: "GetTokenInformation", what: "default DACL readback mismatch" });
        }
    }
    // SAFETY: borrowed current thread pseudo handle.
    set_dacl(unsafe { GetCurrentThread() }, DEFAULT_DACL_SDDL)
        .map_err(|error| context(error, "SetSecurityInfo(current thread)"))?;
    harden_existing_threads()?;
    Ok(())
}

pub(super) fn current_thread_verified() -> Result<bool, WinError> {
    // SAFETY: current thread pseudo handle is valid for readback.
    read_dacl_as(unsafe { GetCurrentThread() }, DEFAULT_DACL_SDDL, false).map(|(_, verified)| verified)
}

pub(super) fn default_dacl_verified(process: HANDLE) -> Result<bool, WinError> {
    let token = token(process, false)?;
    let mut needed = 0u32;
    // SAFETY: size query with writable required-length output.
    let _ = unsafe { GetTokenInformation(token.as_raw(), TokenDefaultDacl, None, 0, &mut needed) };
    if needed < std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32 || needed > 65_536 {
        return Err(WinError::Unexpected { api: "GetTokenInformation", what: "invalid default DACL length" });
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: aligned buffer writable for required length and stable output pointer.
    unsafe {
        GetTokenInformation(token.as_raw(), TokenDefaultDacl, Some(buffer.as_mut_ptr().cast()), needed, &mut needed)
    }
    .map_err(|error| WinError::from_win("GetTokenInformation(TokenDefaultDacl)", &error))?;
    // SAFETY: system initialized a TOKEN_DEFAULT_DACL at the aligned start.
    let acl = unsafe { (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    if acl.is_null() {
        return Ok(false);
    }
    let start = buffer.as_ptr() as usize;
    let end = start + std::mem::size_of_val(buffer.as_slice());
    let address = acl as usize;
    if address < start || address.checked_add(std::mem::size_of::<ACL>()).is_none_or(|limit| limit > end) {
        return Err(WinError::Unexpected { api: "GetTokenInformation", what: "default DACL outside buffer" });
    }
    // SAFETY: header is within the buffer (bounds checked above).
    let length = usize::from(unsafe { (*acl).AclSize });
    if length < std::mem::size_of::<ACL>() || address.checked_add(length).is_none_or(|limit| limit > end) {
        return Err(WinError::Unexpected { api: "GetTokenInformation", what: "invalid default DACL extent" });
    }
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let raw = PSECURITY_DESCRIPTOR((&raw mut descriptor).cast());
    // SAFETY: writable native descriptor of exact structure size and version1.
    unsafe { InitializeSecurityDescriptor(raw, 1) }
        .map_err(|error| WinError::from_win("InitializeSecurityDescriptor", &error))?;
    // SAFETY: ACL stays alive in buffer through descriptor_aces; initialized SD.
    unsafe { SetSecurityDescriptorDacl(raw, true, Some(acl), false) }
        .map_err(|error| WinError::from_win("SetSecurityDescriptorDacl", &error))?;
    let actual = descriptor_aces(raw)?;
    let expected = SecurityDescriptor::from_sddl(DEFAULT_DACL_SDDL)?.dacl()?;
    Ok(exact_dacl(&actual, &expected))
}

fn harden_existing_threads() -> Result<(), WinError> {
    // SAFETY: creates a read-only system thread inventory snapshot.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .map_err(|error| WinError::from_win("CreateToolhelp32Snapshot", &error))?;
    // SAFETY: newly owned snapshot handle.
    let snapshot = unsafe { OwnedHandle::from_raw(raw) }
        .ok_or(WinError::Unexpected { api: "CreateToolhelp32Snapshot", what: "null snapshot" })?;
    let mut entry = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
    // SAFETY: live snapshot and writable structure with exact advertised size.
    let mut next = unsafe { Thread32First(snapshot.as_raw(), &mut entry) };
    let mut seen = 0usize;
    let mut owned = 0usize;
    loop {
        if let Err(error) = next {
            let error = WinError::from_win("Thread32First/Next", &error);
            if error.win32_code() == Some(18) {
                break;
            }
            return Err(error);
        }
        seen += 1;
        if seen > 262_144 {
            return Err(WinError::Unexpected { api: "Thread32Next", what: "thread inventory cap exceeded" });
        }
        if entry.th32OwnerProcessID == std::process::id() {
            owned += 1;
            if owned > 4096 {
                return Err(WinError::Unexpected { api: "Thread32Next", what: "startup thread cap exceeded" });
            }
            harden_startup_thread(entry.th32ThreadID)?;
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        // SAFETY: valid snapshot and exact-size output structure.
        next = unsafe { Thread32Next(snapshot.as_raw(), &mut entry) };
    }
    Ok(())
}

fn harden_startup_thread(tid: u32) -> Result<(), WinError> {
    use windows::Win32::System::Threading::THREAD_ACCESS_RIGHTS;
    // SAFETY: request security-descriptor change only for a thread inventoried
    // as belonging to this process; identity is rechecked before mutation.
    let opened = unsafe { OpenThread(THREAD_ACCESS_RIGHTS(0x60000) | THREAD_QUERY_LIMITED_INFORMATION, false, tid) };
    let raw = match opened {
        Ok(raw) => raw,
        Err(error) => {
            let error = WinError::from_win("OpenThread", &error);
            if error.win32_code() == Some(87) {
                return Ok(());
            } // exited
            if error.win32_code() != Some(5) {
                return Err(error);
            }
            // A thread already created under the protected default has no
            // QUERY_LIMITED/WRITE_DAC grant. Inspect RC only, never mutate it.
            // SAFETY: read-control only, against the inventoried thread ID.
            let raw = match unsafe { OpenThread(THREAD_ACCESS_RIGHTS(0x20000), false, tid) } {
                Ok(raw) => raw,
                Err(error) => {
                    let error = WinError::from_win("OpenThread(READ_CONTROL)", &error);
                    if error.win32_code() == Some(87) {
                        return Ok(());
                    }
                    return Err(error);
                }
            };
            // SAFETY: newly returned owned handle.
            let thread = unsafe { OwnedHandle::from_raw(raw) }
                .ok_or(WinError::Unexpected { api: "OpenThread", what: "null handle" })?;
            if read_dacl_as(thread.as_raw(), DEFAULT_DACL_SDDL, false)?.1 {
                return Ok(());
            }
            return Err(error);
        }
    };
    // SAFETY: newly returned owned handle.
    let thread =
        unsafe { OwnedHandle::from_raw(raw) }.ok_or(WinError::Unexpected { api: "OpenThread", what: "null handle" })?;
    // SAFETY: live handle with QUERY_LIMITED_INFORMATION, no memory access.
    let owner_pid = unsafe { GetProcessIdOfThread(thread.as_raw()) };
    if owner_pid == 0 {
        return Err(WinError::last("GetProcessIdOfThread"));
    }
    if owner_pid != std::process::id() {
        return Ok(());
    } // TID reused; do not touch
    if read_dacl_as(thread.as_raw(), DEFAULT_DACL_SDDL, false)?.1 {
        return Ok(());
    }
    let descriptor = SecurityDescriptor::from_sddl(DEFAULT_DACL_SDDL)?;
    // SAFETY: the handle has WRITE_DAC and its PID was verified above; descriptor
    // is live, valid, and only changes this process's thread DACL.
    unsafe {
        windows::Win32::Security::SetKernelObjectSecurity(
            thread.as_raw(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR(descriptor.as_ptr()),
        )
    }
    .map_err(|error| WinError::from_win("SetKernelObjectSecurity(startup thread)", &error))?;
    if !read_dacl_as(thread.as_raw(), DEFAULT_DACL_SDDL, true)?.1 {
        return Err(WinError::Unexpected { api: "GetSecurityInfo", what: "startup thread DACL readback mismatch" });
    }
    Ok(())
}

fn context(error: WinError, name: &'static str) -> WinError {
    match error {
        WinError::Api { code, .. } => WinError::Api { api: name, code },
        other => other,
    }
}
