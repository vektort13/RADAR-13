use super::*;

#[test]
fn policy_dacl_has_no_mutating_admin_or_owner_grants() {
    let entries = SecurityDescriptor::from_sddl(PROCESS_DACL_SDDL).unwrap().dacl().unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|entry| entry.allow));
    assert_eq!(entries[0], AceSummary { allow: true, sid: "S-1-5-18".into(), mask: crate::security::GENERIC_ALL });
    assert_eq!(entries[1], AceSummary { allow: true, sid: "S-1-5-32-544".into(), mask: OBSERVER_PROCESS_ACCESS });
    assert_eq!(entries[2], AceSummary { allow: true, sid: "S-1-3-4".into(), mask: 0x0002_0000 });
    let mutation_or_memory = 0x000C_0BFB;
    assert_eq!(entries[1].mask & mutation_or_memory, 0);
    assert_eq!(entries[2].mask & mutation_or_memory, 0);
    let mut altered = entries.clone();
    altered[1].mask |= 0x20;
    assert!(!exact_dacl(&altered, &entries));
    altered = entries.clone();
    altered.push(AceSummary { allow: true, sid: "S-1-1-0".into(), mask: 0x20 });
    assert!(!exact_dacl(&altered, &entries));
}

#[test]
fn profiles_preserve_webview_jit_and_require_strict_service_acg() {
    assert!(!policies(Profile::Ui).contains(&Mitigation::DynamicCode));
    assert!(policies(Profile::Service).contains(&Mitigation::DynamicCode));
    assert!(policies(Profile::DeveloperService).contains(&Mitigation::DynamicCode));
    assert!(matches_policy(Mitigation::DynamicCode, 1));
    assert!(!matches_policy(Mitigation::DynamicCode, 3));
    assert!(!matches_policy(Mitigation::DynamicCode, 5));
    assert!(!matches_policy(Mitigation::ImageLoad, 3));
    assert!(matches_policy(Mitigation::ImageLoad, 7));
}

#[test]
fn only_actual_readback_is_success_and_unsupported_is_distinct() {
    let mismatch = report_readback(Mitigation::ImageLoad, 3, MitigationState::Applied);
    assert_eq!(mismatch.state, MitigationState::Failed);
    assert_eq!(mismatch.error.unwrap().stage, "readback");
    let unsupported = report_error(Mitigation::DynamicCode, "set", WinError::Api { api: "test", code: 87 }, Some(0));
    assert_eq!(unsupported.state, MitigationState::Unsupported);
    let denied = report_error(Mitigation::DynamicCode, "set", WinError::Api { api: "test", code: 5 }, Some(0));
    assert_eq!(denied.state, MitigationState::Failed);
}

#[test]
fn policy_buffer_layout_matches_windows_structures() {
    use windows::Win32::System::SystemServices::{
        PROCESS_MITIGATION_ASLR_POLICY, PROCESS_MITIGATION_DYNAMIC_CODE_POLICY,
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY, PROCESS_MITIGATION_IMAGE_LOAD_POLICY,
    };
    assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_ASLR_POLICY>(), std::mem::size_of::<u32>());
    assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_DYNAMIC_CODE_POLICY>(), std::mem::size_of::<u32>());
    assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY>(), std::mem::size_of::<u32>());
    assert_eq!(std::mem::size_of::<PROCESS_MITIGATION_IMAGE_LOAD_POLICY>(), std::mem::size_of::<u32>());
}

#[test]
fn protection_refuses_inherit_only_or_inherited_ace_flags() {
    for sddl in ["D:(A;OIIO;GA;;;SY)", "D:(A;ID;GA;;;SY)"] {
        let descriptor = SecurityDescriptor::from_sddl(sddl).unwrap();
        assert!(descriptor_aces(PSECURITY_DESCRIPTOR(descriptor.as_ptr())).is_err(), "{sddl}");
    }
}

#[test]
fn requested_default_protection_cannot_be_silently_omitted() {
    let report = ProcessProtectionReport {
        profile: Profile::Service,
        pid: 0,
        owner_sid: "S-1-5-18".into(),
        dacl_verified: true,
        default_dacl_verified: None,
        current_thread_dacl_verified: true,
        token_dacl_verified: true,
        mitigations: vec![],
    };
    assert!(!report.fully_verified(), "service requires an actual default DACL readback");
}

/// Parent never changes its own DACL or policies. Each irreversible profile is
/// isolated in a dedicated test-process invocation, with a bounded wait.
#[test]
#[ignore = "requires an elevated administrator; changes only short-lived child processes"]
fn protected_profiles_pass_in_disposable_child_processes() {
    assert!(crate::token::is_privileged_process().unwrap());
    let parent_default = default_acl_snapshot();
    for profile in ["service", "ui", "user_owner", "developer_service"] {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "self_protection::tests::child_process_policy_probe", "--nocapture"])
            .env("R13_PROTECTION_TEST_CHILD", profile)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{profile} child exited with {status}");
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{profile} child exceeded deadline");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    assert_eq!(default_acl_snapshot(), parent_default, "child default ACL changes must not affect the parent token");
}

#[test]
fn child_process_policy_probe() {
    let Ok(profile) = std::env::var("R13_PROTECTION_TEST_CHILD") else {
        return;
    };
    let user_owner = profile == "user_owner";
    let profile = match profile.as_str() {
        "service" => Profile::Service,
        "developer_service" => Profile::DeveloperService,
        "ui" | "user_owner" => Profile::Ui,
        _ => panic!("invalid child profile"),
    };
    if user_owner {
        set_disposable_process_owner_to_user();
    }
    let primary_for_test = std::sync::Arc::new(preopen_test_primary());
    let before = inspect_current(profile).unwrap();
    let report = apply_current(profile).unwrap();
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(before.owner_sid, report.owner_sid, "startup must preserve owner");
    assert!(report.fully_verified(), "{report:?}");
    assert!(inspect_current(profile).unwrap().fully_verified());
    assert!(apply_current(profile).unwrap().fully_verified(), "startup guard is idempotent");
    assert!(crate::TokenInfo::current_process().is_ok(), "own token queries remain usable");
    assert_open_rights_without_debug_privilege(&primary_for_test);
    assert_thread_rights_without_debug_privilege(&primary_for_test);
    let worker_primary = primary_for_test.clone();
    let worker = std::thread::spawn(move || {
        if profile == Profile::Service {
            assert!(threads::current_thread_verified().unwrap(), "new threads must start protected");
            assert_thread_rights_without_debug_privilege(&worker_primary);
        }
        let event = crate::handle::Event::new_manual(false).unwrap();
        event.set().unwrap();
        event.reset().unwrap();
        assert!(crate::TokenInfo::current_process().is_ok());
    });
    worker.join().unwrap();
    if user_owner {
        assert_user_owner_cannot_rewrite_dacl();
    }
    // Creating a child remains available to both profiles; no policy is applied
    // to the test runner or parent shell. The child probe exits immediately.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "self_protection::tests::no_op_child"])
        .env_remove("R13_PROTECTION_TEST_CHILD")
        .status()
        .unwrap();
    assert!(status.success());
    if profile == Profile::DeveloperService {
        assert_elevated_canary_launches();
    }
    if profile == Profile::Ui && !user_owner {
        assert_shell_child_can_query_its_token();
    }
    if profile != Profile::Ui {
        assert_dynamic_code_is_blocked();
    }
}

#[test]
fn no_op_child() {}

fn assert_open_rights_without_debug_privilege(token: &OwnedHandle) {
    use windows::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf,
    };
    use windows::Win32::System::Threading::OpenProcessToken;
    let mut raw = HANDLE::default();
    // SAFETY: creates an in-process token with privileged bypasses removed;
    // no account, host token, security policy or other process is changed.
    unsafe { CreateRestrictedToken(token.as_raw(), DISABLE_MAX_PRIVILEGE, None, None, None, &mut raw) }.unwrap();
    // SAFETY: newly returned owned token handle.
    let restricted = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: restores this disposable child's thread after impersonation.
            unsafe { RevertToSelf() }.unwrap();
        }
    }
    // SAFETY: live queryable token; only this disposable child thread impersonates.
    unsafe { ImpersonateLoggedOnUser(restricted.as_raw()) }.unwrap();
    let _revert = Revert;
    // SAFETY: read-only limited access to this child process's PID.
    let observed =
        unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(OBSERVER_PROCESS_ACCESS), false, std::process::id()) }.unwrap();
    // SAFETY: returned owned process handle.
    let process = unsafe { OwnedHandle::from_raw(observed) }.unwrap();
    use windows::Win32::Security::TOKEN_ACCESS_MASK;
    for right in [0x1, 0x20, 0x40, 0x80, 0x100, 0x40000, 0x80000] {
        let mut raw = HANDLE::default();
        // SAFETY: access check for this disposable child's primary token only.
        let result = unsafe { OpenProcessToken(process.as_raw(), TOKEN_ACCESS_MASK(right), &mut raw) };
        if result.is_ok() {
            // SAFETY: close newly returned owned token handle before failure.
            drop(unsafe { OwnedHandle::from_raw(raw) });
        }
        assert!(result.is_err(), "primary token mutation right 0x{right:X} granted");
        assert_eq!(WinError::from_win("OpenProcessToken", &result.unwrap_err()).win32_code(), Some(5));
    }
    let mut raw = HANDLE::default();
    // SAFETY: checks duplication of this child's token without changing it.
    let duplicate = unsafe { OpenProcessToken(process.as_raw(), TOKEN_ACCESS_MASK(0x2), &mut raw) };
    if duplicate.is_ok() {
        // SAFETY: newly returned owned token handle.
        drop(unsafe { OwnedHandle::from_raw(raw) });
    }
    assert_eq!(
        duplicate.is_ok(),
        !crate::TokenInfo::from_token(token).unwrap().is_system,
        "SYSTEM primary token must never be duplicable by BA"
    );
    for right in [0x1, 0x2, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800, 0x40000, 0x80000] {
        // SAFETY: the API tests access rights to this disposable child only.
        let opened = unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(right), false, std::process::id()) };
        match opened {
            Ok(handle) => {
                // SAFETY: returned owned handle, close before failing assertion.
                drop(unsafe { OwnedHandle::from_raw(handle) });
                panic!("mutation/memory right 0x{right:X} was granted");
            }
            Err(error) => {
                assert_eq!(WinError::from_win("OpenProcess", &error).win32_code(), Some(5), "right {right:X}")
            }
        }
    }
}

fn set_disposable_process_owner_to_user() {
    use windows::Win32::Security::GetSecurityDescriptorOwner;
    let info = crate::TokenInfo::current_process().unwrap();
    let descriptor = SecurityDescriptor::from_sddl(&format!("O:{}", info.user_sid)).unwrap();
    let mut owner = PSID::default();
    let mut defaulted = BOOL(0);
    // SAFETY: valid parsed descriptor and writable output pointers.
    unsafe { GetSecurityDescriptorOwner(PSECURITY_DESCRIPTOR(descriptor.as_ptr()), &mut owner, &mut defaulted) }
        .unwrap();
    // SAFETY: current child still has its original DACL; assigning its own user
    // as owner requires no privileged bypass and changes no other process.
    // SAFETY: current child still has its original DACL; own user is a valid owner.
    let status = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(owner),
            None,
            None,
            None,
        )
    };
    assert_eq!(status, ERROR_SUCCESS);
}

fn assert_user_owner_cannot_rewrite_dacl() {
    use windows::Win32::Security::{
        CreateRestrictedToken, ImpersonateLoggedOnUser, LUA_TOKEN, RevertToSelf, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::OpenProcessToken;
    let mut raw = HANDLE::default();
    // SAFETY: live current pseudo handle and writable token output.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) }.unwrap();
    // SAFETY: newly returned owned token handle.
    let token = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
    let mut raw = HANDLE::default();
    // SAFETY: creates a filtered token with BA deny-only and admin privileges
    // removed, while preserving the user SID that owns this child process.
    unsafe { CreateRestrictedToken(token.as_raw(), LUA_TOKEN, None, None, None, &mut raw) }.unwrap();
    // SAFETY: newly returned owned token handle.
    let limited = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: restores only this child's temporary thread impersonation.
            unsafe { RevertToSelf() }.unwrap();
        }
    }
    // SAFETY: live filtered token, impersonation is scoped by the guard.
    unsafe { ImpersonateLoggedOnUser(limited.as_raw()) }.unwrap();
    let _revert = Revert;
    // OWNER RIGHTS grants RC only. This succeeds only because the filtered
    // token still owns the process; there is no ordinary-user allow ACE.
    // SAFETY: read-only request to this disposable child's own PID.
    let read = unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(0x20000), false, std::process::id()) }.unwrap();
    // SAFETY: newly returned owned handle.
    drop(unsafe { OwnedHandle::from_raw(read) });
    for right in [0x40000, 0x80000, 0x10, 0x20, 0x1000] {
        // SAFETY: only an access check, against this disposable child.
        let result = unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(right), false, std::process::id()) };
        match result {
            Ok(handle) => {
                // SAFETY: close newly returned handle before failing.
                drop(unsafe { OwnedHandle::from_raw(handle) });
                panic!("filtered owner gained forbidden right 0x{right:X}");
            }
            Err(error) => assert_eq!(WinError::from_win("OpenProcess", &error).win32_code(), Some(5)),
        }
    }
}

fn assert_dynamic_code_is_blocked() {
    use windows::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE, VirtualAlloc};
    // SAFETY: requests a fresh page without reading or executing returned memory;
    // ACG must reject it, so no allocation should be returned.
    let address = unsafe { VirtualAlloc(None, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
    assert!(address.is_null(), "ACG permitted executable allocation");
    let error = WinError::last("VirtualAlloc");
    assert_eq!(error.win32_code(), Some(1655), "{error}");
}

fn assert_thread_rights_without_debug_privilege(token: &OwnedHandle) {
    use windows::Win32::Security::{
        CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, RevertToSelf,
    };
    use windows::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_ACCESS_RIGHTS};
    let mut raw = HANDLE::default();
    // SAFETY: a temporary child-local token, with privileged bypasses removed.
    unsafe { CreateRestrictedToken(token.as_raw(), DISABLE_MAX_PRIVILEGE, None, None, None, &mut raw) }.unwrap();
    // SAFETY: newly returned owned token handle.
    let restricted = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: restores this test child's thread after scoped impersonation.
            unsafe { RevertToSelf() }.unwrap();
        }
    }
    // SAFETY: live impersonation token; guard restores the calling thread.
    unsafe { ImpersonateLoggedOnUser(restricted.as_raw()) }.unwrap();
    let _revert = Revert;
    // SAFETY: current-thread ID query does not access another thread.
    let tid = unsafe { GetCurrentThreadId() };
    for right in [0x1, 0x2, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100, 0x200, 0x400, 0x40000, 0x80000] {
        // SAFETY: this checks access only to the disposable child's own thread.
        let result = unsafe { OpenThread(THREAD_ACCESS_RIGHTS(right), false, tid) };
        match result {
            Ok(raw) => {
                // SAFETY: newly returned handle is closed before assertion failure.
                drop(unsafe { OwnedHandle::from_raw(raw) });
                panic!("dangerous thread right 0x{right:X} granted");
            }
            Err(error) => assert_eq!(WinError::from_win("OpenThread", &error).win32_code(), Some(5)),
        }
    }
}

fn preopen_test_primary() -> OwnedHandle {
    use windows::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
    use windows::Win32::System::Threading::OpenProcessToken;
    let mut raw = HANDLE::default();
    // SAFETY: retained only by a disposable test child to model a verified
    // administrative observer after the primary token's DACL is restricted.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) }.unwrap();
    // SAFETY: newly returned owned token handle.
    unsafe { OwnedHandle::from_raw(raw) }.unwrap()
}

fn default_acl_snapshot() -> Vec<u8> {
    use windows::Win32::Security::{GetTokenInformation, TOKEN_DEFAULT_DACL, TOKEN_QUERY, TokenDefaultDacl};
    use windows::Win32::System::Threading::OpenProcessToken;
    let mut raw = HANDLE::default();
    // SAFETY: current process pseudo handle and writable output.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }.unwrap();
    // SAFETY: newly returned owned handle.
    let token = unsafe { OwnedHandle::from_raw(raw) }.unwrap();
    let mut needed = 0u32;
    // SAFETY: size query with writable output.
    let _ = unsafe { GetTokenInformation(token.as_raw(), TokenDefaultDacl, None, 0, &mut needed) };
    assert!((8..65_536).contains(&needed));
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: aligned output buffer is writable for the system-required length.
    unsafe {
        GetTokenInformation(token.as_raw(), TokenDefaultDacl, Some(buffer.as_mut_ptr().cast()), needed, &mut needed)
    }
    .unwrap();
    // SAFETY: system initialized the aligned structure and its in-buffer ACL.
    let acl = unsafe { (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    if acl.is_null() {
        return vec![];
    }
    // SAFETY: system returned this valid ACL within buffer, which stays alive.
    unsafe { std::slice::from_raw_parts(acl.cast::<u8>(), usize::from((*acl).AclSize)) }.to_vec()
}

fn assert_elevated_canary_launches() {
    use std::process::Stdio;
    let exe =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/package/release/radar13-service.exe");
    assert!(exe.is_file(), "build the packaged service candidate before this ignored live test");
    let mut child = std::process::Command::new(exe)
        .arg("__canary-clipboard")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "elevated manifest canary failed: {status}");
            break;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("elevated manifest canary exceeded timeout");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn assert_shell_child_can_query_its_token() {
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    use windows::Win32::System::Threading::{GetExitCodeProcess, TerminateProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::core::{PCWSTR, w};
    let mut system = [0u16; 512];
    // SAFETY: writable system-directory buffer, fixed capacity.
    let length = unsafe { GetSystemDirectoryW(Some(&mut system)) } as usize;
    assert!(length > 0 && length < system.len());
    let image = format!("{}\\WindowsPowerShell\\v1.0\\powershell.exe", String::from_utf16(&system[..length]).unwrap());
    let output = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../target/self-defense-shell-token-{}.txt", std::process::id()));
    let output = output.parent().unwrap().canonicalize().unwrap().join(output.file_name().unwrap());
    let script = format!(
        "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"try {{ [IO.File]::WriteAllText('{}',[Security.Principal.WindowsIdentity]::GetCurrent().Name); exit 0 }} catch {{ [IO.File]::WriteAllText('{}',($_ | Out-String)); exit 9 }}\"",
        output.display(),
        output.display()
    );
    let image: Vec<u16> = image.encode_utf16().chain([0]).collect();
    let parameters: Vec<u16> = script.encode_utf16().chain([0]).collect();
    // SAFETY: initializes COM on this test-child thread only.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok().unwrap();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: w!("open"),
        lpFile: PCWSTR(image.as_ptr()),
        lpParameters: PCWSTR(parameters.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: launches only a fixed hidden system-PowerShell token-query probe,
    // with no URL/network/UI and a writable output path inside target.
    let result = unsafe { ShellExecuteExW(&mut info) };
    // SAFETY: balances this thread's successful CoInitializeEx call.
    unsafe { CoUninitialize() };
    result.unwrap();
    // SAFETY: NOCLOSEPROCESS returns an owned process handle on executable launch.
    let process = unsafe { OwnedHandle::from_raw(info.hProcess) }.expect("shell returned child handle");
    // SAFETY: live child handle and bounded wait.
    let wait = unsafe { WaitForSingleObject(process.as_raw(), 10_000) };
    if wait != windows::Win32::Foundation::WAIT_OBJECT_0 {
        // SAFETY: terminates only the fixed disposable probe that this test created.
        let _ = unsafe { TerminateProcess(process.as_raw(), 1) };
        panic!("hidden shell token probe did not complete");
    }
    let mut code = 0;
    // SAFETY: live signaled child process and writable exit code output.
    unsafe { GetExitCodeProcess(process.as_raw(), &mut code) }.unwrap();
    let text = std::fs::read_to_string(&output).unwrap_or_else(|error| format!("output unavailable: {error}"));
    println!("SHELL_TOKEN_PROBE exit={code} output={text:?}");
    assert_eq!(code, 0);
    assert!(!text.is_empty());
}
