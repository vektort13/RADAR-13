//! `r13-probe env`: the facts about this machine that decide whether the
//! matrix can be built and how its result is to be read.
//!
//! Collected, each from one documented source:
//!
//! | fact | source |
//! |---|---|
//! | build, UBR, display version, edition | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`: `CurrentBuildNumber`, `UBR`, `DisplayVersion`, `EditionID` |
//! | architecture | `GetNativeSystemInfo` (`wProcessorArchitecture`) |
//! | Secure Boot | `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`, `UEFISecureBootEnabled` (absent: not reported, typically legacy BIOS) |
//! | code integrity, HVCI, VBS | `NtQuerySystemInformation(SystemCodeIntegrityInformation)`: `CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED` (memory integrity enforced), `..._HVCI_IUM_ENABLED` (isolated user mode, i.e. VBS with the secure kernel running) |
//! | elevation | `GetTokenInformation(TokenElevation)` of the probe's own token |
//! | interactive session | `ProcessIdToSessionId` of the probe: not session 0 |
//! | providers registered | key `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{GUID}` exists for Win32k and Kernel-Process |
//!
//! Nothing that identifies the machine or the user is collected: no computer
//! name, user name, SID, domain or installed software.
//!
//! # Suitability
//!
//! [`EnvFacts::problems`] lists what prevents a live run: not elevated, in
//! session 0, or a provider not registered. `r13-probe` exits with 3 when the
//! list is not empty (`env`, `run`, `matrix`).
//!
//! # What it does NOT prove
//!
//! * A registered publisher key does not prove that the provider writes the
//!   events (steps 2..=5 decide that).
//! * The VBS flag is the isolated-user-mode bit of the code-integrity options:
//!   it says the secure kernel is running, not which VBS services are
//!   configured. The lab's earlier record used `Win32_DeviceGuard` instead.

use std::ffi::c_void;

use serde::{Deserialize, Serialize};
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemCodeIntegrityInformation};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW, RegOpenKeyExW,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64, SYSTEM_INFO,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, OpenProcessToken};
use windows::Win32::System::WindowsProgramming::{
    CODEINTEGRITY_OPTION_ENABLED, CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED,
    CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED, CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED,
    CODEINTEGRITY_OPTION_TESTSIGN, CODEINTEGRITY_OPTION_UMCI_ENABLED, SYSTEM_CODEINTEGRITY_INFORMATION,
};
use windows::core::PCWSTR;

use r13_etw::{kernel_process, win32k};

/// Longest registry string read, in bytes (version strings are a few dozen).
pub const MAX_REG_STRING_BYTES: u32 = 512;

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const SECURE_BOOT_STATE: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
const PUBLISHERS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers";

/// Code-integrity state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIntegrity {
    /// Kernel code integrity on.
    pub enabled: bool,
    /// Test signing on.
    pub test_signing: bool,
    /// User-mode code integrity (WDAC) on.
    pub umci: bool,
    /// HVCI (memory integrity) enforced.
    pub hvci: bool,
    /// HVCI in audit mode.
    pub hvci_audit: bool,
    /// Isolated user mode: VBS with the secure kernel running.
    pub vbs: bool,
}

impl CodeIntegrity {
    /// Decodes `CodeIntegrityOptions`.
    pub const fn from_options(options: u32) -> Self {
        Self {
            enabled: options & CODEINTEGRITY_OPTION_ENABLED != 0,
            test_signing: options & CODEINTEGRITY_OPTION_TESTSIGN != 0,
            umci: options & CODEINTEGRITY_OPTION_UMCI_ENABLED != 0,
            hvci: options & CODEINTEGRITY_OPTION_HVCI_KMCI_ENABLED != 0,
            hvci_audit: options & CODEINTEGRITY_OPTION_HVCI_KMCI_AUDITMODE_ENABLED != 0,
            vbs: options & CODEINTEGRITY_OPTION_HVCI_IUM_ENABLED != 0,
        }
    }
}

/// Registration of the two providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Providers {
    /// Microsoft-Windows-Win32k.
    pub win32k: bool,
    /// Microsoft-Windows-Kernel-Process.
    pub kernel_process: bool,
}

/// The environment facts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFacts {
    /// `CurrentBuildNumber`.
    pub build: Option<u32>,
    /// `UBR` (update build revision).
    pub ubr: Option<u32>,
    /// `DisplayVersion`, for example `25H2`.
    pub display_version: Option<String>,
    /// `EditionID`, for example `Professional`.
    pub edition: Option<String>,
    /// Native architecture: `x64`, `arm64`, `x86` or `other`.
    pub architecture: String,
    /// Architecture the probe was built for.
    pub probe_architecture: String,
    /// `UEFISecureBootEnabled`; `None` when not reported.
    pub secure_boot: Option<bool>,
    /// Code-integrity options; `None` when the query failed.
    pub code_integrity: Option<CodeIntegrity>,
    /// The probe's token is elevated.
    pub elevated: Option<bool>,
    /// The probe runs outside session 0.
    pub interactive_session: Option<bool>,
    /// Provider registration.
    pub providers: Providers,
}

impl EnvFacts {
    /// `<build>.<ubr>`, the name of the results directory; `unknown` without both.
    pub fn build_label(&self) -> String {
        match (self.build, self.ubr) {
            (Some(b), Some(u)) => format!("{b}.{u}"),
            _ => "unknown".to_string(),
        }
    }

    /// What prevents a live run; empty when nothing does.
    pub fn problems(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.elevated != Some(true) {
            out.push("the probe is not elevated (run it as administrator)");
        }
        if self.interactive_session != Some(true) {
            out.push("the probe does not run in an interactive session");
        }
        if !self.providers.win32k {
            out.push("Microsoft-Windows-Win32k is not registered");
        }
        if !self.providers.kernel_process {
            out.push("Microsoft-Windows-Kernel-Process is not registered");
        }
        out
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_dword(subkey: &str, value: &str) -> Option<u32> {
    let (k, v) = (wide(subkey), wide(value));
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: both names are NUL-terminated UTF-16 buffers alive for the call;
    // `data` is a writable u32 and `size` holds its size in bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast::<c_void>()),
            Some(&raw mut size),
        )
    };
    (status == ERROR_SUCCESS).then_some(data)
}

fn reg_string(subkey: &str, value: &str) -> Option<String> {
    let (k, v) = (wide(subkey), wide(value));
    let mut buffer = vec![0u16; (MAX_REG_STRING_BYTES / 2) as usize];
    let mut size = MAX_REG_STRING_BYTES;
    // SAFETY: the names are NUL-terminated UTF-16 buffers alive for the call;
    // `buffer` is writable for `size` bytes. A longer value fails with
    // ERROR_MORE_DATA and nothing is read.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(k.as_ptr()),
            PCWSTR(v.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            Some(&raw mut size),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let units = (size as usize / 2).min(buffer.len());
    let text = buffer.get(..units)?;
    let end = text.iter().position(|&u| u == 0).unwrap_or(text.len());
    String::from_utf16(text.get(..end)?).ok()
}

fn reg_key_exists(subkey: &str) -> bool {
    let k = wide(subkey);
    let mut key = HKEY::default();
    // SAFETY: the name is a NUL-terminated UTF-16 buffer; `key` receives the
    // handle, which is closed below when the call succeeded.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(k.as_ptr()), None, KEY_READ, &raw mut key) };
    if status != ERROR_SUCCESS {
        return false;
    }
    // SAFETY: `key` was opened above and is closed exactly once.
    let _ = unsafe { RegCloseKey(key) };
    true
}

fn publisher_registered(guid: r13_etw::Guid) -> bool {
    // Guid's Display has no braces; the publisher keys have them.
    reg_key_exists(&format!("{PUBLISHERS}\\{{{guid}}}"))
}

fn architecture() -> String {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is a writable SYSTEM_INFO; the function only fills it.
    unsafe { GetNativeSystemInfo(&raw mut info) };
    // SAFETY: GetNativeSystemInfo filled the structure; both members of the
    // union are plain integers, so reading this one is always defined.
    let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    match arch {
        PROCESSOR_ARCHITECTURE_AMD64 => "x64".to_string(),
        PROCESSOR_ARCHITECTURE_ARM64 => "arm64".to_string(),
        a if a.0 == 0 => "x86".to_string(),
        _ => "other".to_string(),
    }
}

fn code_integrity() -> Option<CodeIntegrity> {
    let size = std::mem::size_of::<SYSTEM_CODEINTEGRITY_INFORMATION>() as u32;
    let mut info = SYSTEM_CODEINTEGRITY_INFORMATION { Length: size, CodeIntegrityOptions: 0 };
    let mut returned = 0u32;
    // SAFETY: the buffer is a SYSTEM_CODEINTEGRITY_INFORMATION with Length set,
    // as the class requires, writable for `size` bytes.
    let status = unsafe {
        NtQuerySystemInformation(
            SystemCodeIntegrityInformation,
            (&raw mut info).cast::<c_void>(),
            size,
            &raw mut returned,
        )
    };
    (status.0 >= 0).then(|| CodeIntegrity::from_options(info.CodeIntegrityOptions))
}

fn elevated() -> Option<bool> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process is always valid;
    // `token` receives a new handle that is closed below.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) }.ok()?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: `token` is open with TOKEN_QUERY; the buffer is a TOKEN_ELEVATION
    // of the size passed.
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast::<c_void>()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &raw mut returned,
        )
    };
    // SAFETY: `token` was opened above and is closed exactly once.
    let _ = unsafe { CloseHandle(token) };
    result.ok().map(|()| elevation.TokenIsElevated != 0)
}

fn interactive_session() -> Option<bool> {
    let mut session = 0u32;
    // SAFETY: the PID is the caller's own; `session` is a writable u32.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &raw mut session) }.ok()?;
    Some(session != 0)
}

/// Collects the facts (live).
pub fn collect() -> EnvFacts {
    EnvFacts {
        build: reg_string(CURRENT_VERSION, "CurrentBuildNumber").and_then(|s| s.trim().parse().ok()),
        ubr: reg_dword(CURRENT_VERSION, "UBR"),
        display_version: reg_string(CURRENT_VERSION, "DisplayVersion"),
        edition: reg_string(CURRENT_VERSION, "EditionID"),
        architecture: architecture(),
        probe_architecture: std::env::consts::ARCH.to_string(),
        secure_boot: reg_dword(SECURE_BOOT_STATE, "UEFISecureBootEnabled").map(|v| v != 0),
        code_integrity: code_integrity(),
        elevated: elevated(),
        interactive_session: interactive_session(),
        providers: Providers {
            win32k: publisher_registered(win32k::PROVIDER),
            kernel_process: publisher_registered(kernel_process::PROVIDER),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_integrity_bits() {
        let ci = CodeIntegrity::from_options(0x1 | 0x400 | 0x2000);
        assert!(ci.enabled && ci.hvci && ci.vbs && !ci.test_signing && !ci.umci && !ci.hvci_audit);
        assert_eq!(CodeIntegrity::from_options(0), CodeIntegrity::from_options(0x8000_0000));
    }

    fn facts() -> EnvFacts {
        EnvFacts {
            build: Some(26200),
            ubr: Some(9974),
            display_version: Some("25H2".into()),
            edition: None,
            architecture: "x64".into(),
            probe_architecture: "x86_64".into(),
            secure_boot: Some(true),
            code_integrity: None,
            elevated: Some(true),
            interactive_session: Some(true),
            providers: Providers { win32k: true, kernel_process: true },
        }
    }

    #[test]
    fn label_and_problems() {
        let mut f = facts();
        assert_eq!(f.build_label(), "26200.9974");
        assert!(f.problems().is_empty());
        f.elevated = None;
        f.providers.win32k = false;
        f.ubr = None;
        assert_eq!(f.problems().len(), 2);
        assert_eq!(f.build_label(), "unknown");
    }

    /// Live: reads this machine. Needs no elevation.
    #[test]
    fn live_facts_are_readable() {
        let f = collect();
        assert!(f.build.is_some() && f.ubr.is_some(), "{f:?}");
        assert!(f.providers.win32k && f.providers.kernel_process, "{f:?}");
        assert!(f.code_integrity.is_some_and(|ci| ci.enabled), "{f:?}");
        assert!(f.elevated.is_some() && f.interactive_session == Some(true), "{f:?}");
    }
}
