//! Read-only SCM driver inventory. No process or telemetry events are synthesized.
use super::identity::IdentityCache;
use crate::core::Input;
use r13_model::{AppCategory, AppIdentity};
use std::collections::BTreeMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::SyncSender,
};
use std::time::Duration;
use windows::Win32::System::Services::*;
use windows::core::{PCWSTR, PWSTR};

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: this handle is owned here and closed once.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn driver_path(raw: &str, windows: &str) -> Option<String> {
    let raw = raw.trim().trim_matches('"');
    let raw = raw.strip_prefix(r"\??\").unwrap_or(raw);
    let lower = raw.to_ascii_lowercase();
    let path = if lower.starts_with(r"\systemroot\") {
        format!("{windows}\\{}", &raw[12..])
    } else if lower.starts_with(r"%systemroot%\") {
        format!("{windows}\\{}", &raw[13..])
    } else if lower.starts_with(r"system32\") {
        format!("{windows}\\{raw}")
    } else {
        raw.to_string()
    };
    if path.as_bytes().get(1) == Some(&b':') || path.starts_with(r"\\") { Some(path) } else { None }
}

fn config_path(manager: SC_HANDLE, name: PWSTR) -> Option<String> {
    // SAFETY: the SCM name is NUL terminated and its inventory buffer remains alive.
    let service = Handle(unsafe { OpenServiceW(manager, PCWSTR(name.0), SERVICE_QUERY_CONFIG) }.ok()?);
    let mut needed = 0;
    // SAFETY: null buffer probes the required size.
    let _ = unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) };
    if needed == 0 || needed > 64 * 1024 {
        return None;
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    let pointer = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: aligned buffer is writable for `needed` bytes, and outlives every field access.
    unsafe { QueryServiceConfigW(service.0, Some(pointer), needed, &mut needed) }.ok()?;
    // SAFETY: success initializes the config and its string points inside the live buffer.
    let raw = unsafe { (*pointer).lpBinaryPathName.to_string() }.ok()?;
    driver_path(&raw, &std::env::var("SystemRoot").ok()?)
}

fn snapshot(cache: &IdentityCache, stop: &AtomicBool) -> Option<Vec<AppIdentity>> {
    // SAFETY: local SCM, enumeration and config-query access only.
    let manager = Handle(
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT) }
            .ok()?,
    );
    let mut buffer = vec![0u64; 256 * 1024 / 8];
    let mut needed = 0;
    let mut returned = 0;
    let mut resume = 0;
    // SAFETY: byte view spans the aligned allocation and remains alive throughout parsing.
    let view = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<u8>(), buffer.len() * 8) };
    // SAFETY: valid SCM, bounded output buffer and writable counters.
    unsafe {
        EnumServicesStatusExW(
            manager.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            Some(view),
            &mut needed,
            &mut returned,
            Some(&mut resume),
            PCWSTR::null(),
        )
    }
    .ok()?;
    if returned as usize * size_of::<ENUM_SERVICE_STATUS_PROCESSW>() > buffer.len() * 8 {
        return None;
    }
    // SAFETY: success returned this many aligned entries, checked to fit above.
    let entries = unsafe {
        std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), returned as usize)
    };
    let mut apps = BTreeMap::new();
    for entry in entries.iter().take(1024) {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        let Some(path) = config_path(manager.0, entry.lpServiceName) else { continue };
        let mut app = cache.identify_with(&path, r13_winsec::file::identify);
        app.category = Some(AppCategory::Driver);
        app.component_running = match entry.ServiceStatusProcess.dwCurrentState {
            SERVICE_RUNNING => Some(true),
            SERVICE_STOPPED => Some(false),
            _ => None,
        };
        // SAFETY: SCM owns this NUL-terminated name inside the live buffer.
        app.service = unsafe { entry.lpServiceName.to_string() }.ok();
        apps.entry(app.key.clone())
            .and_modify(|old: &mut AppIdentity| {
                old.component_running = if old.component_running == Some(true) || app.component_running == Some(true) {
                    Some(true)
                } else if old.component_running == Some(false) && app.component_running == Some(false) {
                    Some(false)
                } else {
                    None
                };
                let mut names: Vec<_> = old
                    .service
                    .iter()
                    .chain(app.service.iter())
                    .flat_map(|text| text.split(',').map(String::from))
                    .collect();
                names.sort();
                names.dedup();
                old.service = super::identity::join_service_names(&names);
            })
            .or_insert(app);
    }
    Some(apps.into_values().collect())
}

pub(super) fn watch(tx: SyncSender<Input>, stop: Arc<AtomicBool>, cache: Arc<IdentityCache>) {
    while !stop.load(Ordering::Relaxed) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| snapshot(&cache, &stop))).ok().flatten();
        if let Some(apps) = result
            && tx.send(Input::Components { apps }).is_err()
        {
            break;
        }
        for _ in 0..60 {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "read-only live SCM inventory and file verification"]
    fn live_inventory_has_driver_states_and_no_process_accounts() {
        let apps = snapshot(&IdentityCache::new(), &AtomicBool::new(false)).expect("SCM driver snapshot");
        assert!(!apps.is_empty());
        assert!(apps.iter().all(|app| app.group() == AppCategory::Driver && app.run_as.is_none()));
        assert!(apps.iter().any(|app| app.component_running == Some(true)));
        assert!(apps.iter().any(|app| app.md5.is_some() && app.sha256.is_some()));
        println!(
            "SCM drivers: {}, loaded: {}, hashed: {}",
            apps.len(),
            apps.iter().filter(|app| app.component_running == Some(true)).count(),
            apps.iter().filter(|app| app.md5.is_some()).count()
        );
    }
    #[test]
    fn normalizes_scm_driver_paths_without_inventing_relative_locations() {
        for raw in [
            r"\SystemRoot\System32\drivers\x.sys",
            r"%SystemRoot%\System32\drivers\x.sys",
            r"System32\drivers\x.sys",
            r"\??\C:\Windows\System32\drivers\x.sys",
        ] {
            assert_eq!(driver_path(raw, r"C:\Windows").as_deref(), Some(r"C:\Windows\System32\drivers\x.sys"));
        }
        assert_eq!(driver_path("unknown.sys", r"C:\Windows"), None);
    }
}
